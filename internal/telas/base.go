// Package telas gera o HTML das telas da Sonda (porte de app/paginas.js). HTML puro, sem JavaScript:
// todo texto vindo de fora passa por Esc. O HTML precisa sair idêntico, caractere por caractere, ao da
// versão em JavaScript (os testes de aceitação procuram trechos exatos).
//
// Convenções do pacote:
//   - Estado: D (os dados da Sonda), preenchido pelo servidor. As funções daqui NÃO seguram travas:
//     quem chama segura D.Mu.RLock() enquanto monta a tela (e não chama D.Local(), que trava de novo;
//     use local(), que lê o fuso sem travar).
//   - Contexto da tela: Ctx (o "c" do JavaScript). Ctx.Agora é o "agora" da requisição.
//   - Funções que no JavaScript usam Date.now()/new Date() recebem agora time.Time explicitamente.
//   - Parâmetros opcionais do JavaScript viram variádicos (ex.: ic(nome, extra...)); quem passa um
//     opcional depois de outro passa também o anterior, com o valor padrão escrito por extenso.
//   - Datas chegam como texto ISO (como estão gravadas); ver datas.go.
//   - Conhecimento (catálogo de falhas, gravidades, normas) vem de internal/regras, nunca do código.
package telas

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// D: os dados da Sonda. O servidor preenche ao subir.
var D *banco.Dados

// Ctx: o que a tela recebe da requisição (o "c" do JavaScript).
type Ctx struct {
	U                 *banco.Usuario
	CSRF              string
	Aviso             string
	Erro              string
	Caminho           string
	AlertaCertificado string            // ISO da validade do certificado; vazio = sem faixa
	Form              map[string]string // nil = sem formulário enviado (o "c.form || null" do JavaScript)
	Agora             time.Time         // "agora" da requisição (relativa, prazos...)

	// Campos usados pelas telas específicas (entrar, instalação, usuários, backup, links...).
	Login             string
	ErroRestaurar     string
	Alvo              string
	Papel             string
	Nome              string
	NavegadorServidor string
	LinkNovo          string
	Codigos           []string // nil = não mostra o quadro de códigos de recuperação
	Empresa           string
	Email             string
}

// Esc troca & < > " ' por entidades numéricas, como o esc() do JavaScript.
func Esc(s string) string {
	if !strings.ContainsAny(s, `&<>"'`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&#38;")
		case '<':
			b.WriteString("&#60;")
		case '>':
			b.WriteString("&#62;")
		case '"':
			b.WriteString("&#34;")
		case '\'':
			b.WriteString("&#39;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------- Gravidades e textos de interface ----------

var cl = map[string]string{"crítica": "critica", "alta": "alta", "média": "media", "baixa": "baixa", "info": "info"}
var nivelSev = map[string]int{"crítica": 4, "alta": 3, "média": 2, "baixa": 1, "info": 0}

// Rotulo: nome da gravidade para mostrar (o ROTULO do JavaScript).
var Rotulo = map[string]string{"crítica": "Crítica", "alta": "Alta", "média": "Média", "baixa": "Baixa", "info": "Info"}
var pluralSev = map[string]string{"crítica": "Críticas", "alta": "Altas", "média": "Médias", "baixa": "Baixas", "info": "Informativas"}
var minusc = map[string][2]string{"crítica": {"crítica", "críticas"}, "alta": {"alta", "altas"}, "média": {"média", "médias"}, "baixa": {"baixa", "baixas"}}
var sev4 = []string{"crítica", "alta", "média", "baixa"}
var papeis = map[string]string{"admin": "Administrador", "analista": "Analista"}

// acoes: texto de cada ação da auditoria.
var acoes = map[string]string{
	"login": "Entrou", "login_falhou": "Login recusado", "sair": "Saiu", "instalar": "Instalou o sistema", "varredura_iniciada": "Iniciou varredura",
	"varredura_cancelada": "Cancelou varredura", "varredura_excluida": "Excluiu varredura", "varredura_recusada": "Tentou alvo fora do escopo",
	"sistema_add": "Cadastrou sistema", "sistema_alterado": "Alterou sistema", "sistema_remove": "Removeu sistema", "login_testado": "Testou login de sistema",
	"sso_configurado": "Configurou login pela conta da empresa", "usuario_criado": "Criou usuário", "usuario_alterado": "Alterou usuário", "senha_redefinida": "Redefiniu senha", "senha_trocada": "Trocou a própria senha", "duas_etapas_ligada": "Ligou a verificação em duas etapas", "duas_etapas_desligada": "Desligou a verificação em duas etapas", "duas_etapas_redefinida": "Desligou as duas etapas de outra pessoa", "codigos_recuperacao_gerados": "Gerou códigos de recuperação", "codigo_recuperacao_usado": "Entrou com código de recuperação",
	"falha_tratada": "Tratou falha", "atualizacao_config": "Configurou atualização", "atualizacao_aplicada": "Atualizou o sistema", "atualizacao_recusada": "Recusou atualização com assinatura inválida", "base_falhas": "Atualizou a base de falhas", "base_falhas_config": "Ligou/desligou a base de falhas automática", "varreduras_enxugadas": "Apagou detalhes de varreduras antigas", "config_alterada": "Alterou configurações",
	"endereco_configurado": "Configurou endereço e HTTPS", "dns_apontado": "Apontou o nome no DNS", "certificado_instalado": "Instalou certificado HTTPS", "certificado_falhou": "Certificado HTTPS falhou", "porta_alterada": "Mudou a porta", "so_cloudflare": "Mudou o acesso só pela Cloudflare", "falha_retestada": "Testou falha de novo",
	"avisos_configurados": "Configurou avisos", "aviso_falhou": "Aviso não enviado", "aviso_teste": "Enviou aviso de teste",
	"ia_configurada": "Configurou a IA", "ia_usada": "Usou a IA", "ia_falhou": "IA não respondeu", "ia_mantida": "Manteve falha descartada pela IA", "chamados_configurados": "Configurou chamados", "chamado_aberto": "Abriu chamado", "chamado_comentado": "Comentou no chamado", "chamado_falhou": "Chamado não aberto",
	"auditoria_exportada": "Baixou a auditoria", "certificado_vencendo": "Certificado perto de vencer",
	"descoberta": "Procurou nomes do domínio", "integracao_criada": "Criou chave de integração", "integracao_revogada": "Revogou chave de integração", "falhas_exportadas": "Exportou planilha de falhas", "link_criado": "Criou link de relatório", "link_revogado": "Revogou link de relatório", "link_aberto": "Link de relatório aberto",
	"backup_baixado": "Baixou backup", "backup_configurado": "Configurou backup automático", "backup_falhou": "Backup automático falhou", "backup_senha_errada": "Senha do backup errada",
	"backup_restauracao": "Iniciou restauração de backup", "backup_restaurado": "Restaurou backup", "backup_restauracao_recusada": "Restauração de backup recusada",
	"regras_atualizadas": "Atualizou as regras de varredura", "regras_recusadas": "Recusou pacote de regras", "regras_invalidas": "Regras instaladas não carregaram", "regras_proprias_invalidas": "Regras próprias com erro (ignoradas)",
}

// grupoAuditoria: filtro da tela de auditoria (na ordem em que aparece).
type grupoAuditoria struct {
	Chave, Titulo string
	Acoes         []string
}

var gruposAuditoria = []grupoAuditoria{
	{"acessos", "Acessos", []string{"login", "login_falhou", "sair", "senha_trocada", "instalar", "auditoria_exportada", "duas_etapas_ligada", "duas_etapas_desligada", "duas_etapas_redefinida", "codigos_recuperacao_gerados", "codigo_recuperacao_usado"}},
	{"varreduras", "Varreduras", []string{"varredura_iniciada", "varredura_cancelada", "varredura_excluida", "varredura_recusada", "falha_tratada", "falha_retestada", "varreduras_enxugadas", "falhas_exportadas"}},
	{"sistemas", "Sistemas", []string{"sistema_add", "sistema_alterado", "sistema_remove", "login_testado", "descoberta"}},
	{"usuarios", "Usuários", []string{"usuario_criado", "usuario_alterado", "senha_redefinida", "sso_configurado"}},
	{"atualizacoes", "Atualizações", []string{"atualizacao_config", "atualizacao_aplicada", "atualizacao_recusada", "base_falhas", "base_falhas_config", "regras_atualizadas", "regras_recusadas", "regras_invalidas", "regras_proprias_invalidas"}},
	{"configuracoes", "Configurações", []string{"config_alterada", "backup_baixado", "backup_configurado", "backup_falhou", "backup_senha_errada", "backup_restauracao", "backup_restaurado", "backup_restauracao_recusada"}},
	{"avisos", "Avisos", []string{"avisos_configurados", "aviso_teste", "aviso_falhou"}},
	{"chamados", "Chamados", []string{"chamados_configurados", "chamado_aberto", "chamado_comentado", "chamado_falhou"}},
	{"ia", "Inteligência artificial", []string{"ia_configurada", "ia_usada", "ia_falhou", "ia_mantida"}},
	{"integracoes", "Integrações", []string{"integracao_criada", "integracao_revogada"}},
	{"links", "Links de relatório", []string{"link_criado", "link_revogado", "link_aberto"}},
	{"endereco", "Endereço e HTTPS", []string{"endereco_configurado", "dns_apontado", "certificado_instalado", "certificado_falhou", "certificado_vencendo", "porta_alterada", "so_cloudflare"}},
}

// risco: ações da auditoria que aparecem destacadas.
var risco = []string{"login_falhou", "varredura_recusada", "certificado_falhou", "aviso_falhou", "chamado_falhou", "duas_etapas_desligada", "duas_etapas_redefinida", "codigo_recuperacao_usado", "atualizacao_recusada",
	"regras_recusadas", "regras_invalidas", "regras_proprias_invalidas", "backup_falhou", "backup_senha_errada", "backup_restauracao_recusada"}

// ---------- Ajudantes ----------

func curto(sha string) string {
	if sha == "" {
		return "desenvolvimento"
	}
	return fatia16(sha, 7)
}

// plural: "1 dia", "3 dias".
func plural(n int, um, varios string) string {
	if n == 1 {
		return "1 " + um
	}
	return strconv.Itoa(n) + " " + varios
}

var reProtocolo = regexp.MustCompile(`^https?://`)

func semProtocolo(u string) string { return reProtocolo.ReplaceAllString(u, "") }

// infoDe: o texto da falha (o que veio na varredura, senão o catálogo das regras).
func infoDe(a *banco.Achado) banco.Info {
	if a.Info != nil {
		return *a.Info
	}
	f := regras.Atual().InfoDe(a.ID)
	return banco.Info{Sev: f.Sev, Titulo: f.Titulo, Risco: f.Risco, Correcao: f.Correcao}
}

// w5: classe de largura em passos de 5% (w-0 ... w-100).
func w5(p float64) string {
	return "w-" + strconv.Itoa(int(math.Min(100, math.Max(0, arred(p/5)*5))))
}

// arred: o Math.round do JavaScript (meio arredonda para cima, também nos negativos).
func arred(x float64) float64 { return math.Floor(x + 0.5) }

// fatia16: o .slice(0, n) do JavaScript, que conta em unidades UTF-16.
func fatia16(s string, n int) string {
	u := utf16.Encode([]rune(s))
	if len(u) <= n {
		return s
	}
	return string(utf16.Decode(u[:n]))
}

// ou: o "x ?? padrão" dos textos opcionais.
func ou(l []string, i int, padrao string) string {
	if i < len(l) {
		return l[i]
	}
	return padrao
}

func indef(m map[string]string, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return "undefined" // o que o JavaScript escreveria
}

// ---------- Peças ----------

func campoCsrf(c *Ctx) string { return `<input type="hidden" name="csrf" value="` + c.CSRF + `">` }

// formBotao(c, acao, conteudo, classe = 'botao botao--secundario botao--pequeno')
func formBotao(c *Ctx, acao, conteudo string, classe ...string) string {
	return `<form method="post" action="` + acao + `">` + campoCsrf(c) + `<button class="` + ou(classe, 0, "botao botao--secundario botao--pequeno") + `" type="submit">` + conteudo + `</button></form>`
}

// confirmar(c, acao, resumo, texto, botao, classeResumo = 'botao botao--fantasma botao--pequeno', rotulo = ”)
func confirmar(c *Ctx, acao, resumo, texto, botao string, opc ...string) string {
	classeResumo := ou(opc, 0, "botao botao--fantasma botao--pequeno")
	rotulo := ou(opc, 1, "")
	r := ""
	if rotulo != "" {
		r = ` aria-label="` + Esc(rotulo) + `"`
	}
	return `<details class="confirmar">
  <summary class="` + classeResumo + `"` + r + `>` + resumo + `</summary>
  <div class="confirmar-caixa" role="dialog" aria-label="Confirmar"><p>` + texto + `</p>` + formBotao(c, acao, botao, "botao botao--perigo-cheio botao--pequeno") + `</div>
</details>`
}

func nivel(sev string) string {
	n := "undefined"
	if v, ok := nivelSev[sev]; ok {
		n = strconv.Itoa(v)
	}
	return `<span class="nivel nivel--` + n + `" aria-hidden="true"><i></i><i></i><i></i><i></i></span>`
}

func gravidade(sev string) string {
	return `<span class="gravidade gravidade--` + indef(cl, sev) + `">` + nivel(sev) + indef(Rotulo, sev) + `</span>`
}

var alertaIc = map[string]string{"erro": "alerta", "sucesso": "ok", "aviso": "aviso", "info": "info"}

// alerta(tipo, html, extra = ”): tipo é erro | sucesso | aviso | info.
func alerta(tipo, html string, extra ...string) string {
	papel := "status"
	if tipo == "erro" {
		papel = "alert"
	}
	return `<div class="alerta alerta--` + tipo + `" role="` + papel + `">` + ic(alertaIc[tipo]) + `<div>` + html + `</div>` + ou(extra, 0, "") + `</div>`
}

func avisos(c *Ctx) string {
	s := ""
	if c.Aviso != "" {
		s += alerta("sucesso", Esc(c.Aviso))
	}
	if c.Erro != "" {
		s += alerta("erro", Esc(c.Erro))
	}
	return s
}

const opcional = `<span class="opcional">opcional</span>`

// opCampo: as opções { dica, opc } do campo.
type opCampo struct {
	Dica string
	Opc  bool
}

// campo(id, rotulo, entrada, { dica = ”, opc = false })
func campo(id, rotulo, entrada string, o ...opCampo) string {
	var op opCampo
	if len(o) > 0 {
		op = o[0]
	}
	opc := ""
	if op.Opc {
		opc = " " + opcional
	}
	desc := ""
	if op.Dica != "" {
		desc = `aria-describedby="` + id + `-dica" `
	}
	entrada = strings.Replace(entrada, "<input ", `<input id="`+id+`" `+desc, 1)
	entrada = strings.Replace(entrada, "<textarea ", `<textarea id="`+id+`" `, 1)
	dica := ""
	if op.Dica != "" {
		dica = `<p class="campo-dica" id="` + id + `-dica">` + op.Dica + `</p>`
	}
	return `<div class="campo"><label class="campo-rotulo" for="` + id + `"><span>` + rotulo + opc + `</span></label>
` + entrada + dica + `</div>`
}

// opCabecalho: as opções { sub, sobre, acoes } do cabeçalho da página (HTML pronto).
type opCabecalho struct {
	Sub, Sobre, Acoes string
}

func cabecalho(titulo string, o ...opCabecalho) string {
	var op opCabecalho
	if len(o) > 0 {
		op = o[0]
	}
	s := `<header class="cabecalho-pagina">
  <div class="titulo-bloco">`
	if op.Sobre != "" {
		s += `<p class="sobretitulo">` + op.Sobre + `</p>`
	}
	s += `<h1 class="titulo-pagina">` + titulo + `</h1>`
	if op.Sub != "" {
		s += `<p class="subtitulo">` + op.Sub + `</p>`
	}
	s += `</div>`
	if op.Acoes != "" {
		s += `<div class="acoes">` + op.Acoes + `</div>`
	}
	return s + `
</header>`
}

func migalha(href, texto, atual string) string {
	return `<a href="` + href + `">` + texto + `</a>` + ic("direita", "icone--14") + `<span>` + atual + `</span>`
}

// iniciais: até duas iniciais do nome, em maiúsculas.
func iniciais(nome string) string {
	if nome == "" {
		nome = "?"
	}
	var b strings.Builder
	n := 0
	for _, p := range strings.Fields(nome) {
		if n == 2 {
			break
		}
		u := utf16.Encode([]rune(p))
		b.WriteString(string(utf16.Decode(u[:1])))
		n++
	}
	return strings.ToUpper(b.String())
}

func itoa(n int) string { return strconv.Itoa(n) }
