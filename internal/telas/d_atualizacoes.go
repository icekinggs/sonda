package telas

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- 12 Atualizações · 13 Atualizando ----------

// EstadoBase: a base de falhas conhecidas (CVEs e fim de suporte), baixada todo dia (o estadoBase do JavaScript).
type EstadoBase struct {
	GeradaEm    string   `json:"geradaEm"` // "" = ainda não baixada
	Total       int      `json:"total"`
	Componentes int      `json:"componentes"`
	Falhou      []string `json:"falhou"`
	Erro        string   `json:"erro"`
	Rodando     bool     `json:"rodando"`
	TentouEm    string   `json:"tentouEm"`
}

// ConfigAtualizacao: repositório e ramo de onde vêm as versões (o configuracao() do JavaScript).
type ConfigAtualizacao struct {
	Repo     string
	Ramo     string
	TemToken bool
}

// OpcoesAtualizacoes: o que a tela Atualizações recebe.
type OpcoesAtualizacoes struct {
	Estado         EstadoAtualizacao
	Config         ConfigAtualizacao
	Rodando        int  // varreduras rodando agora
	Inicializador  bool // rodando com o inicializador (atualiza sem reiniciar à mão)
	Historico      []banco.Registro
	Usuarios       []*banco.Usuario
	Base           *EstadoBase // nil = não mostra o cartão da base de falhas
	BaseAutomatica bool        // a base de falhas atualiza sozinha (no JavaScript o padrão é true)
}

// dNotaBloco: uma nota de versão (um commit das novidades ou um bloco da nota da versão atual).
type dNotaBloco struct {
	Sha, Mensagem, Titulo, Data string
	Itens                       []string
}

var (
	dReCorrecao     = regexp.MustCompile(`(?i)^corre[çc][ãa]o`)
	dReTiraCorrecao = regexp.MustCompile(`(?i)^Correção:\s*`)
	dReCorre        = regexp.MustCompile(`(?i)^corre`)
)

// dBlocoNota: título, se é novidade ou correção, e os itens que os usuários veem depois de atualizar.
func dBlocoNota(n dNotaBloco, repo string) string {
	texto := n.Mensagem
	if texto == "" {
		texto = n.Titulo
	}
	correcao := dReCorrecao.MatchString(texto)
	resto := dReTiraCorrecao.ReplaceAllString(texto, "")
	titulo := resto
	if r, tam := utf8.DecodeRuneInString(resto); tam > 0 {
		titulo = strings.ToUpper(string(r)) + resto[tam:]
	}
	id := ""
	if n.Sha != "" {
		id = `<a class="nota-versao-id" href="` + regras.Preencher(Esc(regras.ServicosExternos().Projeto.Commit), "repositorio", Esc(repo), "sha", Esc(n.Sha)) + `" rel="noopener noreferrer" target="_blank" title="Ver esta mudança no GitHub">` + curto(n.Sha) + `</a>`
	}
	data := ""
	if n.Data != "" {
		data = `<time class="nota-versao-data" datetime="` + Esc(n.Data) + `">` + dataCompleta(n.Data) + `</time>`
	}
	itens := ""
	if len(n.Itens) > 0 {
		itens = `<ul class="nota-versao-itens">`
		for _, i := range n.Itens {
			itens += `<li>` + Esc(i) + `</li>`
		}
		itens += `</ul>`
	}
	return `<li class="nota-versao"><div class="nota-versao-cabeca"><span class="selo ` + dSe(correcao, "selo--aviso", "selo--marca") + `">` + dSe(correcao, "Correção", "Novidade") + `</span><h3 class="nota-versao-titulo">` + Esc(titulo) + `</h3>` + data + id + `</div>` + itens + `</li>`
}

// dCartaoBase: cartão da base de falhas conhecidas.
func dCartaoBase(c *Ctx, b *EstadoBase, automatica bool) string {
	var situacao string
	switch {
	case b.Rodando:
		situacao = `<span class="selo selo--contorno">Atualizando agora…</span>`
	case b.Erro != "":
		situacao = `<span class="selo selo--erro">Falhou a última tentativa</span>`
	case b.GeradaEm == "":
		situacao = `<span class="selo selo--contorno">Ainda não baixada</span>`
	case !automatica:
		situacao = `<span class="selo selo--aviso">Atualização automática desligada</span>`
	case len(b.Falhou) > 0:
		situacao = `<span class="selo selo--aviso">Em dia, menos ` + Esc(strings.Join(b.Falhou, ", ")) + `</span>`
	default:
		situacao = `<span class="selo selo--sucesso">` + ic("check") + `Em dia</span>`
	}
	quando := ""
	numero := "Lista embutida"
	texto := "Por enquanto a Sonda usa a lista que vem com a versão. Baixe a base completa para conhecer as falhas publicadas depois dela."
	if b.GeradaEm != "" {
		quando = `Baixada <time datetime="` + Esc(b.GeradaEm) + `">` + relativa(b.GeradaEm, c.Agora) + `</time>. `
		numero = dMilhar(b.Total) + ` ` + dSe(b.Total == 1, "CVE", "CVEs") + ` <span class="mono texto-3">` + plural(b.Componentes, "componente", "componentes") + `</span>`
		texto = "Falhas publicadas e fim de suporte de jQuery, PHP, Apache, nginx, OpenSSL e outros. Vale na próxima varredura."
	}
	erro := ""
	if b.Erro != "" {
		erro = `<p class="pequeno base-erro">Erro: ` + Esc(b.Erro) + `. A Sonda segue com a base que já tinha.</p>`
	}
	atualizar := ""
	if !b.Rodando {
		atualizar = formBotao(c, "/atualizacoes/base", ic("atualizar")+"Atualizar agora", "botao botao--secundario botao--pequeno")
	}
	atualizar += linkVerFalhas()
	return `<section class="versao-cartao secao" aria-labelledby="t-base">
  <div class="versao-cartao-texto">
    <p class="sobretitulo" id="t-base">Base de falhas conhecidas</p>
    <p class="versao-cartao-numero">` + numero + `</p>
    <p class="pequeno texto-2">` + texto + `</p>
    ` + erro + `
    <p class="minimo texto-3">Fontes: OSV (bibliotecas JavaScript), NVD (servidores, com a lista de falhas exploradas da CISA) e endoflife.date (fim de suporte). Só o nome do componente sai do servidor, nunca dados dos sistemas.</p>
  </div>
  <div class="versao-cartao-estado">` + situacao + `<span class="minimo texto-3">` + quando + dSe(automatica, "Atualiza sozinha uma vez por dia.", "Só atualiza quando alguém pede.") + `</span>
    ` + atualizar + `
    ` + formBotao(c, "/atualizacoes/base-automatica", dSe(automatica, "Desligar automática", "Ligar automática"), "botao botao--fantasma botao--pequeno") + `</div>
</section>`
}

// linkVerFalhas: abre a tela da base (só na Sonda 2; a versão em JavaScript não tem).
func linkVerFalhas() string {
	return `<a class="botao botao--fantasma botao--pequeno" href="/atualizacoes/base">` + ic("direita") + `Ver as falhas</a>`
}

// TelaAtualizacoes: versão em uso, versão nova no GitHub, base de falhas e histórico.
func TelaAtualizacoes(c Ctx, o OpcoesAtualizacoes) string {
	estado, cfg := o.Estado, o.Config
	novo := TemNovidade()
	verificar := formBotao(&c, "/atualizacoes/verificar", ic("atualizar")+"Verificar agora", "botao botao--secundario botao--pequeno")
	numeroAtual := "Sonda"
	if Versao.Numero != "" {
		numeroAtual = "Sonda " + Esc(Versao.Numero)
	}
	var situacao string
	switch {
	case estado.Erro != "":
		situacao = `<span class="selo selo--erro">Sem resposta do GitHub</span>`
	case novo:
		situacao = `<span class="selo selo--marca">Versão nova disponível</span>`
	case estado.Ultimo != nil:
		situacao = `<span class="selo selo--sucesso">` + ic("check") + `Em dia</span>`
	default:
		situacao = `<span class="selo selo--contorno">Ainda não verificado</span>`
	}
	// Novidades antes das correções; dentro de cada tipo, da mais nova para a mais antiga.
	ordenadas := append([]CommitGitHub(nil), estado.Novidades...)
	sort.SliceStable(ordenadas, func(i, j int) bool {
		return !dReCorre.MatchString(ordenadas[i].Mensagem) && dReCorre.MatchString(ordenadas[j].Mensagem)
	})
	nomePor := map[string]string{}
	for _, u := range o.Usuarios {
		nomePor[u.Login] = u.Nome
	}
	notasAtuais := Atualizacao().Notas

	falhou := ""
	if estado.Falhou != nil {
		falhou = alerta("aviso", `A versão <span class="mono">`+curto(estado.Falhou.Commit)+`</span> não conseguiu subir em `+dataCompleta(estado.Falhou.Em)+` e o sistema voltou sozinho para a anterior.<span class="alerta-detalhe">Nada foi perdido.</span>`)
	}
	erro := ""
	if estado.Erro != "" {
		erro = alerta("erro", `Não foi possível consultar o GitHub: `+Esc(estado.Erro)+`<span class="alerta-detalhe">A Sonda continua funcionando normalmente. Confira o repositório e o token em "Repositório e token", mais abaixo.</span>`)
	}
	publicada := "Versão de desenvolvimento"
	if Versao.Data != "" {
		publicada = "Publicada em " + dataCompleta(Versao.Data)
	}
	verificado := ""
	if estado.VerificadoEm != "" {
		verificado = `Verificado <time datetime="` + Esc(estado.VerificadoEm) + `">` + relativa(estado.VerificadoEm, c.Agora) + `</time>. `
	}
	meio := ""
	if novo {
		titulo := `Versão <span class="mono">` + curto(estado.Ultimo.Sha) + `</span>`
		if estado.Ultimo.Numero != "" {
			titulo = "Sonda " + Esc(estado.Ultimo.Numero)
		}
		recente := ""
		if estado.Ultimo.Data != "" {
			recente = ", a mais recente publicada " + relativa(estado.Ultimo.Data, c.Agora)
		}
		notas := ""
		for _, n := range ordenadas {
			notas += dBlocoNota(dNotaBloco{Sha: n.Sha, Mensagem: n.Mensagem, Data: n.Data, Itens: n.Itens}, cfg.Repo)
		}
		acao := ""
		if o.Rodando != 0 {
			acao = `<span>` + ic("relogio", "icone--14") + ` Há ` + plural(o.Rodando, "varredura rodando", "varreduras rodando") + `. Espere terminar para atualizar.</span>`
		} else {
			acao = formBotao(&c, "/atualizacoes/aplicar", ic("baixar")+"Atualizar agora", "botao botao--primario") + `<span>` + dSe(o.Inicializador, "Leva poucos segundos e ninguém precisa entrar de novo. Se a versão nova não subir, ela volta sozinha para a atual.", `Rodando sem o inicializador: depois de atualizar, reinicie com <span class="mono">node iniciar.js</span>.`) + `</span>`
		}
		meio = `<section class="painel secao atualizacao-nova" aria-labelledby="t-nova">
  <div class="painel-corpo">
    <p class="sobretitulo">Versão nova</p>
    <h2 class="atualizacao-nova-titulo" id="t-nova">` + titulo + `</h2>
    <p class="pequeno texto-2 mb-4">` + plural(len(estado.Novidades), "mudança", "mudanças") + ` desde a sua versão` + recente + `. É isto que vai mudar:</p>
    <ol class="notas-versao">` + notas + `</ol>
  </div>
  <div class="painel-rodape"><div class="formulario-acoes">` + acao + `</div></div>
</section>`
	} else if len(notasAtuais) > 0 {
		notas := ""
		for _, n := range notasAtuais {
			notas += dBlocoNota(dNotaBloco{Titulo: n.Titulo, Itens: n.Itens}, cfg.Repo)
		}
		meio = `<section class="secao" aria-labelledby="t-mudou">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-mudou">O que mudou na última atualização</h2></div>
  <ol class="notas-versao">` + notas + `</ol>
</section>`
	}
	base := ""
	if o.Base != nil {
		base = dCartaoBase(&c, o.Base, o.BaseAutomatica)
	}
	hist := ""
	if len(o.Historico) > 0 {
		linhas := ""
		for _, r := range o.Historico {
			nome := nomePor[r.Usuario]
			if nome == "" {
				nome = r.Usuario
			}
			linhas += `<tr><td class="sem-quebra">` + quando(c.Agora, r.Em, " data--linha") + `</td><td class="sem-quebra">` + Esc(nome) + `</td><td class="mono">` + Esc(r.Detalhe) + `</td></tr>`
		}
		hist = `<section class="secao" aria-labelledby="t-historico">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-historico">Atualizações feitas</h2><a class="pequeno" href="/auditoria?busca=` + dCodificarURI("Atualizou o sistema") + `">Ver na auditoria</a></div>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa">
    <caption class="visualmente-oculto">Últimas atualizações aplicadas, da mais recente para a mais antiga</caption>
    <thead><tr><th scope="col">Quando</th><th scope="col">Quem</th><th scope="col">De → para</th></tr></thead>
    <tbody>` + linhas + `</tbody>
  </table></div>
</section>`
	}
	tokenDica := "Necessário se o repositório for privado."
	tokenPh := ""
	if cfg.TemToken {
		tokenDica = `Salvo. Deixe em branco para manter; escreva "remover" para apagar.`
		tokenPh = ` placeholder="••••••••••••  (salvo)"`
	}
	refresh := ""
	if o.Base != nil && o.Base.Rodando {
		refresh = "15"
	}
	return Layout("Atualizações", cabecalho("Atualizações", opCabecalho{Sub: "A Sonda procura versões novas no GitHub e se atualiza por aqui, sem precisar abrir o servidor."})+avisos(&c)+`
`+falhou+`
`+erro+`
<section class="versao-cartao secao" aria-labelledby="t-uso">
  <div class="versao-cartao-texto">
    <p class="sobretitulo" id="t-uso">Versão em uso</p>
    <p class="versao-cartao-numero">`+numeroAtual+` <span class="mono texto-3">`+curto(Versao.Commit)+`</span></p>
    <p class="pequeno texto-2">`+publicada+`</p>
  </div>
  <div class="versao-cartao-estado">`+situacao+`<span class="minimo texto-3">`+verificado+`Confere sozinho a cada 30 minutos.</span>`+verificar+`</div>
</section>
`+meio+`
`+base+`
`+hist+`
<details class="opcoes-avancadas secao"`+dSe(c.Erro != "" || estado.Erro != "", " open", "")+`><summary>`+ic("direita", "icone--14")+`Repositório e token <span class="texto-3 mono">github.com/`+Esc(cfg.Repo)+` · `+Esc(cfg.Ramo)+dSe(cfg.TemToken, " · com token", "")+`</span></summary>
  <div class="grade-lateral grade-lateral--larga mt-4">
  <form class="formulario" method="post" action="/atualizacoes/config">`+campoCsrf(&c)+`
    <div class="campo"><label class="campo-rotulo" for="repo">Repositório</label>
      <div class="entrada-prefixo"><span class="entrada-prefixo-texto" aria-hidden="true">github.com/</span><input class="entrada" id="repo" name="repo" required pattern="[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+" value="`+Esc(cfg.Repo)+`" spellcheck="false" autocapitalize="none"></div></div>
    `+campo("campo-ramo", "Ramo", `<input class="entrada entrada--mono" name="ramo" type="text" required maxlength="100" value="`+Esc(cfg.Ramo)+`" spellcheck="false" autocapitalize="none">`)+`
    `+campo("campo-token", "Token de acesso", `<input class="entrada" name="token" type="password" autocomplete="off" maxlength="300"`+tokenPh+`>`, opCampo{Opc: true, Dica: tokenDica})+`
    <div class="formulario-acoes"><button class="botao botao--secundario" type="submit">Salvar configuração</button></div>
  </form>
  <aside class="prosa pequeno">
    <h3 class="lado-titulo">Como criar o token</h3>
    <p>Só é preciso se o repositório for privado. No GitHub, abra Settings → Developer settings → Personal access tokens → Fine-grained tokens e crie um token com acesso apenas a <span class="mono">`+Esc(cfg.Repo)+`</span>, permissão <em>Contents: Read-only</em>. Cole aqui. Ele fica cifrado no servidor.</p>
  </aside>
  </div>
</details>`, &c, "atualizacoes", refresh)
}

// TelaAtualizando: a página que espera a Sonda reiniciar na versão nova.
func TelaAtualizando(c Ctx, sha string) string {
	return acesso("Atualizando", `<div class="reiniciando" role="status" aria-live="polite">
  `+marcaAcesso+`
  <h1 class="acesso-titulo">Reiniciando o sistema…</h1>
  <p class="texto-2">Instalando a versão <span class="mono">`+curto(sha)+`</span>. Leva poucos segundos. Esta página recarrega sozinha quando terminar.</p>
  <div class="progresso progresso--indeterminado" role="progressbar" aria-label="Reiniciando"><span class="progresso-barra"></span></div>
  <p class="minimo texto-3">Se a versão nova não subir, a Sonda volta sozinha para a <span class="mono">`+curto(Versao.Commit)+`</span>.</p>
</div>`, "6; url=/atualizacoes")
}
