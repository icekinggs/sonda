package regras

// ---------- Motor de varredura (motor.json e motor-componentes.json) ----------
//
// regras.Motor() devolve TODO o conhecimento que a varredura usa; o código do motor só sabe COMO testar.
// Gerado do scanner.js por ferramentas/exportar-regras-motor.mjs. As expressões vêm na sintaxe do Go (RE2)
// e são compiladas uma vez, ao carregar: m.Expressoes.Perigoso.MatchString(caminho).
//
// Campos de RegrasMotor (nome no JSON entre parênteses):
//
//	Expressoes (expressoes)     expressões nomeadas (ver ExpressoesMotor: estatico, perigoso, sessao, sair, negado,
//	                            sqlErro, erro, nomesRedir, nomesSsrf, nomesArq, cve, jwt, distroNoCabecalho e as de
//	                            dentro do varrer: pedeCodigo, tokenCsrf, formulario, scriptSrc, listagem...)
//	Segredos / SegredosJS       [{nome, expressao}]: segredos no HTML e nos .js (SEGREDOS e SEGREDOS_JS)
//	Arquivos (arquivos)         [{caminho, assinatura, tipo}]: arquivos esquecidos; a assinatura prova que é real
//	CaminhosAPI (caminhosApi)   onde procurar a especificação OpenAPI/Swagger
//	Tempo (tempo)               detecção cega por atraso: Atraso (s), Marcador (__T__), SQLi e Comando (payloads)
//	JWTSegredos (jwtSegredos)   segredos fracos de assinatura de JWT
//	TLS (tls)                   tamanho mínimo da chave RSA (cliente HTTP e sondas de TLS: rede.json)
//	Cabecalhos (cabecalhos)     cabeçalhos que mostram versão, que identificam o servidor e os do método
//	Payloads (payloads)         o que é enviado em cada teste ({marca} = marca aleatória da varredura;
//	                            gerada com MarcaPrefixo + MarcaBytes bytes em hex)
//	Limites (limites)           números da varredura (requisições simultâneas, páginas, frações e tempos)
//	Pacote (pacote)             atualização automática das regras (tamanhos e prazos)
//	Mensagens (mensagens)       textos de fase, login e evidências: m.Msg("faseRastreando", "n", "12")
//	Comp                        motor-componentes.json: componentes com CVE e fim de suporte (ver RegrasComponentes)
//
// Modelos de texto usam {nome}; Preencher(modelo, "nome", valor, ...) troca. Payloads de tempo usam Tempo.Marcador:
// m.ComTempo(payload, segundos).
//
// ---------- Regras próprias do administrador ----------
//
// Arquivos *.json em dados/regras/proprias/ SOMAM às regras (padrão ou do pacote baixado), na ordem do nome do
// arquivo. Formato (todos os campos opcionais; campo desconhecido = arquivo recusado):
//
//	{
//	  "comentario": "texto livre",
//	  "segredos":    [{"nome": "Token interno", "expressao": "INT-[0-9a-f]{32}"}],
//	  "segredosJs":  [{"nome": "...", "expressao": "..."}],
//	  "arquivos":    [{"caminho": "/backup.zip", "assinatura": "^PK", "tipo": "arquivo_sensivel"}],
//	  "caminhosApi": ["docs/openapi.json"],
//	  "jwtSegredos": ["segredo-da-empresa"],
//	  "tempo":       {"sqli": ["..."], "comando": ["..."]},
//	  "payloads":    {"travessia": ["..."], "corsOrigens": ["..."], "graphqlCaminhos": ["/gql"]},
//	  "expressoes":  {"perigoso": "desativar|bloquear"},
//	  "componentes": [{"chave": "jquery", "falhas": [["CVE-2099-1", "alta", [[null, "3.8.0"]], "resumo"]]},
//	                  {"chave": "meucomp", "nome": "Meu Componente", "url": "(?i)/meucomp-(\\d+\\.\\d+\\.\\d+)", "falhas": [...]}]
//	}
//
// Listas: os itens são acrescentados (repetidos são ignorados). Expressões: a própria soma à padrão como alternativa,
// "(?:padrão)|(?:própria)", só para expressões sem grupos de captura. Componentes: chave existente recebe as falhas
// novas (por CVE) e os ramos de "ciclos"; chave nova entra inteira (precisa de nome e de uma assinatura js/url/cabecalho).
// O tipo de um arquivo próprio precisa ser um dos tipos já usados em "arquivos". Arquivo próprio inválido: o motor
// sobe sem as regras próprias e a falha é registrada (nada de varrer com regra quebrada pela metade).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// ExprRegra: expressão regular lida das regras (sintaxe do Go), compilada ao carregar.
type ExprRegra struct{ *regexp.Regexp }

func (e *ExprRegra) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	re, err := regexp.Compile(s)
	if err != nil {
		return err
	}
	e.Regexp = re
	return nil
}

func (e ExprRegra) MarshalJSON() ([]byte, error) {
	if e.Regexp == nil {
		return []byte("null"), nil
	}
	return json.Marshal(e.String())
}

// ExpressoesMotor: todas obrigatórias (o carregamento recusa regras sem alguma).
type ExpressoesMotor struct {
	Estatico          ExprRegra `json:"estatico"`          // endereço de arquivo estático (não rastreia)
	Perigoso          ExprRegra `json:"perigoso"`          // links que encerram sessão ou apagam (não segue)
	Sessao            ExprRegra `json:"sessao"`            // nome de cookie de sessão
	Sair              ExprRegra `json:"sair"`              // página da área logada (tem link de sair)
	Negado            ExprRegra `json:"negado"`            // página de acesso negado
	SQLErro           ExprRegra `json:"sqlErro"`           // erro de banco na resposta
	Erro              ExprRegra `json:"erro"`              // erro detalhado (pilha, debug)
	NomesRedir        ExprRegra `json:"nomesRedir"`        // parâmetro que costuma redirecionar
	NomesSSRF         ExprRegra `json:"nomesSsrf"`         // parâmetro que costuma receber endereço
	NomesArq          ExprRegra `json:"nomesArq"`          // parâmetro que costuma receber arquivo
	CVE               ExprRegra `json:"cve"`               // identificador de CVE
	JWT               ExprRegra `json:"jwt"`               // token JWT (3º segmento pode ser vazio)
	DistroNoCabecalho ExprRegra `json:"distroNoCabecalho"` // pacote de distribuição Linux no cabeçalho
	PedeCodigo        ExprRegra `json:"pedeCodigo"`        // tela pede o código de 2 fatores
	CookieApagado     ExprRegra `json:"cookieApagado"`     // Set-Cookie que apaga o cookie
	CookieCSRF        ExprRegra `json:"cookieCsrf"`        // cookie anti-CSRF (não conta como sessão fixa)
	BloqueioLogin     ExprRegra `json:"bloqueioLogin"`     // login travou depois de tentativas
	TituloPagina      ExprRegra `json:"tituloPagina"`      // grupo 1 = título
	SemMarcacao       ExprRegra `json:"semMarcacao"`       // scripts, estilos e marcação (para tirar do texto)
	TokenCSRF         ExprRegra `json:"tokenCsrf"`         // campo de token anti-CSRF no formulário
	RobotsCaminho     ExprRegra `json:"robotsCaminho"`     // grupo 1 = caminho do robots.txt
	SitemapLoc        ExprRegra `json:"sitemapLoc"`        // grupo 1 = endereço do sitemap
	SitemapIndice     ExprRegra `json:"sitemapIndice"`     // grupo 1 = sitemap citado no robots.txt
	Formulario        ExprRegra `json:"formulario"`        // grupo 1 = atributos, 2 = conteúdo
	ScriptSrc         ExprRegra `json:"scriptSrc"`         // grupos 1 e 3 = atributos, 2 = src
	Integridade       ExprRegra `json:"integridade"`       // atributo integrity (SRI)
	ArquivoJS         ExprRegra `json:"arquivoJs"`         // caminho de .js
	LinkTag           ExprRegra `json:"linkTag"`           // grupo 1 = atributos do <link>
	FolhaEstilo       ExprRegra `json:"folhaEstilo"`       // rel=stylesheet
	FrameAncestors    ExprRegra `json:"frameAncestors"`    // CSP com frame-ancestors
	Nosniff           ExprRegra `json:"nosniff"`           // X-Content-Type-Options correto
	TemNumero         ExprRegra `json:"temNumero"`         // cabeçalho com número de versão
	CacheLogado       ExprRegra `json:"cacheLogado"`       // Cache-Control que protege a área logada
	CookieSecure      ExprRegra `json:"cookieSecure"`      // (no Set-Cookie em minúsculas)
	CookieHttpOnly    ExprRegra `json:"cookieHttpOnly"`    //
	CookieSameSite    ExprRegra `json:"cookieSameSite"`    //
	Listagem          ExprRegra `json:"listagem"`          // listagem de diretório
	ConteudoMisto     ExprRegra `json:"conteudoMisto"`     // grupo 1 = recurso http:// em página https
	TipoJSON          ExprRegra `json:"tipoJson"`          // content-type JSON
	TipoFormulario    ExprRegra `json:"tipoFormulario"`    // content-type de formulário
	MetodosPerigosos  ExprRegra `json:"metodosPerigosos"`  // no Allow
	TraceEco          ExprRegra `json:"traceEco"`          // TRACE devolveu a requisição
	GraphqlEsquema    ExprRegra `json:"graphqlEsquema"`    // introspecção respondeu
	SourcemapFontes   ExprRegra `json:"sourcemapFontes"`   // é um source map
	SourceMappingURL  ExprRegra `json:"sourceMappingUrl"`  // grupo 1 = endereço do source map
	ArquivoLido       ExprRegra `json:"arquivoLido"`       // conteúdo de /etc/passwd ou win.ini
	RedirExterno      ExprRegra `json:"redirExterno"`      // Location para o domínio do payload
	URLAbsoluta       ExprRegra `json:"urlAbsoluta"`       // valor original já é um endereço
	PontoAntigo       ExprRegra `json:"pontoAntigo"`       // "GET url · parâmetro "x"" de relatório antigo
	CampoConta        ExprRegra `json:"campoConta"`        // campo de e-mail/usuário na recuperação de senha
	PaginaRecuperacao ExprRegra `json:"paginaRecuperacao"` // endereço da recuperação de senha
	TokenVolatil      ExprRegra `json:"tokenVolatil"`      // tokens/ids no texto (apagar só se tiver dígito)
	DivisaoFrases     ExprRegra `json:"divisaoFrases"`     // grupo 1 = pontuação, que fica na frase anterior
	Bloqueio          ExprRegra `json:"bloqueio"`          // página de bloqueio de firewall de aplicação (WAF)
	Espacos           ExprRegra `json:"espacos"`           //
}

type AssinaturaSegredo struct {
	Nome      string    `json:"nome"`
	Expressao ExprRegra `json:"expressao"`
}

type ArquivoExposto struct {
	Caminho    string    `json:"caminho"`
	Assinatura ExprRegra `json:"assinatura"`
	Tipo       string    `json:"tipo"` // id da falha no catálogo
}

type TempoMotor struct {
	Atraso   int      `json:"atraso"`   // segundos pedidos ao banco/servidor
	Marcador string   `json:"marcador"` // trocado pelos segundos nos payloads
	SQLi     []string `json:"sqli"`
	Comando  []string `json:"comando"`
}

// Firewall: cabeçalho de resposta que denuncia o firewall/CDN na frente do sistema.
type Firewall struct {
	Cabecalho string `json:"cabecalho"`
	Nome      string `json:"nome"`
}

// PrecisaoMotor: confirmações antes de relatar e detecção de testes barrados (ver motor.json).
type PrecisaoMotor struct {
	ConfirmacoesTempo int        `json:"confirmacoesTempo"`
	AmostrasBase      int        `json:"amostrasBase"`
	VariacaoFator     float64    `json:"variacaoFator"`
	BloqueioFracao    float64    `json:"bloqueioFracao"`
	BloqueioMinimo    int        `json:"bloqueioMinimo"`
	StatusBloqueio    []int      `json:"statusBloqueio"`
	NaoExiste         string     `json:"naoExiste"`        // nome de arquivo que não existe; {marca}
	SQLiErroControle  string     `json:"sqliErroControle"` // aspas fechadas: se não dá erro, o SQLi está confirmado
	Firewalls         []Firewall `json:"firewalls"`
}

type TLSMotor struct {
	ChaveRSAMinima int `json:"chaveRsaMinima"` // chave RSA do certificado abaixo disso: tls_chave_fraca
}

type CabecalhosMotor struct {
	Versao   []string `json:"versao"`   // mostram versão (versao_exposta)
	Servidor []string `json:"servidor"` // identificam o servidor (componentes)
	Metodos  []string `json:"metodos"`  // lista de métodos aceitos (OPTIONS)
}

type PayloadsMotor struct {
	MarcaPrefixo      string      `json:"marcaPrefixo"`
	XSS               string      `json:"xss"`
	XSSEco            string      `json:"xssEco"` // expressão; {marca} só tem letras e números
	SQLiErro          string      `json:"sqliErro"`
	SSTI              string      `json:"ssti"`
	SSTIEco           string      `json:"sstiEco"`
	SSTITrecho        string      `json:"sstiTrecho"`
	Redirecionamento  string      `json:"redirecionamento"`
	SSRFId            string      `json:"ssrfId"`
	SSRFResposta      string      `json:"ssrfResposta"`
	SSRFPortaVariavel string      `json:"ssrfPortaVariavel"`
	Travessia         []string    `json:"travessia"`
	CRLF              string      `json:"crlf"`
	CRLFCabecalho     string      `json:"crlfCabecalho"`
	SQLiBool          [][2]string `json:"sqliBool"` // [verdadeiro, falso]
	CorsOrigens       []string    `json:"corsOrigens"`
	GraphqlConsulta   string      `json:"graphqlConsulta"`
	GraphqlCaminhos   []string    `json:"graphqlCaminhos"`
	GraphqlNaPasta    string      `json:"graphqlNaPasta"`
	HostHeader        string      `json:"hostHeader"`
	HostEco           string      `json:"hostEco"` // expressão; {host} entra com regexp.QuoteMeta
	UsuarioFalso      string      `json:"usuarioFalso"`
	EmailFalso        string      `json:"emailFalso"`
	SenhaErrada       string      `json:"senhaErrada"`
	Sementes          []string    `json:"sementes"` // na raiz e na pasta do sistema
}

type LimitesMotor struct {
	RequisicoesSimultaneas int     `json:"requisicoesSimultaneas"`
	Redirecionamentos      int     `json:"redirecionamentos"`
	Relogins               int     `json:"relogins"`
	TentativasLogin        int     `json:"tentativasLogin"`
	LoginLentoMs           int     `json:"loginLentoMs"`
	TotpPassoMs            int     `json:"totpPassoMs"`
	TotpFolgaMs            int     `json:"totpFolgaMs"`
	Fila                   int     `json:"fila"`
	Lote                   int     `json:"lote"`
	PaginasLogadas         int     `json:"paginasLogadas"`
	Scripts                int     `json:"scripts"`
	RotasSemAutenticacao   int     `json:"rotasSemAutenticacao"`
	PaginasNavegador       int     `json:"paginasNavegador"`
	PaginasExtrasNavegador int     `json:"paginasExtrasNavegador"`
	PaginasControleAcesso  int     `json:"paginasControleAcesso"`
	DiferencaAcesso        float64 `json:"diferencaAcesso"`
	PastasListagem         int     `json:"pastasListagem"`
	Pontos                 int     `json:"pontos"`
	ParametrosPorPonto     int     `json:"parametrosPorPonto"`
	PontosReteste          int     `json:"pontosReteste"`
	TestesCegos            int     `json:"testesCegos"`
	CorpoMinimoBool        int     `json:"corpoMinimoBool"`
	BoolIgual              float64 `json:"boolIgual"`
	BoolDiferente          float64 `json:"boolDiferente"`
	TempoBaseFator         int     `json:"tempoBaseFator"`      // ms por segundo de Atraso: página normal mais rápida que isso
	TempoAtrasoFator       int     `json:"tempoAtrasoFator"`    // ms por segundo: o payload demorou pelo menos isso
	TempoDiferencaFator    int     `json:"tempoDiferencaFator"` // ms por segundo: diferença mínima contra espera 0
	SSRFEsperaMs           int     `json:"ssrfEsperaMs"`
	SSRFConexaoMs          int     `json:"ssrfConexaoMs"`
	SSRFIdMax              int     `json:"ssrfIdMax"`
	Evidencia              int     `json:"evidencia"`
	EvidenciaComponente    int     `json:"evidenciaComponente"`
	ChaveEvidencia         int     `json:"chaveEvidencia"`
	PistaLogin             int     `json:"pistaLogin"`
	TrechoAntes            int     `json:"trechoAntes"`
	TrechoDepois           int     `json:"trechoDepois"`
	SegredoMostra          int     `json:"segredoMostra"`
	SegredoJSMostra        int     `json:"segredoJsMostra"`
	FraseCorte             int     `json:"fraseCorte"`
}

type PacoteMotor struct {
	EsperaInicialMs int    `json:"esperaInicialMs"`
	EsperaVariavel  string `json:"esperaVariavel"`
	IntervaloHoras  int    `json:"intervaloHoras"`
	TempoLimiteMs   int    `json:"tempoLimiteMs"`
	MaxPacote       int64  `json:"maxPacote"`
	MaxArquivo      int64  `json:"maxArquivo"`
	MaxTotal        int64  `json:"maxTotal"`
	MaxProprio      int64  `json:"maxProprio"`
}

type RegrasMotor struct {
	Versao      int                 `json:"versao"`
	Notas       map[string]string   `json:"notas"`
	Expressoes  ExpressoesMotor     `json:"expressoes"`
	Segredos    []AssinaturaSegredo `json:"segredos"`
	SegredosJS  []AssinaturaSegredo `json:"segredosJs"`
	Arquivos    []ArquivoExposto    `json:"arquivos"`
	CaminhosAPI []string            `json:"caminhosApi"`
	Tempo       TempoMotor          `json:"tempo"`
	JWTSegredos []string            `json:"jwtSegredos"`
	TLS         TLSMotor            `json:"tls"`
	Cabecalhos  CabecalhosMotor     `json:"cabecalhos"`
	Payloads    PayloadsMotor       `json:"payloads"`
	MarcaBytes  int                 `json:"marcaBytes"`
	Limites     LimitesMotor        `json:"limites"`
	Precisao    PrecisaoMotor       `json:"precisao"`
	Pacote      PacoteMotor         `json:"pacote"`
	Mensagens   map[string]string   `json:"mensagens"`

	Comp RegrasComponentes `json:"-"` // motor-componentes.json
}

// Msg: a mensagem com {nome} trocados (pares nome, valor). Chave desconhecida devolve a própria chave.
func (m *RegrasMotor) Msg(chave string, pares ...string) string {
	t, ok := m.Mensagens[chave]
	if !ok {
		return chave
	}
	return Preencher(t, pares...)
}

// ComTempo: o payload de tempo com o marcador trocado pelos segundos.
func (m *RegrasMotor) ComTempo(payload string, segundos int) string {
	return strings.Replace(payload, m.Tempo.Marcador, strconv.Itoa(segundos), 1)
}

// Preencher troca {nome} por valor (pares nome, valor, nome, valor...). O que não está nos pares fica como está.
func Preencher(modelo string, pares ...string) string {
	if len(pares) == 0 {
		return modelo
	}
	troca := make([]string, 0, len(pares))
	for i := 0; i+1 < len(pares); i += 2 {
		troca = append(troca, "{"+pares[i]+"}", pares[i+1])
	}
	return strings.NewReplacer(troca...).Replace(modelo)
}

// ---------- Componentes (motor-componentes.json) ----------

// FaixaVersao: [desde, até, marcas]. "" em De = qualquer; "" em Ate = sem versão corrigida.
// Marcas: "i" = até inclusive; "x" = desde exclusive.
type FaixaVersao struct {
	De, Ate, Marcas string
}

func (f *FaixaVersao) UnmarshalJSON(b []byte) error {
	var a []*string
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	if len(a) < 2 {
		return fmt.Errorf("faixa de versão incompleta: %s", b)
	}
	*f = FaixaVersao{}
	if a[0] != nil {
		f.De = *a[0]
	}
	if a[1] != nil {
		f.Ate = *a[1]
	}
	if len(a) > 2 && a[2] != nil {
		f.Marcas = *a[2]
	}
	return nil
}

func (f FaixaVersao) MarshalJSON() ([]byte, error) {
	v := []any{nulo(f.De), nulo(f.Ate)}
	if f.Marcas != "" {
		v = append(v, f.Marcas)
	}
	return json.Marshal(v)
}

func nulo(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// FalhaConhecida: [CVE, gravidade, faixas, resumo, explorada na prática].
type FalhaConhecida struct {
	ID        string
	Sev       string
	Faixas    []FaixaVersao
	Resumo    string
	Explorada bool
}

func (f *FalhaConhecida) UnmarshalJSON(b []byte) error {
	var a []json.RawMessage
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	if len(a) < 3 {
		return fmt.Errorf("falha incompleta: %s", b)
	}
	*f = FalhaConhecida{}
	if err := json.Unmarshal(a[0], &f.ID); err != nil {
		return err
	}
	if err := json.Unmarshal(a[1], &f.Sev); err != nil {
		return err
	}
	if err := json.Unmarshal(a[2], &f.Faixas); err != nil {
		return err
	}
	if len(a) > 3 {
		json.Unmarshal(a[3], &f.Resumo)
	}
	if len(a) > 4 {
		json.Unmarshal(a[4], &f.Explorada)
	}
	return nil
}

func (f FalhaConhecida) MarshalJSON() ([]byte, error) {
	v := []any{f.ID, f.Sev, f.Faixas, f.Resumo}
	if f.Faixas == nil {
		v[2] = []FaixaVersao{}
	}
	if f.Explorada {
		v = append(v, true)
	}
	return json.Marshal(v)
}

// Ciclo: ramo e data em que parou de receber correções. SemData: acabou, mas a data não é conhecida.
type Ciclo struct {
	Ramo    string
	Ate     string
	SemData bool
}

// Ciclos: na ordem em que o JavaScript percorre o objeto (chaves que são número inteiro primeiro, em ordem
// crescente; depois as outras na ordem do arquivo). nil = sem ciclos.
type Ciclos []Ciclo

func (c *Ciclos) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" {
		*c = nil
		return nil
	}
	chaves, valores, err := ObjetoOrdenadoJS(b)
	if err != nil {
		return err
	}
	out := Ciclos{}
	for i, k := range chaves {
		var s string
		if string(bytes.TrimSpace(valores[i])) == "true" {
			out = append(out, Ciclo{Ramo: k, SemData: true})
			continue
		}
		if err := json.Unmarshal(valores[i], &s); err != nil {
			return fmt.Errorf("ciclo %s: %w", k, err)
		}
		out = append(out, Ciclo{Ramo: k, Ate: s})
	}
	*c = out
	return nil
}

func (c Ciclos) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("null"), nil
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, x := range c {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(x.Ramo)
		b.Write(k)
		b.WriteByte(':')
		if x.SemData {
			b.WriteString("true")
		} else {
			v, _ := json.Marshal(x.Ate)
			b.Write(v)
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ObjetoOrdenadoJS: chaves e valores de um objeto JSON na ordem de Object.entries do JavaScript
// (chave repetida: vale o último valor, na posição da primeira).
func ObjetoOrdenadoJS(b []byte) ([]string, []json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, fmt.Errorf("esperava um objeto")
	}
	var chaves []string
	pos := map[string]int{}
	var valores []json.RawMessage
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, nil, err
		}
		k := t.(string)
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, nil, err
		}
		if i, ja := pos[k]; ja {
			valores[i] = v
			continue
		}
		pos[k] = len(chaves)
		chaves = append(chaves, k)
		valores = append(valores, v)
	}
	idx := make([]int, len(chaves))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool {
		na, oka := indiceJS(chaves[idx[a]])
		nb, okb := indiceJS(chaves[idx[b]])
		if oka && okb {
			return na < nb
		}
		return oka && !okb
	})
	ck, cv := make([]string, len(idx)), make([]json.RawMessage, len(idx))
	for i, j := range idx {
		ck[i], cv[i] = chaves[j], valores[j]
	}
	return ck, cv, nil
}

// indiceJS: a chave é um índice de array no JavaScript ("0", "12"; não "012" nem "1.5").
func indiceJS(k string) (uint64, bool) {
	if k == "" || (len(k) > 1 && k[0] == '0') {
		return 0, false
	}
	n, err := strconv.ParseUint(k, 10, 64)
	if err != nil || n >= 4294967295 {
		return 0, false
	}
	return n, true
}

// AssinaturaVersao: onde a versão aparece. A versão é o primeiro grupo de captura não vazio.
// Com Depois: procura Expressao e, a partir do fim dela, Depois começando em até Janela caracteres
// (o RE2 não repete mais de 1000 vezes; no JavaScript era um único [^]{0,N}?).
type AssinaturaVersao struct {
	Expressao ExprRegra  `json:"expressao"`
	Depois    *ExprRegra `json:"depois,omitempty"`
	Janela    int        `json:"janela,omitempty"`
	Nota      string     `json:"nota,omitempty"`
}

func (a *AssinaturaVersao) UnmarshalJSON(b []byte) error {
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '"' {
		*a = AssinaturaVersao{}
		return a.Expressao.UnmarshalJSON(t)
	}
	type sem AssinaturaVersao
	var x sem
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	*a = AssinaturaVersao(x)
	return nil
}

// Versao: a versão achada no texto, ou "".
func (a *AssinaturaVersao) Versao(texto string) string {
	primeiro := func(s string, loc []int) string {
		for i := 2; i+1 < len(loc); i += 2 {
			if loc[i] >= 0 && loc[i+1] > loc[i] {
				return s[loc[i]:loc[i+1]]
			}
		}
		return ""
	}
	if a.Depois == nil || a.Depois.Regexp == nil {
		loc := a.Expressao.FindStringSubmatchIndex(texto)
		if loc == nil {
			return ""
		}
		return primeiro(texto, loc)
	}
	for _, loc := range a.Expressao.FindAllStringSubmatchIndex(texto, -1) {
		resto := texto[loc[1]:]
		d := a.Depois.FindStringSubmatchIndex(resto)
		if d == nil {
			return "" // nem depois desta cabeça há o resto: as próximas também não terão
		}
		if d[0] > a.Janela && unidadesUTF16(resto[:d[0]]) > a.Janela {
			continue
		}
		if v := primeiro(texto, loc); v != "" {
			return v
		}
		return primeiro(resto, d)
	}
	return ""
}

// unidadesUTF16: comprimento como o JavaScript conta (caracteres fora do plano básico valem 2).
func unidadesUTF16(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r >= 0x10000 {
			n++
		}
	}
	return n
}

type Componente struct {
	Chave         string            `json:"chave"`
	Nome          string            `json:"nome"`
	NPM           string            `json:"npm,omitempty"` // fonte OSV
	CPE           []string          `json:"cpe,omitempty"` // fonte NVD (fornecedor:produto)
	EOL           string            `json:"eol,omitempty"` // fonte endoflife.date
	Servidor      bool              `json:"servidor,omitempty"`
	SemSuporteSev string            `json:"semSuporteSev,omitempty"`
	Migrar        string            `json:"migrar,omitempty"`
	JS            *AssinaturaVersao `json:"js,omitempty"`
	URL           *AssinaturaVersao `json:"url,omitempty"`
	Cabecalho     *AssinaturaVersao `json:"cabecalho,omitempty"`
	Ciclos        Ciclos            `json:"ciclos,omitempty"`
	Falhas        []FalhaConhecida  `json:"falhas"`
}

// Assinatura: "js", "url" ou "cabecalho"; nil se o componente não é lido ali.
func (c *Componente) Assinatura(onde string) *AssinaturaVersao {
	switch onde {
	case "js":
		return c.JS
	case "url":
		return c.URL
	case "cabecalho":
		return c.Cabecalho
	}
	return nil
}

// FontesBase: de onde e como a base de falhas é baixada todo dia.
type FontesBase struct {
	Arquivo               string            `json:"arquivo"`
	Severidade            map[string]string `json:"severidade"`
	SeveridadePadrao      string            `json:"severidadePadrao"`
	PausaNvdMs            int               `json:"pausaNvdMs"`
	PausaNvdVariavel      string            `json:"pausaNvdVariavel"`
	NvdPorPagina          int               `json:"nvdPorPagina"`
	NvdMaxInicio          int               `json:"nvdMaxInicio"`
	OsvMaxPaginas         int               `json:"osvMaxPaginas"`
	TempoLimiteMs         int               `json:"tempoLimiteMs"`
	ValidadeHoras         int               `json:"validadeHoras"`
	ConferirHoras         int               `json:"conferirHoras"`
	EsperaInicialMs       int               `json:"esperaInicialMs"`
	EsperaInicialVariavel string            `json:"esperaInicialVariavel"`
	OsvEcossistema        string            `json:"osvEcossistema"`
	OsvTiposFaixa         []string          `json:"osvTiposFaixa"`
	CpePrefixo            string            `json:"cpePrefixo"`
	NvdRejeitada          ExprRegra         `json:"nvdRejeitada"`
	SemFim                string            `json:"semFim"`
	ResumoMax             int               `json:"resumoMax"`
	IDMax                 int               `json:"idMax"`
	UserAgent             string            `json:"userAgent"`
	NenhumaFonte          string            `json:"nenhumaFonte"`
}

type RegrasComponentes struct {
	Versao           int            `json:"versao"`
	NivelSev         map[string]int `json:"nivelSev"`
	MaxCVEs          int            `json:"maxCves"`
	FolgaSuporteDias int            `json:"folgaSuporteDias"`
	SemSuporteSev    struct {
		Servidor   string `json:"servidor"`
		Biblioteca string `json:"biblioteca"`
	} `json:"semSuporteSev"`
	LimiteSev   string            `json:"limiteSev"` // teto da gravidade com pacote de distribuição
	Tags        string            `json:"tags"`
	CWEs        []int             `json:"cwes"`
	Explorada   ExprRegra         `json:"explorada"` // o resumo já diz que foi explorada
	Textos      map[string]string `json:"textos"`
	Componentes []Componente      `json:"componentes"`
	Base        FontesBase        `json:"base"`
}

// Componente: pela chave, ou nil.
func (r *RegrasComponentes) Componente(chave string) *Componente {
	for i := range r.Componentes {
		if r.Componentes[i].Chave == chave {
			return &r.Componentes[i]
		}
	}
	return nil
}

// Texto: o texto com {nome} trocados.
func (r *RegrasComponentes) Texto(chave string, pares ...string) string {
	return Preencher(r.Textos[chave], pares...)
}

// ---------- Carregar e usar ----------

var motorAtual atomic.Pointer[RegrasMotor]

// Motor: as regras do motor em uso (as embutidas na primeira chamada).
func Motor() *RegrasMotor {
	if m := motorAtual.Load(); m != nil {
		return m
	}
	m, err := CarregarMotor("", "")
	if err != nil {
		panic("regras do motor embutidas inválidas: " + err.Error())
	}
	motorAtual.CompareAndSwap(nil, m)
	return motorAtual.Load()
}

// UsarMotor troca as regras do motor em uso.
func UsarMotor(m *RegrasMotor) { motorAtual.Store(m) }

// CarregarMotor: as embutidas; por cima, motor.json e motor-componentes.json da pasta (se houver; campo ausente
// fica com o valor embutido); depois soma os *.json de proprias (se não for vazio).
func CarregarMotor(pasta, proprias string) (*RegrasMotor, error) {
	m := &RegrasMotor{}
	for _, x := range []struct {
		nome    string
		destino any
	}{{"motor.json", m}, {"motor-componentes.json", &m.Comp}} {
		b, err := padrao.ReadFile("padrao/" + x.nome)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, x.destino); err != nil {
			return nil, fmt.Errorf("%s embutido: %w", x.nome, err)
		}
		if pasta == "" {
			continue
		}
		b, err = os.ReadFile(filepath.Join(pasta, x.nome))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		limparListas(reflect.ValueOf(x.destino).Elem(), b)
		if err := json.Unmarshal(b, x.destino); err != nil {
			return nil, fmt.Errorf("%s: %w", x.nome, err)
		}
	}
	if err := validarMotor(m); err != nil {
		return nil, err
	}
	if proprias != "" {
		if err := somarProprias(m, proprias); err != nil {
			return nil, err
		}
		if err := validarMotor(m); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// limparListas zera as listas que o arquivo traz (o json.Unmarshal reaproveitaria os itens antigos, misturando
// campos do embutido com os do arquivo). Estruturas e mapas são percorridos: o que o arquivo não traz fica.
func limparListas(v reflect.Value, b []byte) {
	if v.Kind() != reflect.Struct {
		return
	}
	var campos map[string]json.RawMessage
	if json.Unmarshal(b, &campos) != nil {
		return
	}
	for i := 0; i < v.NumField(); i++ {
		nome, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		raw, ok := campos[nome]
		if !ok || !v.Field(i).CanSet() {
			continue
		}
		switch f := v.Field(i); f.Kind() {
		case reflect.Slice:
			f.Set(reflect.Zero(f.Type()))
		case reflect.Struct:
			limparListas(f, raw)
		}
	}
}

var (
	reVersaoOK = regexp.MustCompile(`(?i)^\d+(?:\.\d+){0,3}[a-z]?$`)
	reRamoOK   = regexp.MustCompile(`^\d+(?:\.\d+){0,2}$`)
	reDataOK   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reMarcas   = regexp.MustCompile(`^[ix]{0,2}$`)
)

// VersaoValida: formato de versão aceito nas faixas (1, 1.2, 1.2.3, 1.2.3.4, com letra no fim como o OpenSSL).
func VersaoValida(v string) bool { return reVersaoOK.MatchString(v) }

func validarMotor(m *RegrasMotor) error {
	ve := reflect.ValueOf(m.Expressoes)
	for i := 0; i < ve.NumField(); i++ {
		if ve.Field(i).Interface().(ExprRegra).Regexp == nil {
			return fmt.Errorf("motor.json: falta a expressão %s", ve.Type().Field(i).Tag.Get("json"))
		}
	}
	for _, s := range append(append([]AssinaturaSegredo{}, m.Segredos...), m.SegredosJS...) {
		if s.Nome == "" || s.Expressao.Regexp == nil {
			return fmt.Errorf("motor.json: segredo sem nome ou expressão")
		}
	}
	for _, a := range m.Arquivos {
		if !strings.HasPrefix(a.Caminho, "/") || strings.Contains(a.Caminho, "..") || a.Assinatura.Regexp == nil || a.Tipo == "" {
			return fmt.Errorf("motor.json: arquivo inválido %q", a.Caminho)
		}
	}
	if m.TLS.ChaveRSAMinima <= 0 || m.Tempo.Atraso <= 0 || m.Tempo.Marcador == "" || m.MarcaBytes <= 0 || m.Payloads.MarcaPrefixo == "" ||
		m.Limites.RequisicoesSimultaneas <= 0 || m.Limites.Redirecionamentos <= 0 || len(m.Mensagens) == 0 {
		return fmt.Errorf("motor.json: faltam valores obrigatórios")
	}
	c := &m.Comp
	if c.Explorada.Regexp == nil || c.Base.NvdRejeitada.Regexp == nil || len(c.NivelSev) == 0 || c.MaxCVEs <= 0 || len(c.Textos) == 0 {
		return fmt.Errorf("motor-componentes.json: faltam valores obrigatórios")
	}
	for _, s := range []string{c.SemSuporteSev.Servidor, c.SemSuporteSev.Biblioteca, c.LimiteSev, c.Base.SeveridadePadrao} {
		if _, ok := c.NivelSev[s]; !ok {
			return fmt.Errorf("motor-componentes.json: gravidade desconhecida %q", s)
		}
	}
	vistas := map[string]bool{}
	for i := range c.Componentes {
		k := &c.Componentes[i]
		if k.Chave == "" || vistas[k.Chave] || k.Nome == "" {
			return fmt.Errorf("motor-componentes.json: componente sem chave/nome ou repetido (%q)", k.Chave)
		}
		vistas[k.Chave] = true
		if k.JS == nil && k.URL == nil && k.Cabecalho == nil {
			return fmt.Errorf("componente %s: sem assinatura (js, url ou cabecalho)", k.Chave)
		}
		for _, a := range []*AssinaturaVersao{k.JS, k.URL, k.Cabecalho} {
			if a == nil {
				continue
			}
			grupos := 0
			if a.Expressao.Regexp != nil {
				grupos = a.Expressao.NumSubexp()
			}
			if a.Depois != nil && a.Depois.Regexp != nil {
				grupos += a.Depois.NumSubexp()
			}
			if a.Expressao.Regexp == nil || grupos == 0 || (a.Depois != nil && a.Janela <= 0) {
				return fmt.Errorf("componente %s: assinatura sem grupo de versão", k.Chave)
			}
		}
		if k.SemSuporteSev != "" {
			if _, ok := c.NivelSev[k.SemSuporteSev]; !ok {
				return fmt.Errorf("componente %s: gravidade desconhecida %q", k.Chave, k.SemSuporteSev)
			}
		}
		for _, f := range k.Falhas {
			if err := validarFalha(c, f); err != nil {
				return fmt.Errorf("componente %s: %w", k.Chave, err)
			}
		}
		for _, x := range k.Ciclos {
			if !reRamoOK.MatchString(x.Ramo) || (!x.SemData && !reDataOK.MatchString(x.Ate)) {
				return fmt.Errorf("componente %s: ciclo inválido %q", k.Chave, x.Ramo)
			}
		}
	}
	return nil
}

func validarFalha(c *RegrasComponentes, f FalhaConhecida) error {
	if _, ok := c.NivelSev[f.Sev]; !ok || f.ID == "" || len(f.Faixas) == 0 {
		return fmt.Errorf("falha inválida %q", f.ID)
	}
	for _, fx := range f.Faixas {
		if (fx.De != "" && !VersaoValida(fx.De)) || (fx.Ate != "" && !VersaoValida(fx.Ate)) || !reMarcas.MatchString(fx.Marcas) {
			return fmt.Errorf("falha %s: faixa inválida", f.ID)
		}
	}
	return nil
}

// ---------- Regras próprias ----------

type regrasProprias struct {
	Comentario  string              `json:"comentario"`
	Segredos    []AssinaturaSegredo `json:"segredos"`
	SegredosJS  []AssinaturaSegredo `json:"segredosJs"`
	Arquivos    []ArquivoExposto    `json:"arquivos"`
	CaminhosAPI []string            `json:"caminhosApi"`
	JWTSegredos []string            `json:"jwtSegredos"`
	Tempo       struct {
		SQLi    []string `json:"sqli"`
		Comando []string `json:"comando"`
	} `json:"tempo"`
	Payloads struct {
		Travessia       []string `json:"travessia"`
		CorsOrigens     []string `json:"corsOrigens"`
		GraphqlCaminhos []string `json:"graphqlCaminhos"`
	} `json:"payloads"`
	Expressoes  map[string]string `json:"expressoes"`
	Componentes []Componente      `json:"componentes"`
}

func somarProprias(m *RegrasMotor, pasta string) error {
	ents, err := os.ReadDir(pasta)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	tipos := map[string]bool{}
	for _, a := range m.Arquivos {
		tipos[a.Tipo] = true
	}
	for _, e := range ents { // ReadDir já vem em ordem de nome
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if m.Pacote.MaxProprio > 0 && info.Size() > m.Pacote.MaxProprio {
			return fmt.Errorf("regras próprias %s: arquivo grande demais", e.Name())
		}
		b, err := os.ReadFile(filepath.Join(pasta, e.Name()))
		if err != nil {
			return err
		}
		var p regrasProprias
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(&p); err != nil {
			return fmt.Errorf("regras próprias %s: %w", e.Name(), err)
		}
		if err := somarUm(m, &p, tipos); err != nil {
			return fmt.Errorf("regras próprias %s: %w", e.Name(), err)
		}
	}
	return nil
}

func somarUm(m *RegrasMotor, p *regrasProprias, tipos map[string]bool) error {
	somaTextos := func(dst *[]string, novos []string) {
		tem := map[string]bool{}
		for _, x := range *dst {
			tem[x] = true
		}
		for _, x := range novos {
			if x != "" && !tem[x] {
				tem[x] = true
				*dst = append(*dst, x)
			}
		}
	}
	somaSegredos := func(dst *[]AssinaturaSegredo, novos []AssinaturaSegredo) error {
		for _, s := range novos {
			if s.Nome == "" || s.Expressao.Regexp == nil {
				return fmt.Errorf("segredo sem nome ou expressão")
			}
			repetido := false
			for _, x := range *dst {
				repetido = repetido || (x.Nome == s.Nome && x.Expressao.String() == s.Expressao.String())
			}
			if !repetido {
				*dst = append(*dst, s)
			}
		}
		return nil
	}
	if err := somaSegredos(&m.Segredos, p.Segredos); err != nil {
		return err
	}
	if err := somaSegredos(&m.SegredosJS, p.SegredosJS); err != nil {
		return err
	}
	for _, a := range p.Arquivos {
		if !strings.HasPrefix(a.Caminho, "/") || strings.Contains(a.Caminho, "..") || a.Assinatura.Regexp == nil || !tipos[a.Tipo] {
			return fmt.Errorf("arquivo inválido %q (caminho começa com /, assinatura e tipo conhecido)", a.Caminho)
		}
		repetido := false
		for _, x := range m.Arquivos {
			repetido = repetido || (x.Caminho == a.Caminho && x.Tipo == a.Tipo)
		}
		if !repetido {
			m.Arquivos = append(m.Arquivos, a)
		}
	}
	somaTextos(&m.CaminhosAPI, p.CaminhosAPI)
	somaTextos(&m.JWTSegredos, p.JWTSegredos)
	for _, x := range append(append([]string{}, p.Tempo.SQLi...), p.Tempo.Comando...) {
		if !strings.Contains(x, m.Tempo.Marcador) {
			return fmt.Errorf("payload de tempo sem o marcador %s: %q", m.Tempo.Marcador, x)
		}
	}
	somaTextos(&m.Tempo.SQLi, p.Tempo.SQLi)
	somaTextos(&m.Tempo.Comando, p.Tempo.Comando)
	somaTextos(&m.Payloads.Travessia, p.Payloads.Travessia)
	somaTextos(&m.Payloads.CorsOrigens, p.Payloads.CorsOrigens)
	somaTextos(&m.Payloads.GraphqlCaminhos, p.Payloads.GraphqlCaminhos)

	ve := reflect.ValueOf(&m.Expressoes).Elem()
	nomes := make([]string, 0, len(p.Expressoes))
	for k := range p.Expressoes {
		nomes = append(nomes, k)
	}
	sort.Strings(nomes)
	for _, nome := range nomes {
		achou := false
		for i := 0; i < ve.NumField(); i++ {
			if ve.Type().Field(i).Tag.Get("json") != nome {
				continue
			}
			achou = true
			atual := ve.Field(i).Addr().Interface().(*ExprRegra)
			extra, err := regexp.Compile(p.Expressoes[nome])
			if err != nil {
				return fmt.Errorf("expressão %s: %w", nome, err)
			}
			if atual.NumSubexp() > 0 || extra.NumSubexp() > 0 {
				return fmt.Errorf("expressão %s: só dá para somar expressões sem grupos de captura", nome)
			}
			atual.Regexp = regexp.MustCompile("(?:" + atual.String() + ")|(?:" + extra.String() + ")")
		}
		if !achou {
			return fmt.Errorf("expressão desconhecida %q", nome)
		}
	}

	for _, pc := range p.Componentes {
		if pc.Chave == "" {
			return fmt.Errorf("componente sem chave")
		}
		if k := m.Comp.Componente(pc.Chave); k != nil {
			tem := map[string]bool{}
			for _, f := range k.Falhas {
				tem[f.ID] = true
			}
			for _, f := range pc.Falhas {
				if err := validarFalha(&m.Comp, f); err != nil {
					return fmt.Errorf("componente %s: %w", pc.Chave, err)
				}
				if !tem[f.ID] {
					tem[f.ID] = true
					k.Falhas = append(k.Falhas, f)
				}
			}
			for _, novo := range pc.Ciclos {
				trocou := false
				for i := range k.Ciclos {
					if k.Ciclos[i].Ramo == novo.Ramo {
						k.Ciclos[i], trocou = novo, true
					}
				}
				if !trocou {
					k.Ciclos = append(k.Ciclos, novo)
				}
			}
			continue
		}
		if pc.Falhas == nil {
			pc.Falhas = []FalhaConhecida{}
		}
		m.Comp.Componentes = append(m.Comp.Componentes, pc)
	}
	return nil
}
