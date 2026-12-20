package motor

// ---------- Varredura completa (o varrer do scanner.js) ----------
//
// API exportada:
//
//	Varrer(ctx, OpcoesVarrer) (Resultado, error)   // a varredura inteira, o reteste de uma falha ou só o login (SoLogin)
//	  (Resultado).Campos() map[string]any            // os campos que o JavaScript mesclava na varredura (Object.assign)
//
// O conhecimento (expressões, payloads, mensagens, limites) vem de regras.Motor(); os textos das falhas, de
// regras.Atual(). Cancelar o ctx para tudo: as requisições voltam nil e Varrer devolve o erro do ctx.
// Arquivos: v_tipos.go (tipos e ajudantes), v_varrer.go (o roteiro), v_login.go (requisições, cookies e login),
// v_rastrear.go (rastreamento, análise passiva, API e navegador), v_ativos.go (arquivos expostos, .js,
// testes nos parâmetros, SSRF, recuperação de senha e Nuclei).

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// Credencial: login automático do sistema (o loginDe do JavaScript). Totp: segredo do app autenticador ("" = sem).
type Credencial struct {
	URL       string
	Usuario   string
	Senha     string
	Totp      string
	Navegador bool // entrar pelo navegador (SSO e telas montadas por JavaScript)
}

// Modos do navegador (o navegador: true | 'auto' | false do JavaScript).
const (
	NavegadorAuto   = "auto"   // só se alguma página parecer montada por JavaScript
	NavegadorSempre = "sempre" // abre sempre
	NavegadorNunca  = "nunca"
)

// Reteste: refaz só a checagem de uma falha, nos locais (itens) onde ela apareceu.
type Reteste struct {
	ID    string
	Itens []banco.Achado
}

type OpcoesVarrer struct {
	Perfil     string // chave de regras.Atual().Perfis ("" ou desconhecido = padrao)
	Alvo       string // onde a varredura começa
	Base       string // endereço do sistema: a varredura não sai desse caminho ("" = Alvo)
	Login      *Credencial
	Login2     *Credencial // usuário comum (controle de acesso entre perfis): só Usuario e Senha
	Cabecalhos map[string]string
	MaxPaginas int // 0 = 80
	TestarPost bool
	// TestarForca: limite de tentativas de login (com usuário que não existe) e enumeração de usuários.
	TestarForca bool
	Inseguro    bool // aceita certificado que não confere
	SoLogin     bool // só faz o login e devolve a Sessao
	Reteste     *Reteste
	OpenAPI     string // endereço da especificação ("" = procura nos caminhos comuns)
	Navegador   string // NavegadorAuto ("" também), NavegadorSempre ou NavegadorNunca
	Rede        string // RedeInterna, RedeExterna ou "" (descobre: todos os IPs do endereço internos = rede interna)
	// Injetáveis nos testes: DNS (e-mail e tomada), página do provedor (tomada) e portas (nil = as das regras,
	// que nunca testam a própria máquina).
	DNS    Resolvedor
	Buscar Buscador
	Portas []regras.PortaServico
	// AoProgredir: a cada fase, com uma cópia dos achados até ali.
	AoProgredir func(fase string, achados []banco.Achado)
	// AoPedir: a cada requisição ao sistema (status 0 = sem resposta), para o diário da tela de andamento.
	AoPedir func(metodo, endereco string, status int, duracao time.Duration)
}

// Sessao: resultado de um login ({ ok, detalhe } no JavaScript). Também serve para a API e o navegador.
type Sessao struct {
	Ok      bool   `json:"ok"`
	Detalhe string `json:"detalhe"`
}

type Resultado struct {
	Achados    []banco.Achado
	Paginas    int
	Parametros int
	UsouNuclei *bool   // nil = perfil sem Nuclei
	Sessao     *Sessao // nil = sem login
	Sessao2    *Sessao // só com Login2
	API        *Sessao // só se procurou/leu especificação
	Navegador  *Sessao // só se abriu o navegador
	Precisao   *banco.Precisao
	Superficie []string // "MÉTODO /caminho (parâmetros)": o mapa do sistema, sem valores (para a IA)
	temLogin2  bool
}

// Campos: o que o JavaScript mesclava na varredura (Object.assign(v, r)); nil = apagar o campo.
func (r Resultado) Campos() map[string]any {
	achados := r.Achados
	if achados == nil {
		achados = []banco.Achado{}
	}
	m := map[string]any{"achados": achados, "paginas": r.Paginas, "parametros": r.Parametros, "sessao": nil}
	if r.UsouNuclei != nil {
		m["usouNuclei"] = *r.UsouNuclei
	}
	if r.Sessao != nil {
		m["sessao"] = r.Sessao
	}
	if r.temLogin2 {
		m["sessao2"] = nil
		if r.Sessao2 != nil {
			m["sessao2"] = r.Sessao2
		}
	}
	if r.API != nil {
		m["api"] = r.API
	}
	if r.Navegador != nil {
		m["navegador"] = r.Navegador
	}
	if r.Precisao != nil {
		m["precisao"] = r.Precisao
	}
	if len(r.Superficie) > 0 {
		m["superficie"] = r.Superficie
	}
	return m
}

// ---------- Ponto de teste (parâmetro de uma página ou campo de um corpo JSON) ----------

type vPonto struct {
	Metodo string
	URL    string
	Params Campos
	Corpo  *ObjetoJson // corpo JSON original (JSON)
	JSON   bool
	Nome   string // só no ponto guardado no achado
}

// jsonAchado: o "ponto" do achado, como o JavaScript gravava ({ metodo, url, params, nome, json?, corpo? }).
func (p vPonto) jsonAchado(nome string) []byte {
	o := NovoObjetoJson()
	o.Definir("metodo", p.Metodo)
	o.Definir("url", p.URL)
	pa := NovoObjetoJson()
	for _, c := range p.Params {
		pa.Definir(c.Nome, c.Valor)
	}
	o.Definir("params", pa)
	o.Definir("nome", nome)
	if p.JSON {
		o.Definir("json", true)
		var c any
		if p.Corpo != nil {
			c = p.Corpo
		}
		o.Definir("corpo", c)
	}
	b, _ := o.MarshalJSON()
	return b
}

// vPontoDe: o ponto guardado num achado (nil se não tem ou está estragado).
func vPontoDe(raw []byte) *vPonto {
	if len(raw) == 0 {
		return nil
	}
	v, err := LerJson(raw)
	o, _ := v.(*ObjetoJson)
	if err != nil || o == nil {
		return nil
	}
	p := &vPonto{Metodo: m2TextoJs(o.Pegar("metodo")), URL: m2TextoJs(o.Pegar("url")), JSON: m2Verdadeiro(o.Pegar("json"))}
	if pa, _ := o.Pegar("params").(*ObjetoJson); pa != nil {
		for _, k := range pa.Chaves() {
			p.Params.Definir(k, m2TextoJs(pa.Pegar(k)))
		}
	}
	if c, _ := o.Pegar("corpo").(*ObjetoJson); c != nil {
		p.Corpo = c
	}
	if n, tem := o.Valor("nome"); tem && n != nil {
		p.Nome = m2TextoJs(n)
	}
	return p
}

// ---------- Endereços (o new URL() do JavaScript) ----------

func vURL(ref, base string) *url.URL {
	u, ok := m2ParseURL(ref, base)
	if !ok {
		return nil
	}
	return u
}

// vCaminho: o url.pathname (codificado).
func vCaminho(u *url.URL) string { return u.EscapedPath() }

// vBusca: o url.search ("" se não tem consulta).
func vBusca(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	return "?" + u.RawQuery
}

// vSemConsulta: o endereço com u.search = ”.
func vSemConsulta(u *url.URL) string {
	c := *u
	c.RawQuery, c.ForceQuery = "", false
	return c.String()
}

// vComConsulta: u.search = new URLSearchParams(params) (sem "?" se não há parâmetros).
func vComConsulta(endereco string, params Campos) string {
	u := vURL(endereco, "")
	if u == nil {
		return endereco
	}
	c := *u
	c.RawQuery, c.ForceQuery = vFormulario(params), false
	return c.String()
}

// vDecodificar: o decodificador do application/x-www-form-urlencoded (+ vira espaço; %XX inválido fica).
func vDecodificar(s string) string {
	s = strings.ReplaceAll(s, "+", " ")
	if !strings.Contains(s, "%") {
		return s
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && vHex(s[i+1]) >= 0 && vHex(s[i+2]) >= 0 {
			b = append(b, byte(vHex(s[i+1])<<4|vHex(s[i+2])))
			i += 2
			continue
		}
		b = append(b, s[i])
	}
	return m2Utf8(b)
}

func vHex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c-'a') + 10
	case 'A' <= c && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// vParesConsulta: os pares do URLSearchParams, na ordem e com repetidos.
func vParesConsulta(consulta string) []Campo {
	var out []Campo
	for _, p := range strings.Split(strings.TrimPrefix(consulta, "?"), "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		out = append(out, Campo{vDecodificar(k), vDecodificar(v)})
	}
	return out
}

// vParametros: Object.fromEntries(new URLSearchParams(consulta)).
func vParametros(consulta string) Campos {
	var c Campos
	for _, p := range vParesConsulta(consulta) {
		c.Definir(p.Nome, p.Valor)
	}
	return c
}

// vFormulario: new URLSearchParams(params).toString().
func vFormulario(params Campos) string {
	const hex = "0123456789ABCDEF"
	cod := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '*' || c == '-' || c == '.' || c == '_':
				b.WriteByte(c)
			case c == ' ':
				b.WriteByte('+')
			default:
				b.WriteByte('%')
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&15])
			}
		}
		return b.String()
	}
	partes := make([]string, 0, len(params))
	for _, c := range params {
		partes = append(partes, cod(c.Nome)+"="+cod(c.Valor))
	}
	return strings.Join(partes, "&")
}

// vJuntar: {...a, ...b} de dois objetos de texto.
func vJuntar(a Campos, b ...Campo) Campos {
	out := append(Campos{}, a...)
	for _, c := range b {
		out.Definir(c.Nome, c.Valor)
	}
	return out
}

// vNomes: os nomes em ordem (o sort() do JavaScript), juntos com vírgula (array virando texto).
func vNomesOrdenados(nomes []string) string {
	l := append([]string{}, nomes...)
	sort.Strings(l)
	return strings.Join(l, ",")
}

func (c Campos) nomes() []string {
	out := make([]string, len(c))
	for i, x := range c {
		out[i] = x.Nome
	}
	return out
}

// ---------- Texto como o JavaScript conta ----------

// vIndice16: o índice em unidades UTF-16 do byte i de s.
func vIndice16(s string, i int) int { return m2Tam16(s[:max(0, min(i, len(s)))]) }

// vFatia16: s.slice(de, ate) do JavaScript (unidades UTF-16; ate < 0 = até o fim).
func vFatia16(s string, de, ate int) string {
	u := utf16.Encode([]rune(s))
	if ate < 0 || ate > len(u) {
		ate = len(u)
	}
	de = max(0, min(de, ate))
	return string(utf16.Decode(u[de:ate]))
}

// ---------- Conjuntos e mapas com ordem (Set e Map do JavaScript) ----------

type vConjunto struct {
	ordem []string
	tem   map[string]bool
}

func novoConjunto() *vConjunto { return &vConjunto{tem: map[string]bool{}} }

func (c *vConjunto) Por(s string) bool {
	if c.tem[s] {
		return false
	}
	c.tem[s] = true
	c.ordem = append(c.ordem, s)
	return true
}

func (c *vConjunto) Tem(s string) bool { return c.tem[s] }
func (c *vConjunto) Tam() int          { return len(c.ordem) }

// vPote: cookies como um navegador (Map do JavaScript: nome → valor, na ordem em que chegaram).
type vPote struct {
	mu    sync.Mutex
	nomes []string
	vals  map[string]string
}

func novoPote() *vPote { return &vPote{vals: map[string]string{}} }

func (p *vPote) Por(nome, valor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.vals[nome]; !ok {
		p.nomes = append(p.nomes, nome)
	}
	p.vals[nome] = valor
}

func (p *vPote) Tirar(nome string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.vals[nome]; !ok {
		return
	}
	delete(p.vals, nome)
	for i, n := range p.nomes {
		if n == nome {
			p.nomes = append(p.nomes[:i:i], p.nomes[i+1:]...)
			break
		}
	}
}

func (p *vPote) Limpar() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nomes, p.vals = nil, map[string]string{}
}

// Lista: os pares na ordem.
func (p *vPote) Lista() [][2]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][2]string, len(p.nomes))
	for i, n := range p.nomes {
		out[i] = [2]string{n, p.vals[n]}
	}
	return out
}

// Copia: new Map(jar).
func (p *vPote) Copia() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]string, len(p.vals))
	for k, v := range p.vals {
		out[k] = v
	}
	return out
}

// vItoa: número como texto.
func vItoa(n int) string { return strconv.Itoa(n) }
