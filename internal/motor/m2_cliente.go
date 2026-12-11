package motor

// ---------- Parte M2 do motor: cliente HTTP, HTML, JWT, TLS, Nuclei, OpenAPI, nomes, portas, tomada e e-mail ----------
//
// O conhecimento (cabeçalhos, cifras e bytes do ClientHello, portas, provedores de nuvem, caminhos de API, regex)
// está em regras/padrao/rede.json (regras.Rede()); aqui só o motor. Equivale ao scanner.js nas partes indicadas.
//
// API exportada (para quem montar o Varrer):
//
//	Limitador(n int) *Limite                                         // no máximo n ao mesmo tempo
//	  (*Limite).Fazer(fn func())
//	ComLimite[T](l *Limite, fn func() T) T
//	Pedir(ctx, url string, op OpcoesPedido) *Resposta                // nil = não conectou (o pedir do JS); não segue redirecionamento
//	  (*Resposta).Cabecalho(nome) string                             // Headers.get: valores repetidos juntos com ", "
//	  (*Resposta).EhHtml() bool
//	Attr(s, nome string) (string, bool)                              // atributo de uma tag (com &amp; → &)
//	Links(html, base string) []string                                // href/src/action, resolvidos, sem repetir, na ordem
//	Formularios(html, base string) []Formulario
//	TextoComparavel(r *Resposta, enviados ...string) string
//	RespostasDiferentes(a, b *Resposta, enviados ...string) *Diferenca // nil = as duas dizem a mesma coisa
//	AnalisarJwt(tok string) string                                   // "" = nada; senão o motivo do jwt_fraco
//	ResolverURL(ref, base string) (string, bool)                     // new URL(ref, base).href
//
//	PrazoCertificado(cert *x509.Certificate, agora time.Time) Prazo
//	ConectarTls(ctx, host string, porta int) *ConexaoTls             // nil = não conectou
//	CertificadoDe(ctx, endereco string) *Certificado                 // nil = não é https
//	SondarTls(ctx, host string, porta int, sonda string) (bool, string) // "antigo", "cifraFraca", "semPfs": aceitou? e a cifra
//
//	Nuclei(ctx, alvo string, cabecalhos [][2]string, add func(AchadoNuclei), template string) bool
//	AcharNuclei() string
//
//	CaminhosApi() []string
//	LerJson(b []byte) (any, error)                                   // objetos viram *ObjetoJson (ordem do JavaScript)
//	ExemploDe(spec, esquema any) any
//	RotasDaApi(spec any, urlSpec string) []RotaApi
//
//	DominioOk(dominio string) bool
//	NomeEsquecido(prefixo string) bool
//	DescobrirNomes(ctx, dominio string, dns Resolvedor) ([]NomeDescoberto, error) // dns nil = o do sistema
//	Conversar(ctx, host string, porta int, envio string) (string, bool)
//	ConferirPortas(ctx, host string, lista []regras.PortaServico) []AchadoRede // lista nil = a das regras
//	RiscoTomada(ctx, nome string, dns Resolvedor, buscar Buscador) *Tomada     // nil = sem risco
//	DominioDeEmail(host string) string
//	AvaliarEmail(dominio string, txt, dmarc [][]string, mx []Mx) []AchadoRede
//	ConferirEmail(ctx, host string, dns Resolvedor) []AchadoRede
//
// Resolvedor (DNS injetável, como o parâmetro dns do JavaScript): ResolvedorSistema{} usa o do sistema;
// erros ErrDnsNaoExiste (ENOTFOUND) e ErrDnsSemDados (ENODATA).

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"hash"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Limitador ----------

// Limite: no máximo n tarefas ao mesmo tempo.
type Limite struct{ vagas chan struct{} }

func Limitador(n int) *Limite { return &Limite{vagas: make(chan struct{}, max(n, 1))} }

func (l *Limite) Fazer(fn func()) {
	l.vagas <- struct{}{}
	defer func() { <-l.vagas }()
	fn()
}

// ComLimite: Fazer com valor de volta.
func ComLimite[T any](l *Limite, fn func() T) (v T) {
	l.Fazer(func() { v = fn() })
	return
}

// ---------- Pedir ----------

type OpcoesPedido struct {
	Metodo     string            // "" = GET
	Cabecalhos map[string]string // substituem os padrões (sem diferença de maiúsculas)
	Corpo      *string           // nil = sem corpo; com corpo, o tipo padrão é de formulário
	Inseguro   bool              // aceita certificado que não confere (certificado interno)
}

type Resposta struct {
	URL        string
	Status     int
	Cabecalhos http.Header
	Corpo      string
}

// Cabecalho: como o Headers.get do JavaScript (valores repetidos juntos com ", "); "" se não veio.
func (r *Resposta) Cabecalho(nome string) string {
	if r == nil {
		return ""
	}
	return strings.Join(r.Cabecalhos.Values(nome), ", ")
}

// EhHtml: o tipo da resposta diz html.
func (r *Resposta) EhHtml() bool {
	return strings.Contains(strings.ToLower(r.Cabecalho("content-type")), "html")
}

var (
	m2TransportesUma sync.Once
	m2Transportes    [2]*http.Transport
)

// m2ConfigTls: conferindo, confere como o navegador (completa a cadeia pelo AIA); inseguro, aceita qualquer um.
func m2ConfigTls(inseguro bool) *tls.Config {
	if inseguro {
		return &tls.Config{InsecureSkipVerify: true}
	}
	return &tls.Config{InsecureSkipVerify: true, VerifyConnection: m2ConferirConexao}
}

// m2Cliente: um transporte para cada modo (conferindo ou não o certificado). Como o http do Node: só HTTP/1.1,
// sem proxy, sem pedir compressão e sem seguir redirecionamento.
func m2Cliente(inseguro bool) *http.Client {
	m2TransportesUma.Do(func() {
		for i := range m2Transportes {
			m2Transportes[i] = &http.Transport{
				DialContext:         (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext,
				TLSClientConfig:     m2ConfigTls(i == 1),
				DisableCompression:  true,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     30 * time.Second,
			}
		}
	})
	t := m2Transportes[0]
	if inseguro {
		t = m2Transportes[1]
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Pedir: uma requisição com os cabeçalhos de navegador da Sonda. nil = endereço inválido, não conectou ou
// passou o tempo sem resposta. O tempo (15 s) é de silêncio: cada pedaço do corpo que chega renova o prazo;
// se parar no meio do corpo, devolve o que chegou. Corpo cortado em 2 MB.
func Pedir(ctx context.Context, endereco string, op OpcoesPedido) *Resposta {
	cli := regras.Rede().Cliente
	u, ok := m2ParseURL(endereco, "")
	if !ok || (u.Scheme != "http" && u.Scheme != "https") {
		return nil
	}
	metodo := op.Metodo
	if metodo == "" {
		metodo = http.MethodGet
	}
	var corpo io.Reader
	if op.Corpo != nil {
		corpo = strings.NewReader(*op.Corpo)
	}
	ctx2, parar := context.WithCancel(ctx)
	defer parar()
	silencio := time.Duration(cli.TempoMs) * time.Millisecond
	relogio := time.AfterFunc(silencio, parar)
	defer relogio.Stop()

	req, err := http.NewRequestWithContext(ctx2, metodo, u.String(), corpo)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", cli.Agente)
	req.Header.Set("Accept", cli.Aceitar)
	req.Header.Set("Accept-Language", cli.Idioma)
	if op.Corpo != nil {
		req.Header.Set("Content-Type", cli.TipoFormulario)
	}
	for k, v := range op.Cabecalhos {
		switch strings.ToLower(k) {
		case "host":
			req.Host = v
		case "content-length":
		default:
			req.Header.Set(k, v)
		}
	}
	resp, err := m2Cliente(op.Inseguro).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var buf []byte
	pedaco := make([]byte, 32*1024)
	for len(buf) < cli.MaxCorpo {
		relogio.Reset(silencio)
		n, err := resp.Body.Read(pedaco[:min(len(pedaco), cli.MaxCorpo-len(buf))])
		buf = append(buf, pedaco[:n]...)
		if err != nil {
			if ctx.Err() != nil {
				return nil // cancelada: o JavaScript também larga a resposta
			}
			break
		}
	}
	return &Resposta{URL: endereco, Status: resp.StatusCode, Cabecalhos: resp.Header, Corpo: m2Utf8(buf)}
}

// ResolverURL: new URL(ref, base).href ("" em base = ref absoluto).
func ResolverURL(ref, base string) (string, bool) { return m2URL(ref, base) }

// ---------- HTML ----------

var (
	m2AttrCache sync.Map // nome → *regexp.Regexp
	m2ReLinks   = regexp.MustCompile(`(?i)(?:href|src|action)` + m2S + `*=` + m2S + `*["']([^"'#]+)`)
	m2ReForm    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	m2ReCampo   = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b([^>]*)>`)
	m2ReMarcado = regexp.MustCompile(`(?i)(?:^|` + m2S + `)checked\b`)
)

// Attr: valor do atributo n na tag s (entre aspas duplas, simples ou sem aspas); &amp; vira &.
func Attr(s, n string) (string, bool) {
	re, ok := m2AttrCache.Load(n)
	if !ok {
		re, _ = m2AttrCache.LoadOrStore(n, regexp.MustCompile(`(?i)(?:^|`+m2S+`)`+regexp.QuoteMeta(n)+m2S+`*=`+m2S+`*(?:"([^"]*)"|'([^']*)'|([^\t\n\v\f\r >\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+))`))
	}
	m := re.(*regexp.Regexp).FindStringSubmatchIndex(s)
	if m == nil {
		return "", false
	}
	for g := 1; g <= 3; g++ {
		if m[2*g] >= 0 {
			return strings.ReplaceAll(s[m[2*g]:m[2*g+1]], "&amp;", "&"), true
		}
	}
	return "", false
}

// Links: endereços de href, src e action, já resolvidos, sem repetir e na ordem em que aparecem.
func Links(html, base string) []string {
	var out []string
	visto := map[string]bool{}
	for _, m := range m2ReLinks.FindAllStringSubmatch(html, -1) {
		if u, ok := m2URL(strings.ReplaceAll(m[1], "&amp;", "&"), base); ok && !visto[u] {
			visto[u] = true
			out = append(out, u)
		}
	}
	return out
}

// Campo: um nome e valor, na ordem de um objeto do JavaScript (Campos).
type Campo struct{ Nome, Valor string }

// Campos: como um objeto do JavaScript: nomes que são índices (0, 1, 2...) primeiro e em ordem, depois os demais
// na ordem em que entraram; nome repetido troca o valor e fica no lugar.
type Campos []Campo

func (c Campos) Valor(nome string) (string, bool) {
	for _, x := range c {
		if x.Nome == nome {
			return x.Valor, true
		}
	}
	return "", false
}

func (c *Campos) Definir(nome, valor string) {
	for i := range *c {
		if (*c)[i].Nome == nome {
			(*c)[i].Valor = valor
			return
		}
	}
	*c = append(*c, Campo{nome, valor})
	if n, ok := m2Indice(nome); ok { // sobe para junto dos outros índices
		i := len(*c) - 1
		for i > 0 {
			ant, eh := m2Indice((*c)[i-1].Nome)
			if eh && ant < n {
				break
			}
			(*c)[i], (*c)[i-1] = (*c)[i-1], (*c)[i]
			i--
		}
	}
}

// m2Indice: o nome é um índice de array do JavaScript ("0", "12"; não "01" nem "-1").
func m2Indice(s string) (uint64, bool) {
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + uint64(s[i]-'0')
	}
	return n, n < 1<<32-1
}

type Formulario struct {
	Metodo   string // GET, POST...
	Acao     string // endereço resolvido
	Campos   Campos
	TemSenha bool
	Senha    string // nome do campo de senha ("" = não tem)
	Usuario  string // nome do campo do usuário
	Codigo   string // nome do campo do código de verificação (2 fatores)
}

// Formularios: os <form> da página, com os campos que o navegador enviaria e um valor de exemplo em cada um.
func Formularios(html, base string) []Formulario {
	rf := regras.Rede().Formularios
	var out []Formulario
	for _, m := range m2ReForm.FindAllStringSubmatch(html, -1) {
		a, _ := Attr(m[1], "action")
		if a == "" {
			a = base
		}
		acao, ok := m2URL(a, base)
		if !ok {
			continue
		}
		f := Formulario{Acao: acao}
		for _, i := range m2ReCampo.FindAllStringSubmatch(m[2], -1) {
			nome, _ := Attr(i[1], "name")
			if nome == "" {
				continue
			}
			tipo, _ := Attr(i[1], "type")
			if tipo == "" {
				tipo = "text"
			}
			tipo = strings.ToLower(tipo)
			switch tipo {
			case "submit", "button", "image", "file", "reset":
				continue
			}
			marcavel := tipo == "checkbox" || tipo == "radio"
			if marcavel && !m2ReMarcado.MatchString(i[1]) {
				continue // desmarcado: o navegador não envia
			}
			if _, ja := f.Campos.Valor(nome); tipo == "radio" && ja {
				continue
			}
			valor, tem := Attr(i[1], "value")
			if !tem {
				switch {
				case marcavel:
					valor = rf.ValorMarcado
				case tipo == "email":
					valor = rf.ValorEmail
				case tipo == "number":
					valor = rf.ValorNumero
				default:
					valor = rf.ValorTexto
				}
			}
			f.Campos.Definir(nome, valor)
			if tipo == "password" && f.Senha == "" {
				f.Senha = nome
			}
			if (tipo == "text" || tipo == "number" || tipo == "tel") && f.Codigo == "" && !rf.ReNaoCodigo.MatchString(nome) {
				ac, _ := Attr(i[1], "autocomplete")
				if rf.ReAutocomplete.MatchString(ac) || rf.ReCodigo.MatchString(nome) {
					f.Codigo = nome
				}
			}
			// campo do usuário: o primeiro de texto, preferindo nomes como login/usuario/email/cpf
			if (tipo == "text" || tipo == "email" || tipo == "tel") && (f.Usuario == "" || rf.ReUsuario.MatchString(nome) && !rf.ReUsuario.MatchString(f.Usuario)) {
				f.Usuario = nome
			}
		}
		f.TemSenha = f.Senha != ""
		met, _ := Attr(m[1], "method")
		if met == "" {
			met = "get"
		}
		f.Metodo = strings.ToUpper(met)
		out = append(out, f)
	}
	return out
}

// ---------- Comparar respostas ----------

var (
	m2ReSemCodigo = regexp.MustCompile(`(?is)<script.*?</script>|<style.*?</style>|<input[^>]*>`)
	m2ReTag       = regexp.MustCompile(`<[^>]+>`)
	m2ReEntidade  = regexp.MustCompile(`(?i)&[a-z#0-9]+;`)
	m2ReEspacos   = regexp.MustCompile(m2S + `+`)
	m2RePalavra   = regexp.MustCompile(`[A-Za-z0-9_-]+`)
)

// TextoComparavel: texto visível de uma resposta, sem tokens (CSRF, ids) nem os valores enviados: para comparar duas respostas.
func TextoComparavel(r *Resposta, enviados ...string) string {
	t := ""
	if r != nil {
		t = r.Corpo
	}
	t = m2ReSemCodigo.ReplaceAllString(t, " ")
	t = m2ReTag.ReplaceAllString(t, " ")
	t = m2ReEntidade.ReplaceAllString(t, " ")
	for _, v := range enviados {
		if v != "" {
			t = strings.ReplaceAll(t, v, " ")
		}
	}
	// No JavaScript: \b(?=[a-z0-9_-]*\d)[a-z0-9_-]{8,}\b (o RE2 não tem lookahead). Dentro de cada sequência de
	// letras, dígitos, _ e -, a palavra vai do primeiro ao último caractere que não é hífen; some se tiver
	// 8 ou mais caracteres e algum dígito.
	t = m2RePalavra.ReplaceAllStringFunc(t, func(s string) string {
		ini := strings.IndexFunc(s, func(r rune) bool { return r != '-' })
		if ini < 0 {
			return s
		}
		fim := strings.LastIndexFunc(s, func(r rune) bool { return r != '-' }) + 1
		p := s[ini:fim]
		if len(p) < 8 || !strings.ContainsAny(p, "0123456789") {
			return s
		}
		return s[:ini] + " " + s[fim:]
	})
	return m2Trim(m2ReEspacos.ReplaceAllString(t, " "))
}

// Diferenca: a primeira frase que só aparece em cada resposta (ou o status HTTP, se não houver).
type Diferenca struct{ A, B string }

// m2Frases: no JavaScript, split(/(?<=[.!?:])\s+|\s{2,}/); depois do TextoComparavel os espaços já são simples.
func m2Frases(r *Resposta, enviados []string) []string {
	t := TextoComparavel(r, enviados...)
	var out []string
	ini := 0
	pôr := func(x string) {
		if x = m2Trim(x); m2Tam16(x) > 2 {
			out = append(out, x)
		}
	}
	for i := 1; i < len(t); i++ {
		if t[i] == ' ' && strings.IndexByte(".!?:", t[i-1]) >= 0 {
			pôr(t[ini:i])
			ini = i + 1
		}
	}
	if ini <= len(t) {
		pôr(t[ini:])
	}
	return out
}

// RespostasDiferentes: frases que só aparecem numa das duas respostas. nil se as duas dizem a mesma coisa.
func RespostasDiferentes(a, b *Resposta, enviados ...string) *Diferenca {
	fa, fb := m2Frases(a, enviados), m2Frases(b, enviados)
	so := func(x, y []string) []string {
		var r []string
		for _, f := range x {
			achou := false
			for _, g := range y {
				if f == g {
					achou = true
					break
				}
			}
			if !achou {
				r = append(r, f)
			}
		}
		return r
	}
	soA, soB := so(fa, fb), so(fb, fa)
	status := func(r *Resposta) string {
		if r == nil {
			return "undefined"
		}
		return m2NumeroJs(float64(r.Status))
	}
	if len(soA) == 0 && len(soB) == 0 && status(a) == status(b) {
		return nil
	}
	lado := func(so []string, r *Resposta) string {
		if len(so) == 0 {
			return "HTTP " + status(r)
		}
		return `"` + m2Fatiar16(so[0], 120) + `"`
	}
	return &Diferenca{A: lado(soA, a), B: lado(soB, b)}
}

// ---------- JWT ----------

// m2Base64: Buffer.from(x, 'base64') do Node, que ignora o que não é base64 e para no "=".
func m2Base64(s string) []byte {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '=' {
			break
		}
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' {
			sb.WriteByte(c)
		} else if c == '-' {
			sb.WriteByte('+')
		} else if c == '_' {
			sb.WriteByte('/')
		}
	}
	t := sb.String()
	if len(t)%4 == 1 {
		t = t[:len(t)-1]
	}
	b, _ := base64.RawStdEncoding.DecodeString(t)
	return b
}

// AnalisarJwt: "" se o token parece bem assinado; senão o motivo (sem assinatura ou segredo fraco).
func AnalisarJwt(tok string) string {
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		return ""
	}
	var h any
	if json.Unmarshal([]byte(m2Utf8(m2Base64(p[0]))), &h) != nil {
		return ""
	}
	cab, _ := h.(map[string]any)
	if cab == nil || !m2Verdadeiro(cab["alg"]) {
		return ""
	}
	alg := m2TextoJs(cab["alg"])
	if strings.EqualFold(alg, "none") {
		return regras.Motor().Msg("jwtSemAssinatura")
	}
	var nova func() hash.Hash
	switch alg {
	case "HS256":
		nova = sha256.New
	case "HS384":
		nova = sha512.New384
	case "HS512":
		nova = sha512.New
	default:
		return ""
	}
	// Segredos de motor.json: as regras próprias do administrador somam a eles.
	for _, seg := range regras.Motor().JWTSegredos {
		m := hmac.New(nova, []byte(seg))
		m.Write([]byte(p[0] + "." + p[1]))
		if base64.RawURLEncoding.EncodeToString(m.Sum(nil)) == p[2] {
			return regras.Motor().Msg("jwtSegredoFraco", "segredo", seg)
		}
	}
	return ""
}
