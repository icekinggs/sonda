// Package chamados abre itens no Jira, no GLPI ou no Azure DevOps a partir de uma falha (porte de app/chamados.js).
// Cada função devolve um erro com explicação em português; o token nunca entra na mensagem de erro.
// Caminhos e formatos de cada sistema vêm de internal/regras (integracoes.json).
package chamados

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/avisos"
	"github.com/icekinggs/sonda/internal/regras"
)

// Config: o sistema de chamados com os segredos já decifrados.
type Config struct {
	Tipo     string // jira | glpi | azure
	URL      string
	Projeto  string
	TipoItem string
	Usuario  string
	Token    string
	AppToken string
	Inseguro bool
}

// Item: o que vira chamado.
type Item struct {
	Titulo, Texto, Sev string
}

// Aberto: o chamado criado.
type Aberto struct {
	Chave string
	URL   string
}

func sistema(tipo string) (regras.SistemaChamados, bool) {
	s, ok := regras.FormatosIntegracoes().Chamados[tipo]
	return s, ok
}

// Nome: "Jira", "GLPI", "Azure DevOps" ("" se o tipo não existe).
func Nome(tipo string) string { s, _ := sistema(tipo); return s.Nome }

// TipoValido: o sistema de chamados é conhecido.
func TipoValido(tipo string) bool { _, ok := sistema(tipo); return ok }

// FimEndereco: o fim obrigatório do endereço (no GLPI, /apirest.php); "" se não há.
func FimEndereco(tipo string) string { s, _ := sistema(tipo); return s.FimEndereco }

// Nos testes, SONDA_CHAMADOS_LIVRE=1 aceita http (servidor falso local).
func livre() bool { return os.Getenv("SONDA_CHAMADOS_LIVRE") == "1" }

// URLValida: https (ou http nos testes), sem usuário/senha, ? nem #; sem barra no fim. "" = inválido.
func URLValida(texto string) string {
	u, err := url.Parse(strings.TrimSpace(texto))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return ""
	}
	esquema := strings.ToLower(u.Scheme)
	if esquema != "https" && !(livre() && esquema == "http") {
		return ""
	}
	host := strings.ToLower(u.Host)
	if (esquema == "https" && strings.HasSuffix(host, ":443")) || (esquema == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return strings.TrimRight(esquema+"://"+host+u.EscapedPath(), "/")
}

var (
	cacheRe   = map[string]*regexp.Regexp{}
	cacheReMu sync.Mutex
)

func re(expr string) *regexp.Regexp {
	cacheReMu.Lock()
	defer cacheReMu.Unlock()
	if r, ok := cacheRe[expr]; ok {
		return r
	}
	r, err := regexp.Compile(expr)
	if err != nil {
		r = regexp.MustCompile(`\A\z.`)
	}
	cacheRe[expr] = r
	return r
}

// ProjetoValido: chave do projeto no formato do sistema (o GLPI não usa projeto).
func ProjetoValido(tipo, p string) bool {
	s, ok := sistema(tipo)
	if !ok {
		return false
	}
	return s.Projeto == "" || re(s.Projeto).MatchString(p)
}

func TipoItemValido(t string) bool { return re(regras.FormatosIntegracoes().TipoItem).MatchString(t) }

// ---------- Pedido HTTP ----------

type respostaHTTP struct {
	status int
	json   any
}

// codigoRede: como no aviso, mas "tempo esgotado" no lugar do TimeoutError (o texto do JavaScript).
func codigoRede(err error) string {
	c := avisos.CodigoRede(err)
	switch c {
	case "TimeoutError":
		return "tempo esgotado"
	case "CERT_INVALIDO":
		return "erro de rede"
	}
	return c
}

var (
	clienteSeguro   = novoCliente(false)
	clienteInseguro = novoCliente(true)
)

func novoCliente(inseguro bool) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{InsecureSkipVerify: inseguro}
	return &http.Client{Transport: t, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// jsonJS: JSON sem escapar <, > e & (como o JSON.stringify).
func jsonJS(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

func chamar(endereco, metodo string, cab map[string]string, corpo any, inseguro bool, tipoCorpo string) (respostaHTTP, error) {
	var dados io.Reader
	if corpo != nil {
		dados = bytes.NewReader(jsonJS(corpo))
	}
	req, err := http.NewRequest(metodo, endereco, dados)
	if err != nil {
		return respostaHTTP{}, fmt.Errorf("Não consegui falar com o servidor de chamados (%s). Confira o endereço e se o servidor da Sonda alcança ele.", "endereço inválido")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Sonda")
	if corpo != nil {
		if tipoCorpo == "" {
			tipoCorpo = "application/json"
		}
		req.Header.Set("Content-Type", tipoCorpo)
	}
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	cliente := clienteSeguro
	if inseguro {
		cliente = clienteInseguro
	}
	r, err := cliente.Do(req)
	if err != nil {
		var cv *tls.CertificateVerificationError
		if errors.As(err, &cv) || strings.Contains(err.Error(), "x509") {
			return respostaHTTP{}, errors.New(`O certificado HTTPS do servidor de chamados não é confiável. Se ele é interno da empresa, marque "aceitar certificado interno".`)
		}
		return respostaHTTP{}, fmt.Errorf("Não consegui falar com o servidor de chamados (%s). Confira o endereço e se o servidor da Sonda alcança ele.", codigoRede(err))
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1e6))
	if err != nil {
		return respostaHTTP{}, errors.New("A conexão caiu no meio da resposta.")
	}
	var j any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&j) != nil {
		j = nil
	}
	return respostaHTTP{r.StatusCode, j}, nil
}

// campo: j[k] se j for objeto.
func campo(j any, k string) any {
	if m, ok := j.(map[string]any); ok {
		return m[k]
	}
	return nil
}

// textoJS: como String(x) do JavaScript para o que vem do JSON.
func textoJS(x any) string {
	switch v := x.(type) {
	case nil:
		return "null"
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case []any:
		p := make([]string, len(v))
		for i, e := range v {
			if e != nil {
				p[i] = textoJS(e)
			}
		}
		return strings.Join(p, ",")
	}
	return "[object Object]"
}

// verdadeiro: o valor conta como "sim" no JavaScript (não vazio, não zero, não nulo).
func verdadeiro(x any) bool {
	switch v := x.(type) {
	case nil:
		return false
	case string:
		return v != ""
	case json.Number:
		f, err := v.Float64()
		return err == nil && f != 0
	case bool:
		return v
	}
	return true
}

var reControle = regexp.MustCompile(`[\x00-\x1f\x7f]+`)

// detalhe: o texto de erro que o servidor devolveu, limpo e curto.
func detalhe(j any) string {
	if j == nil {
		return ""
	}
	var partes []any
	if l, ok := j.([]any); ok {
		if len(l) > 1 {
			partes = l[1:2]
		}
	} else if m, ok := j.(map[string]any); ok {
		if em, ok := m["errorMessages"].([]any); ok {
			partes = append(partes, em...)
		}
		if es, ok := m["errors"].(map[string]any); ok {
			// Object.values segue a ordem de inserção; o Go não guarda: ordena pelas chaves.
			ks := make([]string, 0, len(es))
			for k := range es {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			for _, k := range ks {
				partes = append(partes, es[k])
			}
		}
		partes = append(partes, m["message"])
	}
	var t []string
	for _, p := range partes {
		if verdadeiro(p) {
			t = append(t, textoJS(p))
		}
	}
	s := strings.TrimSpace(reControle.ReplaceAllString(strings.Join(t, " "), " "))
	return cortarJS(s, 200)
}

func cortarJS(s string, n int) string {
	u := 0
	for i, r := range s {
		t := 1
		if r >= 0x10000 {
			t = 2
		}
		if u+t > n {
			return s[:i]
		}
		u += t
	}
	return s
}

func recusa(nome string, r respostaHTTP) error {
	switch r.status {
	case 401:
		return fmt.Errorf("%s recusou o login (HTTP 401). Confira o usuário e o token.", nome)
	case 403:
		return fmt.Errorf("%s negou a permissão (HTTP 403). O dono do token precisa poder criar itens nesse projeto.", nome)
	case 404:
		return fmt.Errorf("%s não achou o endereço ou o projeto (HTTP 404). Confira os dois.", nome)
	}
	d := detalhe(r.json)
	if d != "" {
		d = ": " + d
	}
	return fmt.Errorf("%s recusou (HTTP %d)%s.", nome, r.status, d)
}

func b64(t string) string { return base64.StdEncoding.EncodeToString([]byte(t)) }

var escHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "\n", "<br>")

// paraHTML: texto escapado, com as quebras de linha em <br>.
func paraHTML(t string) string { return escHTML.Replace(t) }

// CodificarURI: como encodeURIComponent do JavaScript.
func CodificarURI(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// caminho: troca {nome} pelo valor codificado para URL.
func caminho(modelo string, valores map[string]string) string {
	for k, v := range valores {
		modelo = strings.ReplaceAll(modelo, "{"+k+"}", CodificarURI(v))
	}
	return modelo
}

func nomeQuem(tipo string) string { return "O " + Nome(tipo) }

// ---------- Jira (Cloud ou Server/Data Center) ----------
// Com e-mail/usuário: token de API (Cloud) em Basic. Sem usuário: token pessoal (Server/DC) em Bearer.

func authJira(cfg Config) string {
	if cfg.Usuario != "" {
		return "Basic " + b64(cfg.Usuario+":"+cfg.Token)
	}
	return "Bearer " + cfg.Token
}

func jira(cfg Config, item *Item) (string, *Aberto, error) {
	s, _ := sistema("jira")
	h := map[string]string{"Authorization": authJira(cfg)}
	if item == nil {
		r, err := chamar(cfg.URL+caminho(s.Testar, map[string]string{"projeto": cfg.Projeto}), "GET", h, nil, cfg.Inseguro, "")
		if err != nil {
			return "", nil, err
		}
		if r.status != 200 {
			return "", nil, recusa(nomeQuem("jira"), r)
		}
		nome := cfg.Projeto
		if n := campo(r.json, "name"); verdadeiro(n) {
			nome = textoJS(n)
		}
		return "Conectado ao projeto " + nome + ".", nil, nil
	}
	tipo := cfg.TipoItem
	if tipo == "" {
		tipo = s.ItemPadrao
	}
	type chave struct {
		Key string `json:"key"`
	}
	type nomeT struct {
		Name string `json:"name"`
	}
	type campos struct {
		Project     chave    `json:"project"`
		Summary     string   `json:"summary"`
		Description string   `json:"description"`
		Issuetype   nomeT    `json:"issuetype"`
		Labels      []string `json:"labels"`
	}
	corpo := struct {
		Fields campos `json:"fields"`
	}{campos{chave{cfg.Projeto}, item.Titulo, item.Texto, nomeT{tipo}, []string{s.Etiqueta}}}
	r, err := chamar(cfg.URL+s.Criar, "POST", h, corpo, cfg.Inseguro, "")
	if err != nil {
		return "", nil, err
	}
	k := campo(r.json, "key")
	if r.status != 201 || !verdadeiro(k) {
		return "", nil, recusa(nomeQuem("jira"), r)
	}
	ch := textoJS(k)
	return "", &Aberto{ch, cfg.URL + caminho(s.Link, map[string]string{"chave": ch})}, nil
}

// ---------- GLPI (API REST: .../apirest.php) ----------

// sessaoGlpi abre a sessão, roda f e fecha a sessão (mesmo se f falhar).
func sessaoGlpi(cfg Config, f func(h map[string]string) error) error {
	s, _ := sistema("glpi")
	base := map[string]string{}
	if cfg.AppToken != "" {
		base["App-Token"] = cfg.AppToken
	}
	ini := map[string]string{"Authorization": "user_token " + cfg.Token}
	for k, v := range base {
		ini[k] = v
	}
	r, err := chamar(cfg.URL+s.IniciarSessao, "GET", ini, nil, cfg.Inseguro, "")
	if err != nil {
		return err
	}
	st := campo(r.json, "session_token")
	if r.status != 200 || !verdadeiro(st) {
		return recusa(nomeQuem("glpi"), r)
	}
	h := map[string]string{"Session-Token": textoJS(st)}
	for k, v := range base {
		h[k] = v
	}
	defer chamar(cfg.URL+s.EncerrarSessao, "GET", h, nil, cfg.Inseguro, "")
	return f(h)
}

func glpi(cfg Config, item *Item) (string, *Aberto, error) {
	s, _ := sistema("glpi")
	var aberto *Aberto
	err := sessaoGlpi(cfg, func(h map[string]string) error {
		if item == nil {
			return nil
		}
		urg, ok := s.Urgencia[item.Sev]
		if !ok || urg == 0 {
			urg = s.UrgenciaPadrao
		}
		type entrada struct {
			Name    string `json:"name"`
			Content string `json:"content"`
			Type    int    `json:"type"`
			Urgency int    `json:"urgency"`
		}
		corpo := struct {
			Input entrada `json:"input"`
		}{entrada{item.Titulo, paraHTML(item.Texto), 1, urg}}
		r, err := chamar(cfg.URL+s.Criar, "POST", h, corpo, cfg.Inseguro, "")
		if err != nil {
			return err
		}
		id := campo(r.json, "id")
		if r.status != 201 || !verdadeiro(id) {
			return recusa(nomeQuem("glpi"), r)
		}
		base := regexp.MustCompile(`(?i)`+regexp.QuoteMeta(s.FimEndereco)+`$`).ReplaceAllString(cfg.URL, "")
		aberto = &Aberto{"#" + textoJS(id), base + caminho(s.Link, map[string]string{"id": textoJS(id)})}
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if item == nil {
		return "Conectado ao GLPI.", nil, nil
	}
	return "", aberto, nil
}

// ---------- Azure DevOps (Boards) ----------

func azure(cfg Config, item *Item) (string, *Aberto, error) {
	s, _ := sistema("azure")
	h := map[string]string{"Authorization": "Basic " + b64(":"+cfg.Token)}
	quem := nomeQuem("azure")
	if item == nil {
		r, err := chamar(cfg.URL+caminho(s.Testar, map[string]string{"projeto": cfg.Projeto}), "GET", h, nil, cfg.Inseguro, "")
		if err != nil {
			return "", nil, err
		}
		if r.status != 200 {
			if r.status == 203 { // 203 = página de login: token inválido
				r = respostaHTTP{status: 401}
			}
			return "", nil, recusa(quem, r)
		}
		nome := cfg.Projeto
		if n := campo(r.json, "name"); verdadeiro(n) {
			nome = textoJS(n)
		}
		return "Conectado ao projeto " + nome + ".", nil, nil
	}
	tipo := cfg.TipoItem
	if tipo == "" {
		tipo = s.ItemPadrao
	}
	// Em Bug o texto vai em "Passos para reproduzir"; nos outros tipos, na descrição.
	campoTexto := s.CampoTexto
	if strings.ToLower(tipo) == strings.ToLower(s.ItemPadrao) && s.CampoTextoBug != "" {
		campoTexto = s.CampoTextoBug
	}
	type op struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value string `json:"value"`
	}
	corpo := []op{{"add", "/fields/" + s.CampoTitulo, item.Titulo}, {"add", "/fields/" + campoTexto, paraHTML(item.Texto)}, {"add", "/fields/" + s.CampoEtiquetas, s.Etiqueta}}
	r, err := chamar(cfg.URL+caminho(s.Criar, map[string]string{"projeto": cfg.Projeto, "tipo": tipo}), "POST", h, corpo, cfg.Inseguro, s.TipoCorpoCriar)
	if err != nil {
		return "", nil, err
	}
	if r.status == 203 {
		return "", nil, recusa(quem, respostaHTTP{status: 401})
	}
	id := campo(r.json, "id")
	if r.status != 200 || !verdadeiro(id) {
		return "", nil, recusa(quem, r)
	}
	link := ""
	if x := campo(campo(campo(r.json, "_links"), "html"), "href"); verdadeiro(x) {
		link = textoJS(x)
	} else {
		link = cfg.URL + caminho(s.Link, map[string]string{"projeto": cfg.Projeto, "id": textoJS(id)})
	}
	return "", &Aberto{"#" + textoJS(id), link}, nil
}

var funcoes = map[string]func(Config, *Item) (string, *Aberto, error){"jira": jira, "glpi": glpi, "azure": azure}

// Testar confere endereço, projeto e token sem criar nada. Devolve um texto curto.
func Testar(cfg Config) (string, error) {
	f := funcoes[cfg.Tipo]
	if f == nil || !TipoValido(cfg.Tipo) {
		return "", errors.New("Escolha o sistema de chamados.")
	}
	t, _, err := f(cfg, nil)
	return t, err
}

var reHTTP = regexp.MustCompile(`^https?://`)

// Abrir cria o chamado. Devolve a chave (até 40 caracteres) e o endereço ("" se não for http(s)).
func Abrir(cfg Config, item Item) (Aberto, error) {
	f := funcoes[cfg.Tipo]
	if f == nil || !TipoValido(cfg.Tipo) {
		return Aberto{}, errors.New("Nenhum sistema de chamados configurado.")
	}
	_, x, err := f(cfg, &item)
	if err != nil {
		return Aberto{}, err
	}
	if !reHTTP.MatchString(x.URL) {
		x.URL = ""
	}
	x.Chave = cortarJS(x.Chave, 40)
	return *x, nil
}

// Comentar escreve no chamado já aberto (ex.: a falha sumiu).
func Comentar(cfg Config, chave, texto string) error {
	s, ok := sistema(cfg.Tipo)
	if !ok || funcoes[cfg.Tipo] == nil {
		return errors.New("Nenhum sistema de chamados configurado.")
	}
	quem := nomeQuem(cfg.Tipo)
	id := strings.TrimPrefix(chave, "#")
	switch cfg.Tipo {
	case "jira":
		r, err := chamar(cfg.URL+caminho(s.Comentar, map[string]string{"chave": chave}), "POST", map[string]string{"Authorization": authJira(cfg)}, map[string]string{"body": texto}, cfg.Inseguro, "")
		if err != nil {
			return err
		}
		if r.status != 201 {
			return recusa(quem, r)
		}
	case "glpi":
		return sessaoGlpi(cfg, func(h map[string]string) error {
			var num any
			if n, err := strconv.Atoi(id); err == nil {
				num = n
			}
			type entrada struct {
				Itemtype string `json:"itemtype"`
				ItemsID  any    `json:"items_id"`
				Content  string `json:"content"`
			}
			corpo := struct {
				Input entrada `json:"input"`
			}{entrada{"Ticket", num, paraHTML(texto)}}
			r, err := chamar(cfg.URL+caminho(s.Comentar, map[string]string{"id": id}), "POST", h, corpo, cfg.Inseguro, "")
			if err != nil {
				return err
			}
			if r.status != 201 {
				return recusa(quem, r)
			}
			return nil
		})
	case "azure":
		r, err := chamar(cfg.URL+caminho(s.Comentar, map[string]string{"projeto": cfg.Projeto, "id": id}), "POST", map[string]string{"Authorization": "Basic " + b64(":"+cfg.Token)}, map[string]string{"text": paraHTML(texto)}, cfg.Inseguro, "")
		if err != nil {
			return err
		}
		if r.status == 203 {
			return recusa(quem, respostaHTTP{status: 401})
		}
		if r.status != 200 {
			return recusa(quem, r)
		}
	}
	return nil
}
