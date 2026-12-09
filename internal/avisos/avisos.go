// Package avisos manda os avisos da Sonda: e-mail (SMTP), Microsoft Teams, Telegram, Slack e webhook genérico
// (porte de app/avisos.js). Cada função devolve um erro com explicação em português, sem segredos no texto.
// Endereços e formatos dos serviços vêm de internal/regras.
package avisos

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/icekinggs/sonda/internal/regras"
)

// Mensagem: um aviso. Link vazio = sem link.
type Mensagem struct {
	Titulo string   `json:"titulo"`
	Linhas []string `json:"linhas"`
	Link   string   `json:"link"`
}

// ErroConfiguracao: o canal está ligado mas falta parte da configuração (o TypeError do JavaScript).
var ErroConfiguracao = errors.New("Canal sem configuração completa.")

// espacoJS: o \s do JavaScript (o do Go só conhece os espaços ASCII).
const espacoJS = `\t\n\x0B\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

var reEmail = regexp.MustCompile(`^[^` + espacoJS + `@<>()",;:\\\[\]]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

func tamanhoJS(s string) int { return len(utf16.Encode([]rune(s))) }

// EmailValido: endereço simples, sem espaços, quebras de linha nem caracteres que mudam o cabeçalho.
func EmailValido(e string) bool {
	if !reEmail.MatchString(e) || tamanhoJS(e) > 254 {
		return false
	}
	return tamanhoJS(e[:strings.LastIndex(e, "@")]) <= 64
}

var (
	cacheRe   = map[string]*regexp.Regexp{}
	cacheReMu sync.Mutex
)

// re: expressão regular das regras, compilada uma vez. Inválida não casa com nada.
func re(expr string) *regexp.Regexp {
	cacheReMu.Lock()
	defer cacheReMu.Unlock()
	if r, ok := cacheRe[expr]; ok {
		return r
	}
	r, err := regexp.Compile(expr)
	if err != nil {
		r = regexp.MustCompile(`\A\z.`) // nunca casa
	}
	cacheRe[expr] = r
	return r
}

func formatos() *regras.Integracoes { return regras.FormatosIntegracoes() }

func TokenTelegramValido(t string) bool { return re(formatos().Avisos.Telegram.Token).MatchString(t) }

func ChatTelegramValido(c string) bool {
	for _, f := range formatos().Avisos.Telegram.Chat {
		if re(f).MatchString(c) {
			return true
		}
	}
	return false
}

// livre: nos testes, SONDA_TEAMS_LIVRE=1 aceita qualquer http(s) no Teams e no Slack (servidor falso local).
func livre(u *url.URL) bool {
	return os.Getenv("SONDA_TEAMS_LIVRE") == "1" && (u.Scheme == "http" || u.Scheme == "https")
}

// lerURL: como new URL() do JavaScript (precisa de esquema e, em http(s), de host).
func lerURL(texto string) (*url.URL, bool) {
	u, err := url.Parse(texto)
	if err != nil || u.Scheme == "" {
		return nil, false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if (u.Scheme == "http" || u.Scheme == "https") && u.Host == "" {
		return nil, false
	}
	return u, true
}

// URLTeamsValida: webhook do Teams (fluxo do Power Automate): só HTTPS e só os domínios da Microsoft das regras.
func URLTeamsValida(texto string) bool {
	u, ok := lerURL(texto)
	if !ok {
		return false
	}
	if livre(u) {
		return true
	}
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	for _, sufixo := range formatos().Avisos.Teams.HostsAceitos {
		if strings.HasSuffix(h, strings.ToLower(sufixo)) {
			return true
		}
	}
	return false
}

// URLSlackValida: "Incoming Webhook" do aplicativo do Slack.
func URLSlackValida(texto string) bool {
	u, ok := lerURL(texto)
	if !ok {
		return false
	}
	if livre(u) {
		return true
	}
	sl := formatos().Avisos.Slack
	return u.Scheme == "https" && u.User == nil && strings.ToLower(u.Hostname()) == sl.Host && re(sl.Caminho).MatchString(u.EscapedPath())
}

// URLWebhookValida: qualquer http(s) sem usuário e senha (pode ser um servidor interno de automação).
func URLWebhookValida(texto string) bool {
	u, ok := lerURL(texto)
	if !ok {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.User == nil && tamanhoJS(texto) <= 1000
}

// TextoSimples: título, linha em branco, as linhas e, se houver, o link.
func TextoSimples(m Mensagem) string {
	p := append([]string{m.Titulo, ""}, m.Linhas...)
	if m.Link != "" {
		p = append(p, "", m.Link)
	}
	return strings.Join(p, "\n")
}

// cortarJS: como slice(0, n) do JavaScript (conta em unidades UTF-16).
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

// jsonJS: JSON sem escapar <, > e & (como o JSON.stringify).
func jsonJS(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

// CodigoRede: um nome curto para o erro de rede (o e.cause.code do Node), para a explicação.
func CodigoRede(err error) string {
	var dns *net.DNSError
	var ne net.Error
	m := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &dns):
		return "ENOTFOUND"
	case errors.Is(err, errRecusada) || strings.Contains(m, "refused"):
		return "ECONNREFUSED"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errTempo) || errors.As(err, &ne) && ne.Timeout():
		return "TimeoutError"
	case errors.Is(err, errResetada) || strings.Contains(m, "reset"):
		return "ECONNRESET"
	case strings.Contains(m, "certificate") || strings.Contains(m, "x509"):
		return "CERT_INVALIDO"
	}
	return "erro de rede"
}

var (
	clienteHTTP = &http.Client{Timeout: 20 * time.Second}
	// O webhook genérico não segue redirecionamento (o destino é o que o admin escolheu, e só ele).
	clienteSemRedirecionar = &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

// postar: POST com JSON; devolve status e até 64 KB do corpo.
func postar(endereco string, corpo []byte, cab map[string]string) (int, []byte, error) {
	return postarCom(clienteHTTP, endereco, corpo, cab)
}

func postarCom(cliente *http.Client, endereco string, corpo []byte, cab map[string]string) (int, []byte, error) {
	req, err := http.NewRequest("POST", endereco, bytes.NewReader(corpo))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range cab {
		req.Header.Set(k, v)
	}
	r, err := cliente.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	return r.StatusCode, b, nil
}

// ---------- Teams ----------

func EnviarTeams(endereco string, m Mensagem) error {
	if !URLTeamsValida(endereco) {
		return errors.New("Endereço do webhook do Teams inválido.")
	}
	t := formatos().Avisos.Teams
	corpo := []any{map[string]any{"type": "TextBlock", "text": m.Titulo, "weight": "Bolder", "size": "Medium", "wrap": true}}
	for _, l := range m.Linhas {
		corpo = append(corpo, map[string]any{"type": "TextBlock", "text": l, "wrap": true, "spacing": "Small"})
	}
	acoes := []any{}
	if m.Link != "" {
		acoes = append(acoes, map[string]any{"type": "Action.OpenUrl", "title": "Abrir na Sonda", "url": m.Link})
	}
	cartao := map[string]any{"$schema": t.EsquemaCartao, "type": "AdaptiveCard", "version": t.VersaoCartao, "body": corpo, "actions": acoes}
	st, _, err := postar(endereco, jsonJS(map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": t.TipoAnexo, "content": cartao}}}), nil)
	if err != nil {
		return fmt.Errorf("Não consegui falar com o Teams (%s). Confira se o servidor da Sonda acessa a internet.", CodigoRede(err))
	}
	if st < 200 || st > 299 {
		return fmt.Errorf("O Teams recusou o aviso (HTTP %d). Confira se o fluxo do webhook ainda existe e está ligado.", st)
	}
	return nil
}

// ---------- Slack ----------

var escSlack = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func EnviarSlack(endereco string, m Mensagem) error {
	if !URLSlackValida(endereco) {
		return errors.New("Endereço do webhook do Slack inválido.")
	}
	sl := formatos().Avisos.Slack
	p := []string{"*" + escSlack.Replace(m.Titulo) + "*"}
	for _, l := range m.Linhas {
		p = append(p, escSlack.Replace(l))
	}
	if m.Link != "" {
		p = append(p, "<"+m.Link+"|Abrir na Sonda>")
	}
	texto := cortarJS(strings.Join(p, "\n"), sl.MaxTexto)
	st, b, err := postar(endereco, jsonJS(map[string]any{"text": texto}), nil)
	if err != nil {
		return fmt.Errorf("Não consegui falar com o Slack (%s). Confira se o servidor da Sonda acessa a internet.", CodigoRede(err))
	}
	if st < 200 || st > 299 {
		corpo := cortarJS(strings.ToValidUTF8(string(b), "�"), 80)
		det := ""
		if corpo != "" {
			det = ": " + corpo
		}
		dica := "Confira o endereço do webhook."
		if re(sl.ErrosWebhookApagado).MatchString(corpo) {
			dica = "O webhook foi apagado ou o canal não existe mais: gere outro no app do Slack."
		}
		return fmt.Errorf("O Slack recusou o aviso (HTTP %d%s). %s", st, det, dica)
	}
	return nil
}

// ---------- Webhook genérico ----------
// POST com JSON. Com segredo, vai X-Sonda-Assinatura: sha256=<HMAC-SHA256 do corpo>, para o destino conferir a origem.

func EnviarWebhook(endereco, segredo string, m Mensagem) error {
	if !URLWebhookValida(endereco) {
		return errors.New("Endereço do webhook inválido.")
	}
	linhas := m.Linhas
	if linhas == nil {
		linhas = []string{}
	}
	var link any
	if m.Link != "" {
		link = m.Link
	}
	type corpoHook struct {
		Origem    string   `json:"origem"`
		Titulo    string   `json:"titulo"`
		Linhas    []string `json:"linhas"`
		Texto     string   `json:"texto"`
		Link      any      `json:"link"`
		EnviadoEm string   `json:"enviadoEm"`
	}
	corpo := jsonJS(corpoHook{"sonda", m.Titulo, linhas, TextoSimples(m), link, time.Now().UTC().Format("2006-01-02T15:04:05.000Z")})
	cab := map[string]string{"User-Agent": "Sonda"}
	if segredo != "" {
		h := hmac.New(sha256.New, []byte(segredo))
		h.Write(corpo)
		cab["X-Sonda-Assinatura"] = "sha256=" + hex.EncodeToString(h.Sum(nil))
	}
	st, _, err := postarCom(clienteSemRedirecionar, endereco, corpo, cab)
	if err != nil {
		return fmt.Errorf("Não consegui falar com o webhook (%s). Confira o endereço e se o servidor da Sonda alcança esse destino.", CodigoRede(err))
	}
	if st < 200 || st >= 300 {
		return fmt.Errorf("O webhook respondeu HTTP %d. A Sonda espera uma resposta 2xx.", st)
	}
	return nil
}

// ---------- Telegram ----------

func EnviarTelegram(token, chat string, m Mensagem) error {
	if !TokenTelegramValido(token) {
		return errors.New("Token do bot do Telegram inválido.")
	}
	if !ChatTelegramValido(chat) {
		return errors.New("Chat do Telegram inválido. Use o número do chat ou @nome_do_canal.")
	}
	tg := formatos().Avisos.Telegram
	endereco := strings.TrimRight(regras.Endereco("telegram"), "/") + strings.ReplaceAll(tg.Envio, "{token}", token)
	type corpoTg struct {
		ChatID  string `json:"chat_id"`
		Text    string `json:"text"`
		SemPrev bool   `json:"disable_web_page_preview"`
	}
	st, b, err := postar(endereco, jsonJS(corpoTg{chat, cortarJS(TextoSimples(m), tg.MaxTexto), true}), nil)
	if err != nil {
		return fmt.Errorf("Não consegui falar com o Telegram (%s). Confira se o servidor da Sonda acessa a internet.", CodigoRede(err))
	}
	var j struct {
		OK          bool `json:"ok"`
		Description any  `json:"description"`
	}
	json.Unmarshal(b, &j)
	if !j.OK {
		if st == 401 {
			return errors.New("O Telegram não reconheceu o token do bot.")
		}
		if st == 400 || st == 403 {
			d := fmt.Sprint(st)
			if s, ok := j.Description.(string); ok && s != "" {
				d = s
			}
			return fmt.Errorf("O Telegram recusou: %s. O bot precisa estar no grupo ou canal (e ser admin, em canal), e alguém precisa ter mandado uma mensagem para ele antes.", cortarJS(d, 150))
		}
		return fmt.Errorf("O Telegram respondeu HTTP %d.", st)
	}
	return nil
}
