package avisos

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var msg = Mensagem{Titulo: "Portal: 2 falhas novas, 1 crítica", Linhas: []string{"• [Alta] Injeção de SQL", "• [Média] Falta CSP"}, Link: "https://sonda.empresa.com.br/varreduras/1"}

// smtpFalso: servidor de e-mail de mentira com STARTTLS e login (senha certa: senha-do-email).
type smtpFalso struct {
	porta     string
	mu        sync.Mutex
	recebidas []map[string]any
}

func novoSmtp(t *testing.T) *smtpFalso {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := httptest.NewTLSServer(http.NotFoundHandler()) // só para pegar um certificado autoassinado
	cfgTLS := cert.TLS.Clone()
	cert.Close()
	f := &smtpFalso{porta: ln.Addr().(*net.TCPAddr).AddrPort().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := func(t string) { c.Write([]byte(t + "\r\n")) }
				seguro := false
				m := map[string]any{"para": 0}
				w("220 teste ESMTP")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					l = strings.TrimRight(l, "\r\n")
					cmd := strings.ToUpper(strings.SplitN(l, " ", 2)[0])
					switch {
					case cmd == "EHLO":
						w("250-teste")
						if seguro {
							w("250-AUTH PLAIN LOGIN")
						} else {
							w("250-STARTTLS")
						}
						w("250 OK")
					case cmd == "STARTTLS":
						w("220 pode")
						t := tls.Server(c, cfgTLS)
						if t.Handshake() != nil {
							return
						}
						c, r, seguro = t, bufio.NewReader(t), true
					case cmd == "AUTH":
						b, _ := base64.StdEncoding.DecodeString(strings.Fields(l)[2])
						p := strings.Split(string(b), "\x00")
						m["usuario"], m["senha"], m["seguroNoLogin"] = p[1], p[2], seguro
						if p[2] == "senha-do-email" {
							w("235 ok")
						} else {
							w("535 5.7.8 autenticação falhou")
						}
					case cmd == "MAIL":
						if !seguro {
							w("530 precisa STARTTLS")
							continue
						}
						w("250 ok")
					case cmd == "RCPT":
						m["para"] = m["para"].(int) + 1
						w("250 ok")
					case cmd == "DATA":
						w("354 manda")
						var dados strings.Builder
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if l == ".\r\n" {
								break
							}
							dados.WriteString(l)
						}
						m["dados"] = dados.String()
						f.mu.Lock()
						f.recebidas = append(f.recebidas, m)
						f.mu.Unlock()
						w("250 aceito")
					case cmd == "QUIT":
						w("221 tchau")
						return
					default:
						w("500 ?")
					}
				}
			}(c)
		}
	}()
	return f
}

func TestEmail(t *testing.T) {
	f := novoSmtp(t)
	host, porta, _ := net.SplitHostPort(f.porta)
	p := 0
	for _, c := range porta {
		p = p*10 + int(c-'0')
	}
	cfg := Email{Servidor: host, Porta: p, Seguranca: "starttls", Usuario: "sonda@empresa.com.br", Senha: "senha-do-email", De: "sonda@empresa.com.br", Para: "ti@empresa.com.br, seg@empresa.com.br", Inseguro: true}
	if err := EnviarEmail(cfg, msg); err != nil {
		t.Fatal(err)
	}
	e := f.recebidas[0]
	if e["seguroNoLogin"] != true || e["usuario"] != "sonda@empresa.com.br" || e["senha"] != "senha-do-email" || e["para"] != 2 {
		t.Fatalf("e-mail: %+v", e)
	}
	dados := e["dados"].(string)
	m := regexp.MustCompile(`(?m)^Subject: =\?UTF-8\?B\?([^?]+)\?=`).FindStringSubmatch(dados)
	if m == nil {
		t.Fatal("assunto sem codificação")
	}
	if b, _ := base64.StdEncoding.DecodeString(m[1]); string(b) != msg.Titulo {
		t.Fatalf("assunto %q", b)
	}
	corpo, _ := base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "").Replace(strings.SplitN(dados, "\r\n\r\n", 2)[1]))
	if !strings.Contains(string(corpo), "Injeção de SQL") || !strings.Contains(string(corpo), msg.Link) {
		t.Fatalf("corpo: %q", corpo)
	}
	casos := []struct {
		mudar func(*Email)
		quer  string
	}{
		{func(c *Email) { c.Inseguro = false }, "certificado"},
		{func(c *Email) { c.Senha = "errada-123" }, "usuário ou a senha"},
		{func(c *Email) { c.Seguranca = "nenhuma" }, "iria aberta"},
		{func(c *Email) { c.De = "x@empresa.com.br\r\nBcc: a@b.com" }, "E-mail inválido"},
		{func(c *Email) { c.Porta = 1 }, "recusou a conexão|não respondeu"},
	}
	for _, x := range casos {
		c := cfg
		x.mudar(&c)
		err := EnviarEmail(c, msg)
		if err == nil || !regexp.MustCompile(x.quer).MatchString(err.Error()) || strings.Contains(err.Error(), "errada-123") {
			t.Errorf("esperava %q, veio %v", x.quer, err)
		}
	}
}

func TestCanaisHTTP(t *testing.T) {
	type pedido struct {
		url   string
		corpo map[string]any
		bruto string
		cab   http.Header
	}
	var pedidos []pedido
	var mu sync.Mutex
	statusTg, corpoTg := 200, `{"ok":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var j map[string]any
		json.Unmarshal(b, &j)
		mu.Lock()
		pedidos = append(pedidos, pedido{r.URL.Path, j, string(b), r.Header})
		mu.Unlock()
		switch {
		case r.URL.Path == "/recusa":
			w.WriteHeader(404)
			w.Write([]byte("no_service"))
		case strings.HasPrefix(r.URL.Path, "/bot"):
			w.WriteHeader(statusTg)
			w.Write([]byte(corpoTg))
		default:
			w.WriteHeader(202)
		}
	}))
	defer srv.Close()
	ultimo := func() pedido { return pedidos[len(pedidos)-1] }
	t.Setenv("SONDA_API_TELEGRAM", srv.URL)
	token := "123456789:" + strings.Repeat("A", 35)
	if err := EnviarTelegram(token, "-1001234567890", msg); err != nil {
		t.Fatal(err)
	}
	if p := ultimo(); p.url != "/bot"+token+"/sendMessage" || p.corpo["chat_id"] != "-1001234567890" || !strings.HasPrefix(p.corpo["text"].(string), msg.Titulo) || p.corpo["disable_web_page_preview"] != true {
		t.Fatalf("telegram: %+v", p)
	}
	statusTg, corpoTg = 401, `{"ok":false,"description":"Unauthorized"}`
	if err := EnviarTelegram(token, "-100", msg); err == nil || !strings.Contains(err.Error(), "não reconheceu o token") || strings.Contains(err.Error(), token) {
		t.Fatal(err)
	}
	if err := EnviarTelegram("nada", "1", msg); err == nil || !strings.Contains(err.Error(), "Token do bot") {
		t.Fatal(err)
	}
	if !URLTeamsValida("https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=x") || URLTeamsValida("https://site-qualquer.com/hook") || URLTeamsValida("http://prod-1.westus.logic.azure.com/x") {
		t.Fatal("URLTeamsValida")
	}
	if !URLSlackValida("https://hooks.slack.com/services/T000/B000/XXXX") || URLSlackValida("https://hooks.slack.com.golpe.com/services/T/B/X") || URLSlackValida("http://hooks.slack.com/services/T/B/X") {
		t.Fatal("URLSlackValida")
	}
	t.Setenv("SONDA_TEAMS_LIVRE", "1")
	if err := EnviarTeams(srv.URL+"/teams", msg); err != nil {
		t.Fatal(err)
	}
	anexo := ultimo().corpo["attachments"].([]any)[0].(map[string]any)
	cont := anexo["content"].(map[string]any)
	if anexo["contentType"] != "application/vnd.microsoft.card.adaptive" || cont["body"].([]any)[0].(map[string]any)["text"] != msg.Titulo || cont["actions"].([]any)[0].(map[string]any)["url"] != msg.Link {
		t.Fatalf("teams: %+v", anexo)
	}
	m2 := msg
	m2.Titulo = "Falha <nova> & grave"
	if err := EnviarSlack(srv.URL+"/slack", m2); err != nil {
		t.Fatal(err)
	}
	if tx := ultimo().corpo["text"].(string); !strings.HasPrefix(tx, "*Falha &lt;nova&gt; &amp; grave*") || !strings.Contains(tx, "<"+msg.Link+"|Abrir na Sonda>") {
		t.Fatalf("slack: %q", tx)
	}
	if err := EnviarSlack(srv.URL+"/recusa", msg); err == nil || !strings.Contains(err.Error(), "webhook foi apagado") {
		t.Fatal(err)
	}
	if err := EnviarWebhook(srv.URL+"/hook", "segredo-hook", msg); err != nil {
		t.Fatal(err)
	}
	h := ultimo()
	mac := hmac.New(sha256.New, []byte("segredo-hook"))
	mac.Write([]byte(h.bruto))
	if h.corpo["origem"] != "sonda" || h.corpo["titulo"] != msg.Titulo || len(h.corpo["linhas"].([]any)) != 2 || h.cab.Get("X-Sonda-Assinatura") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("webhook: %+v", h)
	}
	if strings.Contains(h.bruto, `<`) {
		t.Fatal("JSON escapou < como o Go faz por padrão")
	}
	EnviarWebhook(srv.URL+"/hook2", "", msg)
	if ultimo().cab.Get("X-Sonda-Assinatura") != "" {
		t.Fatal("sem segredo, sem assinatura")
	}
	if err := EnviarWebhook(srv.URL+"/recusa", "", msg); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatal(err)
	}
	if URLWebhookValida("https://usuario:senha@exemplo.com.br/x") || URLWebhookValida("ftp://exemplo.com.br") {
		t.Fatal("URLWebhookValida")
	}
}

func TestValidacoes(t *testing.T) {
	for _, e := range []string{"a@b.com", "nome.sobrenome+x@empresa.com.br"} {
		if !EmailValido(e) {
			t.Error("recusou", e)
		}
	}
	for _, e := range []string{"a b@c.com", "a@b", "a@b.com\n", "<a>@b.com", strings.Repeat("a", 65) + "@b.com", "a @b.com"} {
		if EmailValido(e) {
			t.Errorf("aceitou %q", e)
		}
	}
	if !ChatTelegramValido("-100123") || !ChatTelegramValido("@meu_canal") || ChatTelegramValido("@ab") || ChatTelegramValido("abc") {
		t.Error("chat")
	}
	if got := SepararEmails(" a@x.com; b@x.com ,c@x.com "); strings.Join(got, "|") != "a@x.com|b@x.com|c@x.com" {
		t.Error(got)
	}
}
