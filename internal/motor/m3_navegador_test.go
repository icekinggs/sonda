package motor

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

func TestM3EhSPA(t *testing.T) {
	for _, s := range []string{`<div id="root"></div>`, `<app-root></app-root>`, `<div id='__next' class="x">  </div>`, `<script>window.__NUXT__={}</script>`} {
		if !EhSPA(s) {
			t.Errorf("devia ser SPA: %s", s)
		}
	}
	for _, s := range []string{`<div id="root"><p>pronto</p></div>`, `<html><body>Olá</body></html>`} {
		if EhSPA(s) {
			t.Errorf("não devia ser SPA: %s", s)
		}
	}
}

func TestM3AcharNavegadorVariavel(t *testing.T) {
	t.Setenv(regras.Navegador().VariavelAmbiente, `C:\qualquer\navegador.exe`)
	if AcharNavegador() != `C:\qualquer\navegador.exe` {
		t.Fatal("a variável de ambiente manda")
	}
}

func TestM3RegrasNavegador(t *testing.T) {
	rn := regras.Navegador()
	if !strings.Contains(rn.ScriptPreencher, "{{valores}}") || !strings.Contains(rn.ScriptEtapaLogin, `pin\b`) {
		t.Fatal("scripts do navegador incompletos")
	}
	if rn.Tempos.LoginEtapasMax == 0 || rn.Tempos.ComandoMs == 0 || rn.MaxChamadas == 0 {
		t.Fatal("tempos do navegador zerados")
	}
}

// perfisSobrando: pastas temporárias de perfil que ficaram para trás.
func m3PerfisSobrando(t *testing.T) []string {
	l, _ := filepath.Glob(filepath.Join(os.TempDir(), regras.Navegador().PrefixoPerfil+"*"))
	return l
}

func m3PrecisaNavegador(t *testing.T) {
	t.Helper()
	if AcharNavegador() == "" {
		t.Skip("sem Edge/Chrome nesta máquina: navegador não testado")
	}
	m3TempProprio(t)
}

// m3TempProprio: pasta temporária só deste teste (os.TempDir lê TMP/TEMP no Windows e TMPDIR no resto). Sem ela,
// a contagem de perfis em m3PerfisSobrando via os navegadores abertos ao mesmo tempo por outros pacotes de teste
// (go test ./... roda pacotes em paralelo, todos na mesma pasta temporária) e acusava perfil "esquecido".
func m3TempProprio(t *testing.T) {
	t.Helper()
	pasta, err := os.MkdirTemp("", "sonda-teste-navegador-")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"TMP", "TEMP", "TMPDIR"} {
		t.Setenv(v, pasta)
	}
	if os.TempDir() != pasta {
		t.Fatalf("a pasta temporária não mudou: %s", os.TempDir())
	}
	// Sem t.TempDir: no Windows o navegador que acabou de sair ainda pode segurar arquivo e o teste falharia na limpeza.
	t.Cleanup(func() { os.RemoveAll(pasta) })
}

// Site de teste: uma SPA mínima e um SSO de mentira (e-mail → senha → código → "continuar conectado?" → volta).
type m3Site struct {
	*httptest.Server
	mu       sync.Mutex
	visitas  []string
	cookieSP string
	corpo    string
	tickets  map[string]string
	sessoes  map[string]string
}

func (s *m3Site) visitou(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.visitas {
		if v == p {
			return true
		}
	}
	return false
}

func m3NovoSite() *m3Site {
	s := &m3Site{tickets: map[string]string{}, sessoes: map[string]string{}}
	pagina := func(w http.ResponseWriter, corpo string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<!doctype html><html><head><title>Teste</title></head><body>"+corpo+"</body></html>")
	}
	n := 0
	porta := func(r *http.Request) string { return r.Host[strings.LastIndex(r.Host, ":")+1:] }
	novo := func() string { n++; return fmt.Sprintf("t%d", n) }
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.visitas = append(s.visitas, r.URL.Path)
		switch r.URL.Path {
		case "/spa":
			if c, err := r.Cookie("sid"); err == nil {
				s.cookieSP = c.Value
			}
			pagina(w, `<div id="root"></div><script>
fetch("/api/itens?id=1").then(r => r.json()).then(d => { document.getElementById("root").innerHTML = '<a href="/spa/detalhe">' + d.nome + '</a><form method="post" action="/spa/salvar"><input name="nota"></form>'; });
fetch("/api/pedidos", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ item: 1 }) });
fetch("/logout");
fetch("http://fora.invalid/rastreio").catch(() => {});
</script>`)
		case "/api/itens":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":1,"nome":"Item 1"}`)
		case "/api/pedidos":
			b, _ := io.ReadAll(r.Body)
			s.corpo = string(b)
			fmt.Fprint(w, `{}`)
		case "/app/sso":
			// O provedor de login fica em outra origem (localhost), como num SSO de verdade.
			http.Redirect(w, r, "http://localhost:"+porta(r)+"/idp/login?volta=/app/sso-retorno", http.StatusFound)
		case "/app/sso-retorno":
			conta := s.tickets[r.URL.Query().Get("ticket")]
			delete(s.tickets, r.URL.Query().Get("ticket"))
			if conta == "" {
				http.Redirect(w, r, "/app/sso", http.StatusFound)
				return
			}
			t := novo()
			s.sessoes[t] = conta
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: t, Path: "/app", HttpOnly: true})
			http.Redirect(w, r, "/app/painel", http.StatusFound)
		case "/app/painel":
			c, err := r.Cookie("sid")
			if err != nil || s.sessoes[c.Value] == "" {
				http.Redirect(w, r, "/app/sso", http.StatusFound)
				return
			}
			pagina(w, "<h1>Painel</h1><p>Olá, "+html.EscapeString(s.sessoes[c.Value])+"</p>")
		case "/idp/login", "/idp/fim":
			if r.Method != http.MethodPost {
				pagina(w, `<h1>Entrar</h1><form method="post" action="/idp/login"><input type="email" name="loginfmt" placeholder="E-mail"><input type="submit" value="Próximo"></form>`)
				return
			}
			_ = r.ParseForm()
			conta := r.PostForm.Get("loginfmt")
			oculto := `<input type="hidden" name="loginfmt" value="` + html.EscapeString(conta) + `">`
			switch {
			case r.URL.Path == "/idp/fim":
				t := novo()
				s.tickets[t] = conta
				http.Redirect(w, r, "http://127.0.0.1:"+porta(r)+"/app/sso-retorno?ticket="+t, http.StatusFound)
			case r.PostForm.Has("otc"):
				if r.PostForm.Get("otc") == "123456" {
					pagina(w, `<p>Continuar conectado?</p><form method="post" action="/idp/fim">`+oculto+`<input type="submit" value="Não"><input type="submit" value="Sim"></form>`)
				} else {
					pagina(w, "<p>Código errado</p>")
				}
			case r.PostForm.Has("passwd"):
				if r.PostForm.Get("passwd") == "sso123" && conta == "teste@exemplo.com.br" {
					pagina(w, `<p>Digite o código do app</p><form method="post" action="/idp/login">`+oculto+`<input type="text" name="otc" placeholder="Código"><input type="submit" value="Verificar"></form>`)
				} else {
					pagina(w, `<p>Senha incorreta</p><form method="post" action="/idp/login">`+oculto+`<input type="password" name="passwd"><input type="submit" value="Entrar"></form>`)
				}
			default:
				pagina(w, `<h1>Digite a senha</h1><form method="post" action="/idp/login">`+oculto+`<input type="password" name="passwd" placeholder="Senha"><input type="submit" value="Entrar"></form>`)
			}
		default:
			pagina(w, "Página "+html.EscapeString(r.URL.Path))
		}
	}))
	return s
}

func TestM3NavegarSPA(t *testing.T) {
	m3PrecisaNavegador(t)
	antes := len(m3PerfisSobrando(t))
	s := m3NovoSite()
	defer s.Close()
	base, _ := url.Parse(s.URL)
	var visitadas []string
	r := Navegar(context.Background(), OpcoesNavegar{
		Paginas: []string{s.URL + "/spa"},
		Cookies: []CookieNavegador{{Name: "sid", Value: "abc", Domain: base.Hostname(), Path: "/"}},
		Dentro:  func(u *url.URL) bool { return u.Host == base.Host },
		AoVisitar: func(u string) {
			visitadas = append(visitadas, u)
		},
	})
	if !r.Ok {
		t.Fatal("navegar: " + r.Detalhe)
	}
	t.Log(r.Detalhe)
	if len(visitadas) != 1 || !strings.Contains(r.Detalhe, "1 página aberta") {
		t.Errorf("avisa a página aberta: %v %s", visitadas, r.Detalhe)
	}
	tem := func(metodo, trecho string) *ChamadaNavegador {
		for i, c := range r.Chamadas {
			if c.Metodo == metodo && strings.Contains(c.URL, trecho) {
				return &r.Chamadas[i]
			}
		}
		return nil
	}
	if tem("GET", "/api/itens?id=1") == nil {
		t.Errorf("acha a API que só aparece quando o JavaScript roda: %+v", r.Chamadas)
	}
	if c := tem("POST", "/api/pedidos"); c == nil || c.Corpo != `{"item":1}` || !strings.Contains(c.Tipo, "json") {
		t.Errorf("guarda o corpo JSON da chamada: %+v", c)
	}
	if tem("GET", "fora.invalid") != nil {
		t.Error("chamada de fora do sistema não conta")
	}
	if s.visitou("/logout") {
		t.Error("o navegador não pode sair do sistema (endereço bloqueado)")
	}
	achouLink := false
	for _, l := range r.Links {
		achouLink = achouLink || strings.HasSuffix(l, "/spa/detalhe")
	}
	if !achouLink {
		t.Errorf("pega o link que o JavaScript criou: %v", r.Links)
	}
	if len(r.HTMLs) != 1 || !strings.Contains(r.HTMLs[0].HTML, `action="/spa/salvar"`) || !strings.HasSuffix(r.HTMLs[0].URL, "/spa") {
		t.Errorf("devolve o HTML montado: %+v", r.HTMLs)
	}
	if s.cookieSP != "abc" {
		t.Errorf("visita com os cookies da varredura: %q", s.cookieSP)
	}
	if len(m3PerfisSobrando(t)) > antes {
		t.Error("o perfil temporário ficou para trás")
	}
}

func TestM3LoginSSO(t *testing.T) {
	m3PrecisaNavegador(t)
	antes := len(m3PerfisSobrando(t))
	s := m3NovoSite()
	defer s.Close()
	codigo := func(context.Context) (string, error) { return "123456", nil }
	op := OpcoesLoginNavegador{URL: s.URL + "/app/sso", Usuario: "teste@exemplo.com.br", Senha: "sso123", Codigo: codigo, Origem: s.URL}
	r, err := LoginNavegador(context.Background(), op)
	if err != nil || !r.Ok {
		t.Fatalf("SSO pelo navegador: %v %s", err, r.Detalhe)
	}
	t.Log(r.Detalhe)
	if !strings.Contains(r.Detalhe, "Entrou como teste@exemplo.com.br pelo navegador (") {
		t.Errorf("detalhe: %s", r.Detalhe)
	}
	sid := ""
	for _, c := range r.Cookies {
		if c[0] == "sid" {
			sid = c[1]
		}
	}
	s.mu.Lock()
	conta := s.sessoes[sid]
	s.mu.Unlock()
	if conta != "teste@exemplo.com.br" {
		t.Errorf("entrega o cookie da sessão do sistema: %v", r.Cookies)
	}

	errada := op
	errada.Senha = "errada"
	r, err = LoginNavegador(context.Background(), errada)
	if err != nil || r.Ok || !strings.Contains(r.Detalhe, "parou") {
		t.Errorf("senha errada no SSO não passa: %v %s", err, r.Detalhe)
	}

	semCodigo := op
	semCodigo.Codigo = nil
	r, err = LoginNavegador(context.Background(), semCodigo)
	if err != nil || r.Ok || !strings.Contains(r.Detalhe, "código de verificação") {
		t.Errorf("sem o segredo, explica que o login pede o código: %v %s", err, r.Detalhe)
	}
	if len(m3PerfisSobrando(t)) > antes {
		t.Error("o perfil temporário ficou para trás")
	}
}

func TestM3Cancelamento(t *testing.T) {
	m3PrecisaNavegador(t)
	antes := len(m3PerfisSobrando(t))
	s := m3NovoSite()
	defer s.Close()
	ctx, cancelar := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancelar()
	inicio := time.Now()
	_, err := LoginNavegador(ctx, OpcoesLoginNavegador{URL: s.URL + "/app/sso", Usuario: "teste@exemplo.com.br", Senha: "sso123", Origem: s.URL,
		Codigo: func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("login cancelado devolve o erro do contexto: %v", err)
	}
	if time.Since(inicio) > 15*time.Second {
		t.Errorf("demorou para parar: %s", time.Since(inicio))
	}

	// Pânico no meio do uso: o defer de Fechar ainda mata o navegador.
	func() {
		defer func() { _ = recover() }()
		nav, err := AbrirNavegador(context.Background(), false)
		if err != nil {
			t.Fatal(err)
		}
		defer nav.Fechar()
		panic("teste")
	}()
	if len(m3PerfisSobrando(t)) > antes {
		t.Error("o perfil temporário ficou para trás")
	}
}
