package motor

// Site propositalmente vulnerável, usado só nos testes da varredura (cópia de testes/site-vulneravel.js).
// Nunca rode isto exposto na rede.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vSegredo2FA: segredo do app autenticador do usuário "teste2fa" e do SSO de mentira.
const vSegredo2FA = "JBSWY3DPEHPK3PXPJBSWY3DP"

func vCodigo2FA() string { return codigoTotp(vSegredo2FA, time.Now().Unix()/30) }

type vSite struct {
	*httptest.Server
	mu        sync.Mutex
	visitas   []string
	loginsOk  int
	loginsErr int
}

func (s *vSite) visitou(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.visitas {
		if v == p {
			return true
		}
	}
	return false
}

func (s *vSite) quantas(p string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.visitas {
		if v == p {
			n++
		}
	}
	return n
}

func (s *vSite) logins() (ok, errado int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loginsOk, s.loginsErr
}

func vNovoSite() *vSite {
	s := &vSite{}
	var trava sync.Mutex // estado do "sistema" (sessões, tickets)
	pendentes2fa := map[string]bool{}
	tickets := map[string]string{}
	sessoes := map[string]string{}
	expirou := false
	n := 0
	novo := func() string { trava.Lock(); defer trava.Unlock(); n++; return "s" + strconv.Itoa(n) + "x" }
	b64 := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	jwtNone := b64(map[string]string{"alg": "none", "typ": "JWT"}) + "." + b64(map[string]string{"usuario": "admin"}) + "."
	reSqlTempo := regexp.MustCompile(`(?i)pg_sleep\((\d+)\)|sleep\((\d+)\)|DELAY '0:0:(\d+)'|RECEIVE_MESSAGE\([^,]+,(\d+)\)`)
	reCmdTempo := regexp.MustCompile(`(?i)sleep (\d+)|ping -n (\d+)`)
	reCrlf := regexp.MustCompile(`Snd-Teste:\s*(\w+)`)
	reBool := regexp.MustCompile(`'1'='2|1=2`)
	reSsti := regexp.MustCompile(`\{\{(\d+)\*(\d+)\}\}`)
	primeiro := func(m []string) int {
		for _, x := range m[1:] {
			if x != "" {
				v, _ := strconv.Atoi(x)
				return v
			}
		}
		return 0
	}

	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		q := r.URL.Query().Get
		s.mu.Lock()
		s.visitas = append(s.visitas, p)
		s.mu.Unlock()
		h := w.Header()
		if o := r.Header.Get("Origin"); o != "" {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		pagina := func(corpo string) {
			h.Set("Content-Type", "text/html")
			w.WriteHeader(200)
			io.WriteString(w, "<html><body>"+corpo+"</body></html>")
		}
		status := func(cod int, tipo, corpo string) {
			h.Set("Content-Type", tipo)
			w.WriteHeader(cod)
			io.WriteString(w, corpo)
		}
		jsonOk := func(v any) { b, _ := json.Marshal(v); status(200, "application/json", string(b)) }
		erroSql := func() {
			status(500, "application/json", `{"erro":"SQLSTATE[42000]: Syntax error or access violation near '''"}`)
		}
		ir := func(local string, cookie string) {
			if cookie != "" {
				h.Add("Set-Cookie", cookie)
			}
			h.Set("Location", local)
			w.WriteHeader(302)
		}
		corpoBruto := func() string { b, _ := io.ReadAll(r.Body); return string(b) }
		form := func() url.Values { v, _ := url.ParseQuery(corpoBruto()); return v }
		sid := ""
		if c, err := r.Cookie("sid"); err == nil {
			sid = c.Value
		}
		temSessao := func() (string, bool) { trava.Lock(); defer trava.Unlock(); u, ok := sessoes[sid]; return u, ok }
		entrar := func(usuario string) string {
			t := novo()
			trava.Lock()
			sessoes[t] = usuario
			trava.Unlock()
			return t
		}
		contar := func(ok bool) {
			s.mu.Lock()
			if ok {
				s.loginsOk++
			} else {
				s.loginsErr++
			}
			s.mu.Unlock()
		}

		// Sistema com login em /app/ (como homologacao.empresa.com.br/portal)
		formLogin := func(erro bool) {
			e := ""
			if erro {
				e = "<p>Senha incorreta</p>"
			}
			pagina(e + `<form method="post" action="/app/login"><input type="hidden" name="csrf" value="tok123">
    <input type="text" name="usuario"><input type="password" name="senha"><input type="checkbox" name="manterConectado" value="true"><button>Entrar</button></form>`)
		}
		switch {
		case p == "/app/login":
			if r.Method != http.MethodPost {
				formLogin(false)
				return
			}
			f := form()
			senhas := map[string]string{"teste2fa": "segredo123", "teste": "segredo123", "teste500": "segredo123", "quebra": "segredo123", "comum": "comum123"}
			if s, ok := senhas[f.Get("usuario")]; f.Get("csrf") != "tok123" || !ok || s != f.Get("senha") {
				contar(false)
				formLogin(true)
				return
			}
			// Como o sistema real em IIS: com usuário e senha certos, quebra (500, sem sessão) se o pedido não parecer de navegador
			naoNavegador := f.Has("manterConectado") || r.Header.Get("Referer") == "" || !strings.Contains(r.Header.Get("User-Agent"), "Mozilla")
			if naoNavegador || f.Get("usuario") == "quebra" {
				status(500, "text/html", "<html><head><title>NullReferenceException em LoginController</title></head><body>Erro</body></html>")
				return
			}
			if f.Get("usuario") == "teste2fa" {
				pend := novo()
				trava.Lock()
				pendentes2fa[pend] = true
				trava.Unlock()
				pagina(`<p>Verificação em duas etapas: digite o código do app autenticador.</p><form method="post" action="/app/codigo"><input type="hidden" name="pendente" value="` + pend + `"><input type="text" name="codigo" autocomplete="one-time-code" inputmode="numeric"><button>Verificar</button></form>`)
				return
			}
			t := entrar(f.Get("usuario"))
			contar(true)
			destino := "/app/painel"
			if f.Get("usuario") == "teste500" {
				destino = "/app/quebrada"
			}
			ir(destino, "sid="+t+"; Path=/app; HttpOnly")
			return
		case p == "/app/codigo" && r.Method == http.MethodPost:
			f := form()
			trava.Lock()
			ok := pendentes2fa[f.Get("pendente")]
			trava.Unlock()
			if !ok || f.Get("codigo") != vCodigo2FA() {
				contar(false)
				pagina(`<p>Código de verificação incorreto.</p><form method="post" action="/app/codigo"><input type="text" name="codigo"><button>Verificar</button></form>`)
				return
			}
			trava.Lock()
			delete(pendentes2fa, f.Get("pendente"))
			trava.Unlock()
			t := entrar("teste2fa")
			contar(true)
			ir("/app/painel", "sid="+t+"; Path=/app; HttpOnly")
			return
		// SSO de mentira (como o login da Microsoft): e-mail → senha → código → "continuar conectado?" → volta ao sistema.
		case p == "/app/sso":
			ir("/idp/login?volta=/app/sso-retorno", "")
			return
		case p == "/app/sso-retorno":
			trava.Lock()
			usuario := tickets[q("ticket")]
			delete(tickets, q("ticket"))
			trava.Unlock()
			if usuario == "" {
				ir("/app/sso", "")
				return
			}
			t := entrar(usuario)
			contar(true)
			ir("/app/painel", "sid="+t+"; Path=/app; HttpOnly")
			return
		case p == "/idp/login" || p == "/idp/fim":
			if r.Method != http.MethodPost {
				pagina(`<h1>Entrar</h1><form method="post" action="/idp/login"><input type="email" name="loginfmt" placeholder="E-mail"><input type="submit" value="Próximo"></form>`)
				return
			}
			f := form()
			conta := f.Get("loginfmt")
			oculto := `<input type="hidden" name="loginfmt" value="` + html.EscapeString(conta) + `">`
			switch {
			case p == "/idp/fim":
				t := novo()
				trava.Lock()
				tickets[t] = conta
				trava.Unlock()
				ir("/app/sso-retorno?ticket="+t, "")
			case f.Has("otc"):
				if f.Get("otc") == vCodigo2FA() {
					pagina(`<p>Continuar conectado?</p><form method="post" action="/idp/fim">` + oculto + `<input type="submit" value="Não"><input type="submit" value="Sim"></form>`)
				} else {
					pagina("<p>Código errado</p>")
				}
			case f.Has("passwd"):
				if f.Get("passwd") == "sso123" && conta == "teste@exemplo.com.br" {
					pagina(`<p>Digite o código do app</p><form method="post" action="/idp/login">` + oculto + `<input type="text" name="otc" placeholder="Código"><input type="submit" value="Verificar"></form>`)
				} else {
					pagina(`<p>Senha incorreta</p><form method="post" action="/idp/login">` + oculto + `<input type="password" name="passwd"><input type="submit" value="Entrar"></form>`)
				}
			default:
				pagina(`<h1>Digite a senha</h1><form method="post" action="/idp/login">` + oculto + `<input type="password" name="passwd" placeholder="Senha"><input type="submit" value="Entrar"></form>`)
			}
			return
		// Área que revela quem tem conta: no login e no "esqueci a senha".
		case strings.HasPrefix(p, "/enum/"):
			f := form()
			tok := novo() + "9x"
			formEnum := func(msg string) {
				m := ""
				if msg != "" {
					m = "<p>" + msg + "</p>"
				}
				pagina(m + `<form method="post" action="/enum/login"><input type="hidden" name="tok" value="` + tok + `"><input type="text" name="usuario"><input type="password" name="senha"><button>Entrar</button></form><a href="/enum/esqueci-senha">esqueci</a>`)
			}
			switch {
			case p == "/enum/login":
				switch {
				case r.Method != http.MethodPost:
					formEnum("")
				case f.Get("usuario") != "teste":
					formEnum("Usuário não encontrado.")
				case f.Get("senha") != "segredo123":
					formEnum("Senha incorreta.")
				default:
					ir("/enum/painel", "sid="+entrar("teste")+"; Path=/enum; HttpOnly")
				}
			case p == "/enum/esqueci-senha":
				switch {
				case r.Method != http.MethodPost:
					pagina(`<form method="post" action="/enum/esqueci-senha"><input type="text" name="login"><button>Recuperar</button></form>`)
				case f.Get("login") == "teste":
					pagina("<p>Enviamos o link para o seu e-mail.</p>")
				default:
					pagina("<p>Não há conta com esse login.</p>")
				}
			default:
				if _, ok := temSessao(); !ok {
					ir("/enum/login", "")
					return
				}
				pagina(`<a href="/enum/esqueci-senha">esqueci a senha</a><a href="/enum/sair">sair</a>`)
			}
			return
		// Esqueceram de exigir login nesta página: abre para qualquer um, com o conteúdo da área logada.
		case p == "/app/extrato":
			pagina(`Extrato da conta 12345: saldo R$ 1.000,00 <a href="/app/sair">sair</a>`)
			return
		case p == "/app" || strings.HasPrefix(p, "/app/"):
			usuario, ok := temSessao()
			if !ok {
				ir("/app/login", "")
				return
			}
			switch p {
			// Só o menu esconde a administração do usuário comum: a página em si não confere o perfil.
			case "/app/admin":
				pagina(`<h1>Administração</h1><p>Usuários cadastrados: teste, comum. Permissões e configurações do sistema.</p><a href="/app/sair">sair</a>`)
				return
			case "/app/quebrada":
				status(500, "text/html", "Erro interno")
				return
			case "/app/painel":
				adm := `<a href="/app/admin">administração</a>`
				if usuario == "comum" {
					adm = ""
				}
				pagina(`<a href="/app/relatorio?mes=1">r</a><a href="/app/perfil">perfil</a><a href="/app/extrato">extrato</a>` + adm + `<a href="/fora">fora</a><a href="/app/sair">sair</a>`)
				return
			// Formulário que altera dados sem token anti-CSRF (área logada)
			case "/app/perfil":
				pagina(`<form method="post" action="/app/salvar"><input name="nome" value="x"><button>Salvar</button></form>`)
				return
			case "/app/relatorio":
				trava.Lock()
				primeira := !expirou
				if primeira { // a sessão expira uma vez
					expirou = true
					sessoes = map[string]string{}
				}
				trava.Unlock()
				if primeira {
					ir("/app/login", "")
					return
				}
				if strings.Contains(q("mes"), "'") {
					status(500, "text/html", "ORA-00933: SQL command not properly ended")
					return
				}
				pagina("Relatório do mês")
				return
			}
		// SSRF: busca o endereço que mandarem. /miniatura devolve o conteúdo; /avisar só chama (cego); /foto não busca nada.
		case p == "/miniatura" || p == "/avisar":
			alvo := q("imagem")
			if p == "/avisar" {
				alvo = q("webhook")
			}
			txt := ""
			ctx, pare := context.WithTimeout(context.Background(), 2*time.Second)
			if req, err := http.NewRequestWithContext(ctx, http.MethodGet, alvo, nil); err == nil {
				if resp, err := http.DefaultClient.Do(req); err == nil {
					b, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					txt = string(b)
				}
			}
			pare()
			if p == "/avisar" {
				pagina("Aviso enviado.")
			} else {
				if len(txt) > 200 {
					txt = txt[:200]
				}
				pagina("<pre>" + vEsc(txt) + "</pre>")
			}
			return
		case p == "/foto":
			pagina(`<img src="/logo.png">`)
			return
		}

		switch p {
		case "/":
			h.Add("Set-Cookie", "sessionid=1; Path=/")
			h.Add("Set-Cookie", "token="+jwtNone+"; Path=/")
			h.Set("X-Powered-By", "PHP/7.2.1")
			pagina(`<link rel="canonical" href="http://` + r.Host + `/">
      <a href="/busca?q=a">b</a><a href="/produto?id=1">p</a><a href="/produto?id=2">p2</a>
      <a href="/ir?url=/">i</a><a href="/ver?arquivo=a.txt">v</a><a href="/seguro?q=x">s</a><a href="/ola?nome=x">o</a>
      <a href="/bool?id=1">bo</a><a href="/lento?id=1">le</a><a href="/ping?host=a">pi</a><a href="/crlf?x=1">cr</a><a href="/miniatura?imagem=http://127.0.0.1/a.png">mi</a><a href="/avisar?webhook=http://127.0.0.1/x">wh</a><a href="/foto?arquivo=a.png">fo</a>
      <a href="/quebrado">q</a><a href="/logout">sair</a><img src="/logo.png">
      <script src="/app.js"></script><script src="https://cdn.ext.example/x.js"></script>
      <script src="https://cdn.ext.example/ajax/libs/lodash.js/4.17.15/lodash.min.js"></script>
      <link rel="stylesheet" href="https://cdn.ext.example/npm/bootstrap@3.3.7/dist/css/bootstrap.min.css">`)
		// JavaScript com segredo, biblioteca velha e source map
		case "/app.js":
			status(200, "application/javascript", "/*! jQuery v3.1.0 */\nvar aws=\"AKIAIOSFODNN7EXAMPLE\";\n//# sourceMappingURL=/app.js.map")
		case "/app.js.map":
			status(200, "application/json", `{"version":3,"sources":["src/app.ts"],"mappings":""}`)
		// robots.txt e sitemap revelam páginas sem link
		case "/robots.txt":
			status(200, "text/plain", "User-agent: *\nDisallow: /secreto\nSitemap: http://"+r.Host+"/sitemap.xml")
		case "/sitemap.xml":
			status(200, "application/xml", "<urlset><url><loc>http://"+r.Host+"/mapeado</loc></url></urlset>")
		case "/secreto":
			pagina("Área secreta sem link")
		case "/mapeado":
			pagina("Página do sitemap")
		// SQLi cego booleano: condição falsa encurta a resposta
		case "/bool":
			if reBool.MatchString(q("id")) {
				pagina("x")
			} else {
				pagina(strings.Repeat("Registro completo com muitos detalhes do cliente aqui. ", 4))
			}
		// SQLi cego por tempo: respeita o pg_sleep/sleep/WAITFOR pedido
		case "/lento":
			if m := reSqlTempo.FindStringSubmatch(q("id")); m != nil {
				time.Sleep(time.Duration(primeiro(m)) * time.Second)
			}
			pagina("ok")
		// Injeção de comando por tempo: respeita o sleep/ping pedido
		case "/ping":
			if m := reCmdTempo.FindStringSubmatch(q("host")); m != nil {
				time.Sleep(time.Duration(primeiro(m)) * time.Second)
			}
			pagina("pong")
		// CRLF: reflete quebra de linha num cabeçalho de resposta
		case "/crlf":
			if m := reCrlf.FindStringSubmatch(q("x")); m != nil {
				h.Set("Snd-Teste", m[1])
			}
			pagina("ok")
		// GraphQL com introspecção aberta
		case "/graphql":
			if r.Method == http.MethodPost && strings.Contains(corpoBruto(), "__schema") {
				status(200, "application/json", `{"data":{"__schema":{"types":[{"name":"Query"}]}}}`)
				return
			}
			status(400, "application/json", "{}")
		case "/busca":
			pagina("Resultados para " + q("q"))
		case "/seguro":
			pagina("Resultados para " + vEsc(q("q")))
		case "/ola":
			pagina("Olá " + vEsc(reSsti.ReplaceAllStringFunc(q("nome"), func(x string) string {
				m := reSsti.FindStringSubmatch(x)
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				return strconv.Itoa(a * b)
			})))
		case "/produto":
			if strings.Contains(q("id"), "'") {
				status(500, "text/html", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server")
				return
			}
			pagina("Produto")
		case "/quebrado":
			status(500, "text/html", "Traceback (most recent call last):\n  File app.py")
		case "/ir":
			ir(strings.NewReplacer("\r", "", "\n", "").Replace(q("url")), "")
		case "/ver":
			if strings.Contains(q("arquivo"), "etc/passwd") {
				pagina("root:x:0:0:root:/root:/bin/bash")
			} else {
				pagina("conteudo")
			}
		case "/.env":
			status(200, "text/plain", "APP_KEY=base64:abc\nDB_PASSWORD=segredo")
		// API documentada em OpenAPI: busca e pedido com erro de SQL; "conta" diz exigir token, mas não confere.
		case "/openapi.json":
			status(200, "application/json", `{"openapi":"3.0.3","info":{"title":"API de teste","version":"1"},"servers":[{"url":"/"}],
"components":{"securitySchemes":{"token":{"type":"http","scheme":"bearer"}},"schemas":{"Pedido":{"type":"object","properties":{"cliente":{"type":"string","example":"Maria"},"quantidade":{"type":"integer"}}}}},
"paths":{"/api/busca":{"get":{"parameters":[{"name":"termo","in":"query","schema":{"type":"string"}}]}},
"/api/pedidos":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Pedido"}}}}}},
"/api/conta":{"get":{"security":[{"token":[]}]}},
"/api/excluir-tudo":{"post":{}}}}`)
		case "/api/busca":
			if strings.Contains(q("termo"), "'") {
				erroSql()
				return
			}
			jsonOk(map[string]any{"itens": []any{}})
		case "/api/pedidos":
			var c map[string]any
			_ = json.Unmarshal([]byte(corpoBruto()), &c)
			if strings.Contains(fmt.Sprint(c["cliente"]), "'") {
				erroSql()
				return
			}
			jsonOk(map[string]any{"ok": true})
		case "/api/conta":
			jsonOk(map[string]any{"titular": "Maria", "saldo": 1000})
		// Tela montada por JavaScript: os dados vêm de uma API que só aparece quando o navegador roda o script.
		case "/spa":
			pagina(`<div id="root"></div><script>fetch("/api/itens?id=1").then(r => r.json()).then(d => { document.getElementById("root").innerHTML = '<a href="/spa/detalhe">' + d.nome + "</a>"; });</script>`)
		case "/spa/detalhe":
			pagina("Detalhe do item")
		case "/api/itens":
			if strings.Contains(q("id"), "'") {
				erroSql()
				return
			}
			jsonOk(map[string]any{"id": q("id"), "nome": "Item 1"})
		default:
			status(404, "text/html", "<h1>Página não encontrada</h1>")
		}
	}))
	return s
}

// vEsc: o escape do site em JavaScript (&#NN; para < > " ' &).
func vEsc(s string) string {
	var b strings.Builder
	for _, c := range s {
		if strings.ContainsRune(`<>"'&`, c) {
			fmt.Fprintf(&b, "&#%d;", c)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}
