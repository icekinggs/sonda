package motor

// A varredura completa contra o site vulnerável de mentira (cópia de testes/motor.js, na parte que chama varrer).
// As partes de componentes, e-mail, subdomínio, portas e base de falhas já estão nos testes m1_ e m2_.

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/dominio"
)

func vVarrer(t *testing.T, op OpcoesVarrer) Resultado {
	t.Helper()
	ctx, pare := context.WithTimeout(context.Background(), 5*time.Minute)
	defer pare()
	r, err := Varrer(ctx, op)
	if err != nil {
		t.Fatalf("varrer %s: %v", op.Alvo, err)
	}
	return r
}

func vTem(achados []banco.Achado, id, trecho string) bool {
	for _, a := range achados {
		if a.ID == id && strings.Contains(a.URL, trecho) {
			return true
		}
	}
	return false
}

func vUm(achados []banco.Achado, id string) *banco.Achado {
	for i := range achados {
		if achados[i].ID == id {
			return &achados[i]
		}
	}
	return nil
}

// vMudar: o mesmo achado, apontando para outro site (o reteste roda num site novo).
func vMudar(a banco.Achado, de, para string) banco.Achado {
	a.URL = strings.ReplaceAll(a.URL, de, para)
	if a.Ponto != nil {
		a.Ponto = []byte(strings.ReplaceAll(string(a.Ponto), de, para))
	}
	return a
}

func vDetalhe(s *Sessao) string {
	if s == nil {
		return "<sem sessão>"
	}
	return s.Detalhe
}

func vComNavegador() bool { return AcharNavegador() != "" }

func TestVVarreduraCompleta(t *testing.T) {
	if testing.Short() {
		t.Skip("varredura completa demora")
	}
	m3TempProprio(t)
	site := vNovoSite()
	var pedidos atomic.Int64
	var viuBusca atomic.Bool
	r := vVarrer(t, OpcoesVarrer{Alvo: site.URL + "/", AoPedir: func(metodo, endereco string, status int, _ time.Duration) {
		pedidos.Add(1)
		if strings.Contains(endereco, "/busca") && metodo != "" && status != 0 {
			viuBusca.Store(true)
		}
	}})
	site.Close()
	a := r.Achados
	if pedidos.Load() < 50 || !viuBusca.Load() {
		t.Fatalf("AoPedir: %d requisições, viu /busca: %v", pedidos.Load(), viuBusca.Load())
	}

	for _, c := range [][2]string{{"sem_https"}, {"sem_csp"}, {"sem_clickjacking"}, {"versao_exposta"}, {"cookie_sem_httponly"}, {"cors_aberto"},
		{"arquivo_sensivel", "/.env"}, {"xss_refletido", "/busca"}, {"sqli", "/produto"}, {"open_redirect", "/ir"},
		{"path_traversal", "/ver"}, {"ssti", "/ola"}, {"erro_detalhado"},
		{"sqli_cego_bool", "/bool"}, {"sqli_cego", "/lento"}, {"cmd_injection", "/ping"}, {"crlf_injection", "/crlf"},
		{"graphql_introspection", "/graphql"}, {"host_header"}, {"jwt_fraco"},
		{"segredo_js", "/app.js"}, {"componente:jquery", "/app.js"}, {"sourcemap_exposto", "/app.js.map"},
		{"componente:php"}, {"componente:lodash"}, {"componente:bootstrap"}, {"sem_sri", "/"},
		{"ssrf", "/miniatura"}, {"ssrf", "/avisar"}} {
		if !vTem(a, c[0], c[1]) {
			t.Errorf("deveria achar %s %s", c[0], c[1])
		}
	}
	for _, c := range [][3]string{{"xss_refletido", "/seguro", "página que escapa a saída não pode dar XSS"},
		{"arquivo_sensivel", "/.git", "não pode acusar arquivo que não existe"},
		{"sqli_cego", "/bool", "detecção por tempo não pode acusar página que não atrasa"},
		{"cmd_injection", "/lento", "detecção por tempo não pode acusar página que não atrasa"},
		{"ssrf", "/foto", "parâmetro que não busca nada não é acusado de SSRF"}} {
		if vTem(a, c[0], c[1]) {
			t.Error(c[2])
		}
	}

	// Nível de certeza (2.1): prova, evidência forte ou indício.
	for _, c := range [][2]string{{"arquivo_sensivel", "confirmada"}, {"ssti", "confirmada"}, {"path_traversal", "confirmada"},
		{"sqli", "provavel"}, {"sqli_cego", "provavel"}, {"sqli_cego_bool", "indicio"}, {"componente:php", "provavel"}} {
		if x := vUm(a, c[0]); x == nil || x.Certeza != c[1] {
			t.Errorf("certeza de %s deveria ser %s: %+v", c[0], c[1], x)
		}
	}
	if r.Precisao == nil || r.Precisao.Enviados < 50 || vUm(a, "testes_bloqueados") != nil {
		t.Errorf("precisão: %+v", r.Precisao)
	}
	// Mapa do sistema para a IA: método, caminho e nomes dos parâmetros, sem host, sem valores, sem repetir.
	if len(r.Superficie) == 0 || len(r.Superficie) > maxSuperficie {
		t.Errorf("superfície: %d entradas", len(r.Superficie))
	}
	vistoS := map[string]bool{}
	for _, x := range r.Superficie {
		if strings.Contains(x, "://") || strings.Contains(x, "?") || strings.Contains(x, "=") || vistoS[x] || !strings.Contains(x, " /") {
			t.Errorf("entrada da superfície fora do formato: %q", x)
		}
		vistoS[x] = true
	}
	if _, ok := r.Campos()["superficie"]; !ok {
		t.Error("superficie fora dos campos da varredura")
	}

	// Componentes com falha conhecida (CVE) e sem suporte
	if php := vUm(a, "componente:php"); php == nil || php.Info == nil || php.Info.Sev != "crítica" {
		t.Error("PHP 7.2.1 tem CVE crítica")
	} else {
		for _, x := range []string{"CVE-2019-11043", "Sem suporte", "x-powered-by: PHP/7.2.1"} {
			if !strings.Contains(php.Evidencia, x) {
				t.Errorf("evidência do PHP sem %q: %s", x, php.Evidencia)
			}
		}
		if !regexp.MustCompile(`versão com suporte \(8\.\d`).MatchString(php.Info.Correcao) {
			t.Errorf("sugere um ramo do PHP que ainda tem suporte: %s", php.Info.Correcao)
		}
	}
	if jq := vUm(a, "componente:jquery"); jq == nil || jq.Info == nil || !strings.Contains(jq.Info.Correcao, "3.5.0") {
		t.Error("jQuery: versão que corrige")
	}
	lodash := 0
	for _, x := range a {
		if x.ID == "componente:lodash" {
			lodash++
			if !strings.Contains(x.Evidencia, "CVE-2021-23337") {
				t.Error("lodash sem CVE-2021-23337")
			}
		}
	}
	if lodash != 1 {
		t.Errorf("script de CDN conta uma vez só: %d", lodash)
	}

	if site.visitou("/logout") {
		t.Error("não pode clicar em sair (derrubaria a sessão)")
	}
	if site.visitou("/logo.png") {
		t.Error("não precisa baixar imagens")
	}
	if !site.visitou("/secreto") || !site.visitou("/mapeado") {
		t.Error("acha páginas sem link pelo robots.txt e sitemap")
	}
	if t.Failed() {
		for _, x := range a {
			t.Logf("  %-22s %s", x.ID, x.URL)
		}
		return
	}

	// Reteste: refaz só a checagem de uma falha, nos locais onde ela apareceu.
	s := vNovoSite()
	defer s.Close()
	itens := func(id string) []banco.Achado {
		var l []banco.Achado
		for _, x := range a {
			if x.ID == id {
				l = append(l, vMudar(x, site.URL, s.URL))
			}
		}
		return l
	}
	if l := itens("sqli"); len(l) == 0 || l[0].Ponto == nil {
		t.Fatal("a falha guarda onde o parâmetro foi testado")
	}
	for _, id := range []string{"sqli", "xss_refletido", "sem_csp", "arquivo_sensivel", "cors_aberto", "sourcemap_exposto", "componente:jquery", "componente:php", "componente:lodash"} {
		rr := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/", Reteste: &Reteste{ID: id, Itens: itens(id)}})
		ok := len(rr.Achados) > 0
		for _, x := range rr.Achados {
			ok = ok && x.ID == id
		}
		if !ok {
			t.Errorf("reteste confirma %s que continua: %v", id, rr.Achados)
		}
	}
	// "Corrigida": o mesmo teste num ponto que escapa a saída não acha nada.
	var xss banco.Achado
	for _, x := range itens("xss_refletido") {
		if strings.Contains(x.URL, "/busca") {
			xss = x
		}
	}
	corrigida := vMudar(xss, "/busca", "/seguro")
	if rr := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/", Reteste: &Reteste{ID: "xss_refletido", Itens: []banco.Achado{corrigida}}}); len(rr.Achados) != 0 {
		t.Error("reteste não acha falha corrigida")
	}
	// Relatório antigo, sem o ponto guardado: lê do texto do local.
	for _, x := range itens("sqli") {
		if strings.Contains(x.URL, "/produto") {
			x.Ponto = nil
			if rr := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/", Reteste: &Reteste{ID: "sqli", Itens: []banco.Achado{x}}}); len(rr.Achados) == 0 {
				t.Error("reteste de relatório antigo")
			}
			break
		}
	}
	if s.visitou("/secreto") {
		t.Error("reteste não rastreia o site de novo")
	}
}

// APIs (OpenAPI em JSON) e telas montadas por JavaScript (navegador sem janela).
func TestVAPIeSPA(t *testing.T) {
	m3TempProprio(t)
	s := vNovoSite()
	defer s.Close()
	r := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/spa", Base: s.URL + "/", MaxPaginas: 3, TestarPost: true})
	if r.API == nil || !r.API.Ok {
		t.Fatalf("acha e lê a especificação OpenAPI: %s", vDetalhe(r.API))
	}
	for _, c := range [][3]string{{"api_doc_exposta", "/openapi.json", "avisa a documentação da API aberta"},
		{"sqli", "/api/busca", "testa parâmetro de query da API"}, {"sqli", "POST ", "testa campo do corpo JSON da API"},
		{"sqli", "/api/pedidos", "testa campo do corpo JSON da API"}, {"api_sem_autenticacao", "/api/conta", "rota que exige token mas responde sem nada"}} {
		if !vTem(r.Achados, c[0], c[1]) {
			t.Error(c[2])
		}
	}
	if s.visitou("/api/excluir-tudo") {
		t.Error("não chama rota de API perigosa")
	}
	var pedido *banco.Achado
	for i, x := range r.Achados {
		if x.ID == "sqli" && strings.Contains(x.URL, "/api/pedidos") {
			pedido = &r.Achados[i]
		}
	}
	if pedido == nil || !strings.Contains(string(pedido.Ponto), `"json":true`) {
		t.Fatal("guarda que o teste foi no corpo JSON")
	}
	if rr := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/", Reteste: &Reteste{ID: "sqli", Itens: []banco.Achado{*pedido}}}); len(rr.Achados) == 0 {
		t.Error("reteste de falha em corpo JSON")
	}
	if !vComNavegador() {
		t.Log("sem Edge/Chrome nesta máquina: navegador não testado")
		return
	}
	if r.Navegador == nil || !r.Navegador.Ok {
		t.Errorf("usa o navegador: %s", vDetalhe(r.Navegador))
	}
	if !vTem(r.Achados, "sqli", "/api/itens") {
		t.Error("acha a API que só aparece quando o JavaScript roda")
	}
	if !s.visitou("/spa/detalhe") {
		t.Error("rastreia o link que o JavaScript criou")
	}
}

// Sistema dentro de um caminho, com login automático, sessão que expira no meio e usuário comum.
func TestVControleDeAcesso(t *testing.T) {
	m3TempProprio(t)
	s := vNovoSite()
	r := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/app/painel", Base: s.URL + "/app",
		Login: &Credencial{URL: s.URL + "/app/login", Usuario: "teste", Senha: "segredo123"}, Login2: &Credencial{Usuario: "comum", Senha: "comum123"}})
	s.Close()
	if r.Sessao == nil || !r.Sessao.Ok {
		t.Fatalf("login automático: %s", vDetalhe(r.Sessao))
	}
	a := r.Achados
	sim := [][3]string{{"sqli", "/app/relatorio", "acha falha na área logada"}, {"sem_csrf", "/app/salvar", "acha formulário logado sem token CSRF"},
		{"cache_logado", "", "avisa que página logada pode ser cacheada"}}
	for _, c := range sim {
		if !vTem(a, c[0], c[1]) {
			t.Error(c[2])
		}
	}
	if vTem(a, "sessao_fixa", "") {
		t.Error("sessão que troca no login não pode ser acusada de fixation")
	}
	if ok, errado := s.logins(); ok < 2 || errado != 0 {
		t.Errorf("entra de novo quando a sessão cai (%d) e nunca testa injeção no login (%d)", ok, errado)
	}
	if r.Sessao2 == nil || !r.Sessao2.Ok {
		t.Errorf("entra também com o usuário comum: %s", vDetalhe(r.Sessao2))
	}
	for _, x := range a {
		if x.ID == "acesso_indevido" && !strings.HasSuffix(x.URL, "/app/admin") {
			t.Errorf("páginas que o comum também vê não são acusadas: %s", x.URL)
		}
		if x.ID == "sem_autenticacao" && !strings.HasSuffix(x.URL, "/app/extrato") {
			t.Errorf("páginas protegidas não são acusadas de abrir sem login: %s", x.URL)
		}
	}
	if !vTem(a, "acesso_indevido", "/app/admin") {
		t.Error("usuário comum abre a administração digitando o endereço")
	}
	if !vTem(a, "sem_autenticacao", "/app/extrato") {
		t.Error("página logada que abre sem login")
	}
	if s.visitou("/fora") || s.visitou("/busca") {
		t.Error("não sai do caminho do sistema")
	}
	if s.visitou("/app/sair") {
		t.Error("não clica em sair")
	}
	if !s.visitou("/app/.env") || !s.visitou("/.env") {
		t.Error("procura arquivos na raiz e na pasta do sistema")
	}

	s3 := vNovoSite()
	defer s3.Close()
	r3 := vVarrer(t, OpcoesVarrer{Alvo: s3.URL + "/app/painel", Base: s3.URL + "/app", Login: &Credencial{URL: s3.URL + "/app/login", Usuario: "teste", Senha: "errada"}})
	if r3.Sessao == nil || r3.Sessao.Ok || !strings.Contains(r3.Sessao.Detalhe, "recusados") {
		t.Errorf("avisa quando a senha está errada: %s", vDetalhe(r3.Sessao))
	}
}

// Login com código de verificação (2 fatores), SSO pelo navegador, erro 500 depois do login e pista do erro.
func TestVLogins(t *testing.T) {
	m3TempProprio(t)
	s := vNovoSite()
	defer s.Close()
	so := func(c Credencial) *Sessao {
		c.URL = s.URL + c.URL
		r := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/app/painel", Base: s.URL + "/app", Login: &c, SoLogin: true})
		if r.Sessao == nil {
			t.Fatalf("sem sessão no login de %s", c.Usuario)
		}
		return r.Sessao
	}
	if x := so(Credencial{URL: "/app/login", Usuario: "teste2fa", Senha: "segredo123"}); x.Ok || !strings.Contains(x.Detalhe, "código de verificação") {
		t.Errorf("sem o segredo, explica que o login pede o código: %s", x.Detalhe)
	}
	if x := so(Credencial{URL: "/app/login", Usuario: "teste2fa", Senha: "segredo123", Totp: vSegredo2FA}); !x.Ok || !strings.Contains(x.Detalhe, "código de verificação") {
		t.Errorf("entra com o código gerado do segredo: %s", x.Detalhe)
	}
	if x := so(Credencial{URL: "/app/login", Usuario: "teste500", Senha: "segredo123"}); !x.Ok || !strings.Contains(x.Detalhe, "HTTP 500") {
		t.Errorf("entrou mesmo com erro 500 depois do login: %s", x.Detalhe)
	}
	if x := so(Credencial{URL: "/app/login", Usuario: "quebra", Senha: "segredo123"}); x.Ok || !strings.Contains(x.Detalhe, "NullReferenceException em LoginController") {
		t.Errorf("mostra a pista do erro: %s", x.Detalhe)
	}
	if !vComNavegador() {
		t.Log("sem Edge/Chrome nesta máquina: SSO não testado")
		return
	}
	antes := s.quantas("/app/painel")
	sso := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/app/painel", Base: s.URL + "/app", MaxPaginas: 5,
		Login: &Credencial{URL: s.URL + "/app/sso", Usuario: "teste@exemplo.com.br", Senha: "sso123", Totp: vSegredo2FA, Navegador: true}})
	if sso.Sessao == nil || !sso.Sessao.Ok {
		t.Errorf("SSO pelo navegador: %s", vDetalhe(sso.Sessao))
	}
	if s.quantas("/app/painel")-antes < 2 {
		t.Error("depois do SSO, a varredura segue logada")
	}
	if x := so(Credencial{URL: "/app/sso", Usuario: "teste@exemplo.com.br", Senha: "errada", Totp: vSegredo2FA, Navegador: true}); x.Ok || !strings.Contains(x.Detalhe, "parou") {
		t.Errorf("senha errada no SSO não passa: %s", x.Detalhe)
	}
}

// Força bruta (opcional): o login nunca bloqueia, então acusa; as tentativas usam um usuário inexistente.
// E login / "esqueci a senha" que revelam quem tem conta.
func TestVForcaBrutaEEnumeracao(t *testing.T) {
	m3TempProprio(t)
	s6 := vNovoSite()
	r6 := vVarrer(t, OpcoesVarrer{Alvo: s6.URL + "/app/painel", Base: s6.URL + "/app", Login: &Credencial{URL: s6.URL + "/app/login", Usuario: "teste", Senha: "segredo123"}, TestarForca: true})
	s6.Close()
	if !vTem(r6.Achados, "forca_bruta", "") {
		t.Error("acusa login sem limite de tentativas")
	}
	if ok, errado := s6.logins(); errado < 6 || ok < 1 {
		t.Errorf("testou várias senhas erradas (%d) e depois entrou com a certa (%d)", errado, ok)
	}
	if vTem(r6.Achados, "enumeracao_login", "") {
		t.Error(`login que diz sempre "senha incorreta" não revela usuários`)
	}

	s := vNovoSite()
	defer s.Close()
	login := &Credencial{URL: s.URL + "/enum/login", Usuario: "teste", Senha: "segredo123"}
	r := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/enum/painel", Base: s.URL + "/enum", Login: login, TestarForca: true, TestarPost: true, MaxPaginas: 10})
	if e := vUm(r.Achados, "enumeracao_login"); e == nil || !strings.Contains(e.Evidencia, "Usuário não encontrado") || !strings.Contains(e.Evidencia, "Senha incorreta") {
		t.Errorf("login revela quem tem conta: %v", e)
	}
	rec := vUm(r.Achados, "recuperacao_revela")
	if rec == nil || !strings.Contains(rec.Evidencia, "Não há conta") || !strings.Contains(rec.Evidencia, "Enviamos") {
		t.Fatalf("esqueci a senha revela quem tem conta: %v", rec)
	}
	sem := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/enum/painel", Base: s.URL + "/enum", Login: login, MaxPaginas: 10})
	if vTem(sem.Achados, "enumeracao_login", "") || vTem(sem.Achados, "recuperacao_revela", "") {
		t.Error("sem as opções, não mexe no login nem na recuperação")
	}
	if de := vVarrer(t, OpcoesVarrer{Alvo: s.URL + "/", Login: login, Reteste: &Reteste{ID: "recuperacao_revela", Itens: []banco.Achado{*rec}}}); len(de.Achados) != 1 {
		t.Errorf("testar de novo a recuperação de senha: %d", len(de.Achados))
	}
}

// HTTPS moderno (ECDSA, TLS 1.2/1.3, só ECDHE): nenhum alerta falso de cifra, chave ou sigilo.
func TestVHTTPSModerno(t *testing.T) {
	certPem, chavePem, err := dominio.Autoassinado([]string{"localhost"}, 400)
	if err != nil {
		t.Fatal(err)
	}
	par, err := tls.X509KeyPair([]byte(certPem), []byte(chavePem))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>ok</body></html>"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{par}, MinVersion: tls.VersionTLS12}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // o certificado autoassinado é recusado de propósito
	srv.StartTLS()
	defer srv.Close()
	porta := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	r := vVarrer(t, OpcoesVarrer{Alvo: "https://localhost:" + porta + "/", MaxPaginas: 1, Navegador: NavegadorNunca})
	if !vTem(r.Achados, "tls_invalido", "") {
		t.Error("certificado autoassinado é inválido")
	}
	for _, id := range []string{"tls_antigo", "tls_cifra_fraca", "tls_sem_pfs", "tls_chave_fraca", "tls_expirando"} {
		if vTem(r.Achados, id, "") {
			t.Errorf("HTTPS moderno não pode acusar %s", id)
		}
	}
}
