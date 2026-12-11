package servidor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// r2Ambiente: Sonda numa pasta temporária com um administrador logado.
type r2Ambiente struct {
	t     *testing.T
	s     *Servidor
	token string
	csrf  string
	admin *banco.Usuario
}

func r2Novo(t *testing.T) *r2Ambiente {
	t.Helper()
	dir := t.TempDir()
	d, err := banco.Abrir(dir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Novo(d)
	if err != nil {
		t.Fatal(err)
	}
	h := banco.HashSenha("senha-do-admin-123")
	u := &banco.Usuario{ID: banco.NovoID(), Nome: "Admin", Login: "admin", Papel: "admin", Ativo: true, Sal: h.Sal, Hash: h.Hash}
	d.Usuarios = append(d.Usuarios, u)
	s.instalacao.token = ""
	a := &r2Ambiente{t: t, s: s, admin: u}
	a.token = s.sessoes.Nova(u.ID)
	_, x, _ := s.sessoes.Pegar(a.token)
	a.csrf = x.CSRF
	return a
}

// pedir: GET (campos nil) ou POST com o CSRF. Devolve status, location e corpo.
func (a *r2Ambiente) pedir(caminho string, campos map[string]string) (int, string, string) {
	a.t.Helper()
	var req *http.Request
	if campos == nil {
		req = httptest.NewRequest("GET", caminho, nil)
	} else {
		v := url.Values{"csrf": {a.csrf}}
		for k, x := range campos {
			v.Set(k, x)
		}
		req = httptest.NewRequest("POST", caminho, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.RemoteAddr = "127.0.0.1:5000"
	req.AddCookie(&http.Cookie{Name: "sonda", Value: a.token})
	w := httptest.NewRecorder()
	a.s.ServeHTTP(w, req)
	return w.Code, w.Header().Get("Location"), w.Body.String()
}

// auditoria: os registros, do mais novo para o mais antigo, como "acao|detalhe".
func (a *r2Ambiente) auditoria() []string {
	var out []string
	for _, r := range a.s.D.Auditoria.Ler(1000) {
		out = append(out, r.Acao+"|"+r.Detalhe)
	}
	return out
}

func (a *r2Ambiente) ultimaAuditoria() string {
	l := a.auditoria()
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func r2Contem(t *testing.T, corpo, trecho, msg string) {
	t.Helper()
	if !strings.Contains(corpo, trecho) {
		t.Fatalf("%s: não achei %q", msg, trecho)
	}
}

func TestR2Sistemas(t *testing.T) {
	a := r2Novo(t)
	st, _, html := a.pedir("/sistemas", map[string]string{"nome": "Ruim", "url": "ftp://x"})
	if st != 400 {
		t.Fatalf("status %d", st)
	}
	r2Contem(t, html, "Endereço inválido", "endereço inválido")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "", "url": "https://h.exemplo"})
	r2Contem(t, html, "Dê um nome ao sistema.", "sem nome")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "loginUrl": "http://outro.com/login", "loginUsuario": "teste", "loginSenha": "x"})
	r2Contem(t, html, "mesmo endereço", "login de outro site")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "openapi": "http://outro.exemplo/openapi.json"})
	r2Contem(t, html, "mesmo site do sistema", "openapi de outro site")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "responsavelNome": "Equipe"})
	r2Contem(t, html, "Informe o e-mail do responsável", "responsável sem e-mail")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "responsavelEmails": "nao-e-email"})
	r2Contem(t, html, "E-mail do responsável inválido: nao-e-email", "e-mail ruim")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "loginUrl": "https://h.exemplo/app/login", "loginUsuario": "t", "loginSenha": "s", "loginTotp": "não é base32!"})
	r2Contem(t, html, "Segredo do código de verificação inválido", "totp ruim")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "agendaFreq": "mensal", "agendaHora": "02:00", "agendaDiaMes": "31"})
	r2Contem(t, html, "dia do mês precisa ser de 1 a 28", "dia do mês")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "bloqueioDe": "08:00", "bloqueioAte": "18:00", "agendaFreq": "diaria", "agendaHora": "09:00"})
	r2Contem(t, html, "O horário da agenda (09:00) cai dentro do horário proibido (08:00 às 18:00). Escolha outro.", "agenda no horário proibido")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "bloqueioDe": "08:00"})
	r2Contem(t, html, "começo e o fim do horário proibido", "bloqueio pela metade")
	r2Contem(t, html, `name="bloqueioDe" type="time" value="08:00"`, "o rascunho volta ao formulário")
	campoData := func(d time.Duration) string { return time.Now().Add(d).In(a.s.D.Local()).Format("2006-01-02T15:04") }
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "manutencaoAte": campoData(40 * 24 * time.Hour)})
	r2Contem(t, html, "no máximo 30 dias", "manutenção longa")
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "manutencaoDe": campoData(2 * time.Hour), "manutencaoAte": campoData(time.Hour)})
	r2Contem(t, html, "terminar depois de começar", "manutenção invertida")

	st, loc, _ := a.pedir("/sistemas", map[string]string{"nome": "App de teste", "url": "https://H.exemplo/app/?x=1", "loginUrl": "https://h.exemplo/app/login", "loginUsuario": "teste", "loginSenha": "segredo123",
		"responsavelNome": "Equipe", "responsavelEmails": "a@empresa.com.br, b@empresa.com.br", "agendaFreq": "semanal", "agendaDiaSemana": "1", "agendaHora": "03:00", "agendaMax": "10"})
	if st != 303 || loc != "/sistemas?ok=sistema" {
		t.Fatalf("cadastro: %d %q", st, loc)
	}
	if got := a.ultimaAuditoria(); got != "sistema_add|App de teste (https://h.exemplo/app) com login automático, responsável a@empresa.com.br b@empresa.com.br, agendada toda segunda, 03:00" {
		t.Fatalf("auditoria: %q", got)
	}
	sis := a.s.D.Sistemas[0]
	if sis.Login.Senha == "segredo123" || sis.Agenda.Desde == "" || *sis.Agenda.Dia != 1 || sis.Perfil != "" {
		t.Fatalf("gravado errado: %+v %+v", sis.Login, sis.Agenda)
	}
	_, _, html = a.pedir("/sistemas", map[string]string{"nome": "Outro", "url": "https://h.exemplo/app"})
	r2Contem(t, html, "Já existe um sistema com esse endereço.", "endereço repetido")

	// Editar sem digitar a senha mantém a salva; segundo usuário precisa de senha.
	desde := sis.Agenda.Desde
	base := map[string]string{"nome": "App de teste", "url": "https://h.exemplo/app", "loginUrl": "https://h.exemplo/app/login", "loginUsuario": "teste", "agendaFreq": "semanal", "agendaDiaSemana": "1", "agendaHora": "03:00", "agendaMax": "10"}
	base["login2Usuario"] = "comum"
	_, _, html = a.pedir("/sistemas/"+sis.ID, base)
	r2Contem(t, html, "senha do segundo usuário", "segundo usuário sem senha")
	base["login2Senha"] = "comum123"
	senhaAntes := sis.Login.Senha
	if st, loc, _ := a.pedir("/sistemas/"+sis.ID, base); st != 303 || loc != "/sistemas?ok=sistema" {
		t.Fatalf("editar: %d %q", st, loc)
	}
	if sis.Login.Senha != senhaAntes || sis.Login2 == nil || sis.Agenda.Desde != desde || sis.Responsavel != nil {
		t.Fatal("editar perdeu dados")
	}
	if got := a.ultimaAuditoria(); !strings.HasPrefix(got, "sistema_alterado|App de teste (https://h.exemplo/app) com login automático e usuário comum") {
		t.Fatalf("auditoria: %q", got)
	}

	// Tela de edição, testar login sem o motor e remover.
	if st, _, html := a.pedir("/sistemas/"+sis.ID, nil); st != 200 || !strings.Contains(html, "Salvar alterações") {
		t.Fatal("tela de edição")
	}
	loginAntes := ganchoTestarLogin
	ganchoTestarLogin = nil
	defer func() { ganchoTestarLogin = loginAntes }()
	_, _, html = a.pedir("/sistemas/"+sis.ID+"/testar", map[string]string{})
	r2Contem(t, html, "App de teste: esta versão ainda não testa o login automático", "testar sem motor")
	if got := a.ultimaAuditoria(); got != "login_testado|App de teste: falhou" {
		t.Fatalf("auditoria: %q", got)
	}
	if _, loc, _ := a.pedir("/sistemas/"+sis.ID+"/remover", map[string]string{}); loc != "/sistemas?ok=removido" || len(a.s.D.Sistemas) != 0 {
		t.Fatal("remover")
	}
	if _, loc, _ := a.pedir("/sistemas/00000000-0000-0000-0000-000000000000", map[string]string{}); loc != "/sistemas" {
		t.Fatal("sistema inexistente")
	}
	if _, _, html := a.pedir("/sistemas/novo?url=https%3A%2F%2Fhomologacao.exemplo.test&nome=homologacao.exemplo.test", nil); !strings.Contains(html, `value="https://homologacao.exemplo.test"`) {
		t.Fatal("novo com sugestão")
	}
}

func TestR2TestarLoginComGancho(t *testing.T) {
	a := r2Novo(t)
	antes := ganchoTestarLogin
	defer func() { ganchoTestarLogin = antes }()
	ganchoTestarLogin = func(ctx context.Context, op OpcoesVarredura) (bool, string) {
		if op.Login["senha"] != "segredo123" && op.Login["senha"] != "comum123" {
			return false, "senha errada"
		}
		return true, "Entrou como " + op.Login["usuario"].(string) + "."
	}
	a.pedir("/sistemas", map[string]string{"nome": "App", "url": "https://h.exemplo/app", "loginUrl": "https://h.exemplo/app/login", "loginUsuario": "teste", "loginSenha": "segredo123", "login2Usuario": "comum", "login2Senha": "comum123"})
	id := a.s.D.Sistemas[0].ID
	_, _, html := a.pedir("/sistemas/"+id+"/testar", map[string]string{})
	r2Contem(t, html, "App: Entrou como teste. Usuário comum: Entrou como comum.", "os dois usuários")
	if got := a.ultimaAuditoria(); got != "login_testado|App: ok; usuário comum: ok" {
		t.Fatalf("auditoria: %q", got)
	}
}

func TestR2Usuarios(t *testing.T) {
	a := r2Novo(t)
	_, _, html := a.pedir("/usuarios", map[string]string{"nome": "Ana", "login": "a"})
	r2Contem(t, html, "Preencha nome e um usuário com 3 a 40 letras", "login curto")
	_, _, html = a.pedir("/usuarios", map[string]string{"nome": "Ana", "login": "admin"})
	r2Contem(t, html, "Já existe um usuário com esse login.", "login repetido")
	_, _, html = a.pedir("/usuarios", map[string]string{"nome": "Ana", "login": "ana", "email": "ruim"})
	r2Contem(t, html, "E-mail inválido.", "e-mail ruim")
	st, _, html := a.pedir("/usuarios", map[string]string{"nome": "Ana Analista", "login": "Ana", "papel": "analista", "email": "Ana@Empresa.com.br"})
	if st != 200 || !regexp.MustCompile(`<code class="senha-valor"[^>]*>[A-Za-z0-9_-]{16}<`).MatchString(html) {
		t.Fatalf("criar: %d", st)
	}
	if got := a.ultimaAuditoria(); got != "usuario_criado|ana (analista)" {
		t.Fatalf("auditoria: %q", got)
	}
	ana := a.s.D.UsuarioPorLogin("ana")
	if ana.Email != "ana@empresa.com.br" || !ana.TrocarSenha {
		t.Fatal("usuário gravado errado")
	}
	_, _, html = a.pedir("/usuarios", map[string]string{"nome": "Outra", "login": "outra", "email": "ana@empresa.com.br"})
	r2Contem(t, html, "Já existe um usuário com esse e-mail.", "e-mail repetido")

	acao := func(qual string, campos map[string]string) (int, string, string) {
		if campos == nil {
			campos = map[string]string{}
		}
		return a.pedir("/usuarios/"+ana.ID+"/"+qual, campos)
	}
	if _, loc, _ := acao("papel", nil); loc != "/usuarios?ok=alterado" || ana.Papel != "admin" || a.ultimaAuditoria() != "usuario_alterado|ana: papel admin" {
		t.Fatal("papel")
	}
	if _, loc, _ := acao("ativo", nil); loc != "/usuarios?ok=alterado" || ana.Ativo || a.ultimaAuditoria() != "usuario_alterado|ana: desativado" {
		t.Fatal("desativar")
	}
	acao("ativo", nil)
	if !ana.Ativo || a.ultimaAuditoria() != "usuario_alterado|ana: reativado" {
		t.Fatal("reativar")
	}
	acao("email", map[string]string{"email": ""})
	if ana.Email != "" || a.ultimaAuditoria() != "usuario_alterado|ana: e-mail apagado" {
		t.Fatal("apagar e-mail")
	}
	ana.DuasEtapas = &banco.DuasEtapas{Ativo: true}
	if _, loc, _ := acao("duasetapas", nil); loc != "/usuarios?ok=alterado" || ana.DuasEtapas != nil || a.ultimaAuditoria() != "duas_etapas_redefinida|ana" {
		t.Fatal("duas etapas")
	}
	hash := ana.Hash
	if st, _, html := acao("senha", nil); st != 200 || ana.Hash == hash || !ana.TrocarSenha || ana.SenhaProvisoriaEm == "" || !strings.Contains(html, "senha-valor") {
		t.Fatal("senha provisória")
	}
	// O próprio usuário não muda o próprio papel; o último administrador não sai.
	if _, loc, _ := a.pedir("/usuarios/"+a.admin.ID+"/papel", map[string]string{}); loc != "/usuarios" {
		t.Fatal("mudou o próprio papel")
	}
	acao("papel", nil) // ana volta a analista: admin fica sozinho
	if a.admin.Papel != "admin" || ana.Papel != "analista" {
		t.Fatal("papéis")
	}
}

func TestR2ContaEmpresa(t *testing.T) {
	a := r2Novo(t)
	_, _, html := a.pedir("/usuarios/conta-empresa", map[string]string{"ativo": "1", "provedor": "microsoft", "tenant": "common", "clientId": "x", "segredo": "y"})
	if !regexp.MustCompile(`common.{0,20}não serve`).MatchString(html) {
		t.Fatal("aceitou o tenant common")
	}
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"provedor": "oidc", "emissor": "http://x", "dominios": "empresa"})
	r2Contem(t, html, "Domínio de e-mail inválido.", "domínio ruim")
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"provedor": "oidc", "emissor": "http://idp.exemplo"})
	r2Contem(t, html, "O emissor precisa ser um endereço https://.", "emissor http")

	// Provedor de mentira que publica a configuração.
	var iss string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks"})
		case "/jwks":
			w.Write([]byte(`{"keys":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	iss = idp.URL
	t.Setenv("SONDA_SSO_HTTP", "1")
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"ativo": "1", "provedor": "oidc", "emissor": iss + "/", "clientId": "sonda-app"})
	r2Contem(t, html, "Informe o client secret.", "sem segredo")
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"ativo": "1", "provedor": "oidc", "emissor": iss, "clientId": "sonda-app", "segredo": "segredo-oidc", "dominios": "@Empresa.com.br empresa.com.br", "criar": "1"})
	r2Contem(t, html, "Configuração conferida e salva", "salvou")
	if got := a.ultimaAuditoria(); got != "sso_configurado|ligado: "+iss+" (empresa.com.br), cria analistas" {
		t.Fatalf("auditoria: %q", got)
	}
	x := r2LerSSO(a.s.D)
	if !x.Ativo || x.Segredo == "" || x.Segredo == "segredo-oidc" || x.Retorno != "http://example.com/login/empresa/retorno" {
		t.Fatalf("gravado: %+v", x)
	}
	// Mesmo aplicativo: o segredo salvo continua.
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"ativo": "1", "provedor": "oidc", "emissor": iss, "clientId": "sonda-app"})
	r2Contem(t, html, "Configuração conferida e salva", "manteve o segredo")
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"ativo": "1", "provedor": "oidc", "emissor": iss + "/outro", "clientId": "sonda-app", "segredo": "s"})
	r2Contem(t, html, "Não consegui ler a configuração do provedor em "+iss+"/outro: o provedor respondeu HTTP 404 na configuração", "provedor sem configuração")
	_, _, html = a.pedir("/usuarios/conta-empresa", map[string]string{"provedor": "oidc", "emissor": iss, "clientId": "sonda-app"})
	r2Contem(t, html, "Login pela conta da empresa desligado.", "desligar")
}

func TestR2Atualizacoes(t *testing.T) {
	a := r2Novo(t)
	if st, _, html := a.pedir("/atualizacoes", nil); st != 200 || !strings.Contains(html, "Atualizações") {
		t.Fatal("tela")
	}
	_, _, html := a.pedir("/atualizacoes/verificar", map[string]string{})
	r2Contem(t, html, "Está na versão mais nova.", "verificar sem atualizador")
	st, _, html := a.pedir("/atualizacoes/aplicar", map[string]string{})
	if st != 500 || !strings.Contains(html, "Não foi possível atualizar: Já está na versão mais nova.") {
		t.Fatalf("aplicar: %d", st)
	}
	_, _, html = a.pedir("/atualizacoes/config", map[string]string{"repo": "ruim", "ramo": "main"})
	r2Contem(t, html, "Repositório (dono/nome) ou ramo inválido.", "repo ruim")
	a.pedir("/atualizacoes/base-automatica", map[string]string{})
	if !a.s.D.Preferencias.BaseFalhas.Desligada || a.ultimaAuditoria() != "base_falhas_config|desligou a atualização automática" {
		t.Fatal("desligar base automática")
	}
	_, _, html = a.pedir("/atualizacoes/base-automatica", map[string]string{})
	r2Contem(t, html, "Atualização automática da base ligada.", "ligar")

	antes := ganchoBaseFalhas
	defer func() { ganchoBaseFalhas = antes }()
	b := &r2BaseFalsa{}
	ganchoBaseFalhas = b
	_, _, html = a.pedir("/atualizacoes/base", map[string]string{})
	r2Contem(t, html, "Baixando a base de falhas", "baixar base")
	if !b.pediu || a.ultimaAuditoria() != "base_falhas|pedido pela tela" {
		t.Fatal("base não foi pedida")
	}
	r2Contem(t, html, "Ainda não baixada", "cartão da base")
	_, _, html = a.pedir("/atualizacoes/base", map[string]string{"voltar": "base"})
	r2Contem(t, html, "Base de falhas conhecidas", "voltar para a tela da base")
}

func TestR2TelaBase(t *testing.T) {
	a := r2Novo(t)
	st, _, html := a.pedir("/atualizacoes/base", nil)
	if st != 200 {
		t.Fatalf("status %d", st)
	}
	r2Contem(t, html, "Base de falhas conhecidas", "título")
	r2Contem(t, html, "CVE-2020-11022", "falha embutida do jQuery")
	r2Contem(t, html, "antes da 3.5.0", "faixa de versões")
	r2Contem(t, html, "https://nvd.nist.gov/vuln/detail/CVE-2020-11022", "link da NVD")
	r2Contem(t, html, "Fim de suporte", "seção de suporte")
	_, _, html = a.pedir("/atualizacoes/base?comp=jquery&sev=m%C3%A9dia", nil)
	r2Contem(t, html, "CVE-2019-11358", "filtro por componente")
	if strings.Contains(html, "CVE-2024-4577") {
		t.Fatal("filtro por componente deixou passar outro componente")
	}
	_, _, html = a.pedir("/atualizacoes/base?busca=prot%C3%B3tipo&comp=inexistente&sev=%3Cscript%3E", nil)
	r2Contem(t, html, "CVE-2019-11358", "busca no resumo")
	if strings.Contains(html, "<script>") || strings.Contains(html, "CVE-2020-11022") {
		t.Fatal("filtro inválido ou busca")
	}
	_, _, html = a.pedir("/atualizacoes/base?busca=nao-existe-isso", nil)
	r2Contem(t, html, "Nenhuma falha com esses filtros.", "vazio")
}

type r2BaseFalsa struct{ pediu bool }

func (b *r2BaseFalsa) Estado() telas.EstadoBase { return telas.EstadoBase{} }
func (b *r2BaseFalsa) Atualizar()               { b.pediu = true }

func TestR2Endereco(t *testing.T) {
	a := r2Novo(t)
	if st, _, html := a.pedir("/endereco", nil); st != 200 || !strings.Contains(html, "Falta um arquivo desta versão") {
		t.Fatal("tela sem o módulo de domínio")
	}
	_, _, html := a.pedir("/endereco/so-cloudflare", map[string]string{"ligar": "1"})
	r2Contem(t, html, "só aceita conexões que venham da Cloudflare", "ligar só Cloudflare")
	if !a.s.D.Config.SoCloudflare || a.ultimaAuditoria() != "so_cloudflare|ligado" {
		t.Fatal("não gravou")
	}
	var cfg map[string]any
	banco.LerJSON(filepath.Join(a.s.D.Dir, "config.json"), &cfg)
	if cfg["soCloudflare"] != true {
		t.Fatalf("config.json: %v", cfg)
	}
	a.pedir("/endereco/so-cloudflare", map[string]string{"ligar": "0"})
	if a.s.D.Config.SoCloudflare {
		t.Fatal("desligar")
	}

	// Com o módulo de domínio: validação e troca de porta.
	antesD, antesA := ganchoDominio, ganchoAtualizador
	defer func() { ganchoDominio, ganchoAtualizador = antesD, antesA }()
	dom := &r2DominioFalso{}
	ganchoDominio = dom
	_, _, html = a.pedir("/endereco", map[string]string{"nome": "sonda"})
	r2Contem(t, html, "Informe um nome completo", "nome curto")
	_, _, html = a.pedir("/endereco", map[string]string{"nome": "sonda.empresa.com.br", "dnsTipo": "cloudflare"})
	r2Contem(t, html, "token de API da Cloudflare", "sem token")
	_, _, html = a.pedir("/endereco", map[string]string{"nome": "sonda.empresa.com.br", "certTipo": "cloudflare"})
	r2Contem(t, html, "só funciona com o registro criado na Cloudflare", "proxy sem DNS")
	if _, loc, _ := a.pedir("/endereco", map[string]string{"nome": "Sonda.Empresa.com.br.", "dnsTipo": "manual", "certTipo": "proprio"}); loc != "/endereco?ok=endereco" || dom.config.Nome != "sonda.empresa.com.br" || !dom.config.IPAuto {
		t.Fatalf("salvar: %q %+v", loc, dom.config)
	}
	if a.ultimaAuditoria() != "endereco_configurado|sonda.empresa.com.br · DNS: manual · certificado: proprio" {
		t.Fatal(a.ultimaAuditoria())
	}

	_, _, html = a.pedir("/endereco/porta", map[string]string{"porta": "70000"})
	r2Contem(t, html, "Porta inválida", "porta inválida")
	_, _, html = a.pedir("/endereco/porta", map[string]string{"porta": "1234"})
	r2Contem(t, html, "não está rodando como serviço", "sem inicializador")
	ganchoAtualizador = r2AtuFalso{}
	ocupada, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ocupada.Close()
	a.s.D.Config.Host = "127.0.0.1"
	po := strconv.Itoa(ocupada.Addr().(*net.TCPAddr).Port)
	_, _, html = a.pedir("/endereco/porta", map[string]string{"porta": po})
	r2Contem(t, html, "A porta "+po+" já está em uso", "porta ocupada")
	livre, _ := net.Listen("tcp", "127.0.0.1:0")
	nova := livre.Addr().(*net.TCPAddr).Port
	livre.Close()
	saiu := make(chan int, 1)
	a.s.Sair = func(c int) { saiu <- c }
	os.WriteFile(filepath.Join(a.s.D.Dir, "porta-falhou.json"), []byte(`{"porta":1,"erro":"x"}`), 0o600)
	antiga := a.s.D.Config.Porta
	_, _, html = a.pedir("/endereco/porta", map[string]string{"porta": strconv.Itoa(nova)})
	r2Contem(t, html, "Mudando para a porta "+strconv.Itoa(nova), "mudando")
	r2Contem(t, html, "url=http://example.com:"+strconv.Itoa(nova)+"/endereco", "destino")
	if a.s.D.Config.Porta != nova || a.s.D.Config.PortaAnterior != antiga {
		t.Fatal("porta não gravada")
	}
	if _, err := os.Stat(filepath.Join(a.s.D.Dir, "porta-falhou.json")); err == nil {
		t.Fatal("porta-falhou.json ficou")
	}
	select {
	case c := <-saiu:
		if c != Reiniciar {
			t.Fatal(c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("não reiniciou")
	}
}

type r2DominioFalso struct{ config DadosEndereco }

func (d *r2DominioFalso) Estado() *telas.EstadoDominio {
	return &telas.EstadoDominio{PortasProxyCloudflare: []int{443, 8443}}
}
func (d *r2DominioFalso) IPsDaMaquina() []telas.IPMaquina { return nil }
func (d *r2DominioFalso) NomeValido(n string) bool {
	return strings.Count(n, ".") >= 1 && r2DominioOK(n)
}
func (d *r2DominioFalso) SoInterno(n string) bool { return strings.HasSuffix(n, ".local") }
func (d *r2DominioFalso) Configurar(x DadosEndereco) error {
	d.config = x
	return nil
}
func (d *r2DominioFalso) AplicarTudo(string) {}
func (d *r2DominioFalso) Conferir(context.Context) (*telas.ConferenciaDNS, error) {
	return &telas.ConferenciaDNS{}, nil
}
func (d *r2DominioFalso) GerarCertificado(string) error  { return nil }
func (d *r2DominioFalso) ContinuarGratuito(string) error { return nil }
func (d *r2DominioFalso) CancelarManual() error          { return nil }

type r2AtuFalso struct{}

func (r2AtuFalso) Configuracao() telas.ConfigAtualizacao    { return telas.ConfigAtualizacao{} }
func (r2AtuFalso) RodandoComInicializador() bool            { return true }
func (r2AtuFalso) Verificar(context.Context)                {}
func (r2AtuFalso) TemNovidade() bool                        { return false }
func (r2AtuFalso) Configurar(string, string, *string) error { return nil }
func (r2AtuFalso) Aplicar(context.Context) (string, error)  { return "", nil }

func TestR2Descoberta(t *testing.T) {
	a := r2Novo(t)
	_, _, html := a.pedir("/sistemas/descobrir", map[string]string{"dominio": "não é domínio"})
	r2Contem(t, html, "Domínio inválido", "domínio ruim")
	a.s.D.Sistemas = append(a.s.D.Sistemas, &banco.Sistema{ID: banco.NovoID(), Nome: "www", URL: "https://www.exemplo.com.br"})
	if r2DominioSugerido(a.s.D) != "exemplo.com.br" {
		t.Fatal("sugerido")
	}
	antes := ganchoDescobrirNomes
	defer func() { ganchoDescobrirNomes = antes }()
	pronto := make(chan bool, 1)
	ganchoDescobrirNomes = func(ctx context.Context, d string) ([]banco.NomeDescoberto, error) {
		defer func() { pronto <- true }()
		return []banco.NomeDescoberto{{Nome: "homologacao." + d, IP: "10.0.0.1"}, {Nome: "www." + d, IP: "10.0.0.2"}}, nil
	}
	if _, loc, _ := a.pedir("/sistemas/descobrir", map[string]string{"dominio": "https://Exemplo.com.br/", "avisar": "1"}); loc != "/sistemas/descobrir" {
		t.Fatal(loc)
	}
	<-pronto
	for i := 0; i < 100 && a.ultimaAuditoria() == ""; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if got := a.ultimaAuditoria(); got != "descoberta|exemplo.com.br: 2 nomes" {
		t.Fatalf("auditoria: %q", got)
	}
	for i := 0; i < 100; i++ { // espera a busca terminar de vez
		r2Descobrindo.Lock()
		livre := r2Descobrindo.atual == nil
		r2Descobrindo.Unlock()
		if livre {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _, html = a.pedir("/sistemas/descobrir", nil)
	r2Contem(t, html, "homologacao.exemplo.com.br", "mostra os nomes")
	if d := a.s.D.Preferencias.Descoberta; d == nil || !d.Avisar || d.Dominio != "exemplo.com.br" {
		t.Fatal("descoberta não gravada")
	}
}

func TestR2Numero(t *testing.T) {
	for txt, quer := range map[string]float64{"": 0, " 5 ": 5, "1e1": 10, "0x10": 16, "-3": -3} {
		if n, ok := r2NumeroJS(txt); !ok || n != quer {
			t.Errorf("Number(%q) = %v", txt, n)
		}
	}
	for _, ruim := range []string{"abc", "5a", "NaN", "1_0"} {
		if _, ok := r2NumeroJS(ruim); ok {
			t.Errorf("aceitou %q", ruim)
		}
	}
	if _, ok := r2Inteiro("5.5"); ok {
		t.Error("5.5 não é inteiro")
	}
}

// Usuário e senha sem a página de login: usa o endereço do sistema (antes jogava fora sem avisar).
func TestR2LoginSemPagina(t *testing.T) {
	a := r2Novo(t)
	a.pedir("/sistemas", map[string]string{"nome": "Portal interno", "url": "https://portal.exemplo.com.br/", "loginUsuario": "analista", "loginSenha": "segredo123"})
	a.s.D.Mu.RLock()
	var sis *banco.Sistema
	for _, x := range a.s.D.Sistemas {
		if x.Nome == "Portal interno" {
			sis = x
		}
	}
	a.s.D.Mu.RUnlock()
	if sis == nil || sis.Login == nil || sis.Login.URL != sis.URL || sis.Login.Usuario != "analista" || sis.Login.Senha == "" {
		t.Fatalf("login: %+v", sis)
	}
	// Apagar a página com o usuário ainda no campo (sem senha nova) desliga o login.
	a.pedir("/sistemas/"+sis.ID, map[string]string{"nome": "Portal interno", "url": "https://portal.exemplo.com.br/", "loginUsuario": "analista"})
	a.s.D.Mu.RLock()
	desligou := a.s.D.Sistema(sis.ID).Login == nil
	a.s.D.Mu.RUnlock()
	if !desligou {
		t.Fatal("não desligou o login")
	}
}
