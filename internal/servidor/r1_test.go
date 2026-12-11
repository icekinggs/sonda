package servidor

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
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
)

// ---------- Montagem ----------

type r1Teste struct {
	t      *testing.T
	s      *Servidor
	cookie string
	csrf   string
	admin  *banco.Usuario
}

func r1Montar(t *testing.T) *r1Teste {
	t.Helper()
	dir := t.TempDir()
	d, err := banco.Abrir(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := banco.HashSenha("senha-muito-forte-1")
	u := &banco.Usuario{ID: banco.NovoID(), Nome: "Admin Teste", Login: "admin", Papel: "admin", Ativo: true, Sal: h.Sal, Hash: h.Hash}
	d.Usuarios = append(d.Usuarios, u)
	s, err := Novo(d)
	if err != nil {
		t.Fatal(err)
	}
	x := &r1Teste{t: t, s: s, admin: u}
	x.cookie, x.csrf = x.entrar(u)
	return x
}

func (x *r1Teste) entrar(u *banco.Usuario) (cookie, csrf string) {
	tok := x.s.sessoes.Nova(u.ID)
	_, sess, _ := x.s.sessoes.Pegar(tok)
	return x.s.cookie + "=" + tok, sess.CSRF
}

type r1Resp struct {
	status int
	local  string
	corpo  string
	h      http.Header
}

func (x *r1Teste) pedir(metodo, caminho string, form url.Values, cab ...string) r1Resp {
	return x.pedirComo(x.cookie, x.csrf, metodo, caminho, form, cab...)
}

func (x *r1Teste) pedirComo(cookie, csrf, metodo, caminho string, form url.Values, cab ...string) r1Resp {
	var corpo string
	if form != nil {
		if csrf != "" && form.Get("csrf") == "" {
			form.Set("csrf", csrf)
		}
		corpo = form.Encode()
	}
	req := httptest.NewRequest(metodo, "http://sonda.test"+caminho, strings.NewReader(corpo))
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for i := 0; i+1 < len(cab); i += 2 {
		req.Header.Set(cab[i], cab[i+1])
	}
	w := httptest.NewRecorder()
	x.s.ServeHTTP(w, req)
	return r1Resp{w.Code, w.Header().Get("Location"), w.Body.String(), w.Header()}
}

func (x *r1Teste) sistema(nome, endereco string) *banco.Sistema {
	sis := &banco.Sistema{ID: banco.NovoID(), Nome: nome, URL: endereco}
	x.s.D.Mu.Lock()
	x.s.D.Sistemas = append(x.s.D.Sistemas, sis)
	x.s.D.Mu.Unlock()
	return sis
}

func (x *r1Teste) auditoria() string {
	b, _ := os.ReadFile(filepath.Join(x.s.D.Dir, "auditoria.jsonl"))
	return string(b)
}

func (x *r1Teste) esperarFim(id string) *banco.Varredura {
	for i := 0; i < 200; i++ {
		x.s.D.Mu.RLock()
		v := x.s.D.Varreduras[id]
		sit := v.Situacao
		x.s.D.Mu.RUnlock()
		if sit != "rodando" {
			for j := 0; j < 100 && varredurasRodando(x.s) > 0; j++ {
				time.Sleep(10 * time.Millisecond)
			}
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	x.t.Fatal("a varredura não terminou")
	return nil
}

// motorFalso: acha uma SQL Injection e devolve as páginas.
func r1MotorFalso(t *testing.T, visto *OpcoesVarredura) func() {
	antes := motorVarredura
	motorVarredura = func(ctx context.Context, op OpcoesVarredura) (map[string]any, error) {
		if visto != nil {
			*visto = op
		}
		if op.Cabecalhos["X-Esperar"] != "" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		achados := []banco.Achado{{ID: "sqli", URL: "GET " + op.Alvo + "?id=1", Evidencia: "erro SQL <b>"}}
		op.AoProgredir("Testando", achados)
		return map[string]any{"achados": achados, "paginas": 3}, nil
	}
	return func() { motorVarredura = antes }
}

// ---------- Varreduras ----------

func TestR1Varredura(t *testing.T) {
	var visto OpcoesVarredura
	defer r1MotorFalso(t, &visto)()
	x := r1Montar(t)
	sis := x.sistema("App de teste", "http://127.0.0.1:9/app")

	if r := x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}, "caminho": {"../fora"}}); r.status != 400 || !strings.Contains(r.corpo, "dentro do endereço") {
		t.Fatalf("caminho fora: %d", r.status)
	}
	if !strings.Contains(x.auditoria(), "varredura_recusada") {
		t.Fatal("recusa não foi para a auditoria")
	}
	if r := x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}, "cabecalhos": {"sem dois pontos"}}); !strings.Contains(r.corpo, "Cabeçalho inválido: &#34;sem dois pontos&#34;") {
		t.Fatalf("cabeçalho inválido: %s", r.corpo[:200])
	}
	r := x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}, "caminho": {"/painel"}, "max": {"30x"}})
	if r.status != 303 || !regexp.MustCompile(`^/varreduras/[0-9a-f-]{36}$`).MatchString(r.local) {
		t.Fatalf("iniciar: %d %q", r.status, r.local)
	}
	id := strings.TrimPrefix(r.local, "/varreduras/")
	v := x.esperarFim(id)
	if v.Situacao != "concluída" || len(v.Achados) != 1 || v.Fase != "" || v.Fim == "" || string(v.Paginas) != "3" {
		t.Fatalf("fim: %+v", v)
	}
	if visto.Alvo != "http://127.0.0.1:9/app/painel" || visto.MaxPaginas != 30 || visto.Perfil != "padrao" || visto.Navegador != "auto" {
		t.Fatalf("opções do motor: %+v", visto)
	}
	if !strings.Contains(x.auditoria(), `App de teste: http://127.0.0.1:9/app/painel`) {
		t.Fatal("auditoria do início")
	}
	if r := x.pedir("GET", r.local, nil); r.status != 200 || !strings.Contains(r.corpo, "App de teste") {
		t.Fatalf("relatório: %d", r.status)
	}
	for _, suf := range []string{"/imprimir", "/conformidade"} {
		if r := x.pedir("GET", "/varreduras/"+id+suf, nil); r.status != 200 {
			t.Fatalf("%s: %d", suf, r.status)
		}
	}
	j := x.pedir("GET", "/varreduras/"+id+".json", nil)
	var jv map[string]any
	if json.Unmarshal([]byte(j.corpo), &jv) != nil || jv["situacao"] != "concluída" || !strings.Contains(j.corpo, "\n  \"") || !strings.Contains(j.corpo, "<b>") {
		t.Fatalf(".json: %s", j.corpo)
	}

	// Tratamento
	if r := x.pedir("POST", "/varreduras/"+id+"/tratar", url.Values{"falha": {"sqli"}, "estado": {"falso_positivo"}}); r.status != 400 || !strings.Contains(r.corpo, "escreva o motivo") {
		t.Fatalf("tratar sem motivo: %d", r.status)
	}
	if r := x.pedir("POST", "/varreduras/"+id+"/tratar", url.Values{"falha": {"sqli"}, "estado": {"falso_positivo"}, "nota": {"validado"}}); r.local != "/varreduras/"+id+"?ok=tratada#f-sqli" {
		t.Fatalf("tratar: %q", r.local)
	}
	if x.s.D.Tratamentos[sis.ID]["sqli"].Estado != "falso_positivo" || !strings.Contains(x.auditoria(), "(aberta → falso positivo): validado") {
		t.Fatal("tratamento não gravado")
	}
	x.pedir("POST", "/varreduras/"+id+"/tratar", url.Values{"falha": {"sqli"}, "estado": {"aberta"}})
	if _, ok := x.s.D.Tratamentos[sis.ID]; ok {
		t.Fatal("voltar para aberta tira o tratamento")
	}

	// Analista não aceita risco nem cria link
	h := banco.HashSenha("x")
	ana := &banco.Usuario{ID: banco.NovoID(), Nome: "Ana", Login: "ana", Papel: "analista", Ativo: true, Sal: h.Sal, Hash: h.Hash}
	x.s.D.Usuarios = append(x.s.D.Usuarios, ana)
	ck, cs := x.entrar(ana)
	if r := x.pedirComo(ck, cs, "POST", "/varreduras/"+id+"/tratar", url.Values{"falha": {"sqli"}, "estado": {"risco_aceito"}, "nota": {"x"}}); r.status != 403 {
		t.Fatalf("analista aceitou risco: %d", r.status)
	}
	if r := x.pedirComo(ck, cs, "POST", "/varreduras/"+id+"/compartilhar", url.Values{"dias": {"1"}}); strings.Contains(r.corpo, "/r/") {
		t.Fatal("analista criou link")
	}

	// Link compartilhado
	c := x.pedir("POST", "/varreduras/"+id+"/compartilhar", url.Values{"dias": {"1"}})
	link := regexp.MustCompile(`http://sonda\.test/r/[A-Za-z0-9_-]+`).FindString(c.corpo)
	if link == "" {
		t.Fatal("link não apareceu")
	}
	token := strings.TrimPrefix(link, "http://sonda.test/r/")
	b, _ := os.ReadFile(filepath.Join(x.s.D.Dir, "preferencias.json"))
	if strings.Contains(string(b), token) {
		t.Fatal("token gravado aberto")
	}
	pub := x.pedirComo("", "", "GET", "/r/"+token, nil)
	if pub.status != 200 || pub.h.Get("Cache-Control") != "no-store" || strings.Contains(pub.corpo, "erro SQL") || strings.Contains(pub.corpo, "Admin Teste") {
		t.Fatalf("link público: %d", pub.status)
	}
	if x.s.D.Preferencias.Compartilhados[0].Acessos != 1 || !strings.Contains(x.auditoria(), "link_aberto") {
		t.Fatal("acesso não contado")
	}
	if r := x.pedirComo("", "", "GET", "/r/"+strings.Repeat("x", 32), nil); r.status != 404 {
		t.Fatal("token inventado abriu")
	}
	idLink := x.s.D.Preferencias.Compartilhados[0].ID
	if r := x.pedir("POST", "/varreduras/"+id+"/compartilhar/revogar?link="+idLink, url.Values{}); r.local != "/varreduras/"+id+"?ok=link_revogado" {
		t.Fatalf("revogar: %q", r.local)
	}
	if r := x.pedirComo("", "", "GET", "/r/"+token, nil); r.status != 404 {
		t.Fatal("link revogado ainda abre")
	}

	// Planilha, telas gerais
	csv := x.pedir("GET", "/falhas.csv?varredura="+id, nil)
	if !strings.HasPrefix(csv.h.Get("Content-Type"), "text/csv") || !strings.Contains(csv.h.Get("Content-Disposition"), `filename="sonda-falhas-`) || !strings.Contains(x.auditoria(), "falhas_exportadas") {
		t.Fatal("planilha")
	}
	for _, p := range []string{"/", "/executivo?dias=365", "/varreduras?situacao=concluída", "/evolucao/" + sis.ID} {
		if r := x.pedir("GET", p, nil); r.status != 200 {
			t.Fatalf("%s: %d", p, r.status)
		}
	}
	if r := x.pedir("GET", "/evolucao/00000000-0000-4000-8000-000000000000", nil); r.status != 404 {
		t.Fatal("evolução de sistema inexistente")
	}

	// Reteste sem motor de reteste: erro gravado
	retesteAntes := motorReteste
	motorReteste = nil
	defer func() { motorReteste = retesteAntes }()
	if r := x.pedir("POST", "/varreduras/"+id+"/retestar", url.Values{"falha": {"sqli"}}); r.local != "/varreduras/"+id+"?ok=retestada#f-sqli" {
		t.Fatalf("retestar: %q", r.local)
	}
	if !strings.Contains(string(v.Retestes["sqli"]), `"erro"`) || !strings.Contains(x.auditoria(), "falha_retestada") {
		t.Fatal("reteste não gravado")
	}
	// Chamado sem sistema de chamados
	if r := x.pedir("POST", "/varreduras/"+id+"/chamado", url.Values{"falha": {"sqli"}}); r.status != 409 {
		t.Fatalf("chamado: %d", r.status)
	}

	// Excluir
	if r := x.pedir("POST", "/varreduras/"+id+"/excluir", url.Values{}); r.local != "/varreduras?ok=excluida" {
		t.Fatalf("excluir: %q", r.local)
	}
	if r := x.pedir("GET", "/varreduras/"+id, nil); r.status != 404 {
		t.Fatal("varredura excluída ainda abre")
	}
}

func TestR1CancelarLimiteEDesligar(t *testing.T) {
	defer r1MotorFalso(t, nil)()
	x := r1Montar(t)
	x.s.D.Config.MaxSimultaneas = 1
	sis := x.sistema("Lento", "http://127.0.0.1:9")
	r := x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}, "cabecalhos": {"X-Esperar: 1"}})
	id := strings.TrimPrefix(r.local, "/varreduras/")
	if r := x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}}); !strings.Contains(r.corpo, "Já há 1 varreduras rodando (limite 1)") {
		t.Fatal("limite de simultâneas")
	}
	if r := x.pedir("GET", "/varreduras/"+id, nil); !strings.Contains(r.corpo, "atualizacao-viva") {
		t.Fatal("andamento")
	}
	if r := x.pedir("POST", "/varreduras/"+id+"/cancelar", url.Values{}); r.local != "/varreduras/"+id+"?ok=cancelada" {
		t.Fatal("cancelar")
	}
	if v := x.esperarFim(id); v.Situacao != "cancelada" {
		t.Fatalf("situação: %s", v.Situacao)
	}
	// Desligar no meio: fica interrompida
	r = x.pedir("POST", "/varreduras", url.Values{"sistema": {sis.ID}, "cabecalhos": {"X-Esperar: 1"}})
	id = strings.TrimPrefix(r.local, "/varreduras/")
	x.s.Desligar()
	time.Sleep(50 * time.Millisecond)
	if v := x.s.D.Varreduras[id]; v.Situacao != "interrompida" || v.Fim == "" {
		t.Fatalf("desligar: %s", v.Situacao)
	}
}

func TestR1SemMotorEAgenda(t *testing.T) {
	antes := motorVarredura
	motorVarredura = nil
	defer func() { motorVarredura = antes }()
	x := r1Montar(t)
	sis := x.sistema("Agendado", "http://127.0.0.1:9")
	sis.Agenda = &banco.Agenda{Freq: "diaria", Hora: "00:00", Max: 5, Desde: banco.ISO(time.Now().Add(-48 * time.Hour))}
	verificarAgenda(x.s, time.Now())
	var v *banco.Varredura
	for _, x := range x.s.D.Varreduras {
		v = x
	}
	if v == nil || !v.Agendada || v.UsuarioID != "agenda" {
		t.Fatalf("a agenda não começou: %+v", v)
	}
	v = x.esperarFim(v.ID)
	if v.Situacao != "falhou" || v.Erro != string(r1ErrMotorAusente) {
		t.Fatalf("sem motor: %s %q", v.Situacao, v.Erro)
	}
	n := len(x.s.D.Varreduras)
	verificarAgenda(x.s, time.Now())
	if len(x.s.D.Varreduras) != n {
		t.Fatal("rodou duas vezes no mesmo dia")
	}
}

// ---------- API do pipeline ----------

func TestR1API(t *testing.T) {
	defer r1MotorFalso(t, nil)()
	x := r1Montar(t)
	sis := x.sistema("API de teste", "http://127.0.0.1:9/api")
	outro := x.sistema("Outro", "http://127.0.0.1:9/outro")
	chave := "sonda_" + strings.Repeat("a", 43)
	x.s.D.Preferencias.Integracoes = []banco.Integracao{{ID: banco.NovoID(), Nome: "Pipeline da API", SistemaID: sis.ID, Hash: hashSessao(chave)}}
	api := func(metodo, caminho, corpo, k string) r1Resp {
		req := httptest.NewRequest(metodo, "http://sonda.test"+caminho, strings.NewReader(corpo))
		req.Header.Set("Authorization", "Bearer "+k)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		x.s.ServeHTTP(w, req)
		return r1Resp{w.Code, w.Header().Get("Location"), w.Body.String(), w.Header()}
	}
	if r := api("GET", "/api/sistemas", "", "sonda_"+strings.Repeat("x", 43)); r.status != 401 || r.h.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("chave errada: %d", r.status)
	}
	r := api("GET", "/api/sistemas", "", chave)
	if r.status != 200 || !strings.Contains(r.corpo, "[\n  {\n    \"id\"") || strings.Contains(r.corpo, "Outro") {
		t.Fatalf("sistemas: %s", r.corpo)
	}
	if r := api("POST", "/api/varreduras", `{"sistema":"Outro"}`, chave); r.status != 404 {
		t.Fatal("varreu sistema fora da chave")
	}
	if r := api("POST", "/api/varreduras", `{x`, chave); r.status != 400 {
		t.Fatal("JSON inválido")
	}
	ini := api("POST", "/api/varreduras", `{"sistema":"api de teste","max":5}`, chave)
	var j map[string]any
	if ini.status != 201 || json.Unmarshal([]byte(ini.corpo), &j) != nil {
		t.Fatalf("iniciar: %d %s", ini.status, ini.corpo)
	}
	id := j["id"].(string)
	if ini.local != "/api/varreduras/"+id {
		t.Fatal("location")
	}
	x.esperarFim(id)
	if !strings.Contains(x.auditoria(), "api:pipeline-da-api") {
		t.Fatal("auditoria da API")
	}
	if r := api("GET", "/api/varreduras/"+id+"?falharEm=nenhuma", "", chave); r.status != 400 {
		t.Fatal("falharEm inválido")
	}
	if r := api("GET", "/api/varreduras/"+id+"?falharEm=alta", "", chave); r.status != 200 || !strings.Contains(r.corpo, `"situacao": "concluída"`) {
		t.Fatalf("resultado: %s", r.corpo)
	}
	sar := api("GET", "/api/varreduras/"+id+"/sarif", "", chave)
	if !strings.HasPrefix(sar.h.Get("Content-Type"), "application/sarif+json") || !strings.Contains(sar.corpo, `"version": "2.1.0"`) {
		t.Fatal("sarif")
	}
	_ = outro
	if r := api("GET", "/api/nada", "", chave); r.status != 404 {
		t.Fatal("rota desconhecida")
	}
}

func TestR1TextoJS(t *testing.T) {
	for _, c := range []struct {
		x    any
		quer string
	}{{nil, ""}, {"a", "a"}, {5.0, "5"}, {0.0, ""}, {false, ""}, {true, "true"}, {[]any{"a", 1.0}, "a,1"}} {
		if g := r1OuVazio(c.x); g != c.quer {
			t.Errorf("%v: %q", c.x, g)
		}
	}
	for ent, quer := range map[string]int{"30": 30, " 12abc": 12, "-5": -5} {
		if n, ok := r1ParseInt(ent); !ok || n != quer {
			t.Errorf("parseInt(%q) = %d", ent, n)
		}
	}
	if _, ok := r1ParseInt("abc"); ok {
		t.Error("parseInt(abc)")
	}
}

// ---------- Duas etapas ----------

func TestR1DuasEtapas(t *testing.T) {
	x := r1Montar(t)
	tela := x.pedir("GET", "/conta/duas-etapas", nil)
	m := regexp.MustCompile(`class="chave-segredo"[^>]*>([^<]+)<`).FindStringSubmatch(tela.corpo)
	if m == nil || !strings.Contains(tela.corpo, `<svg class="qr"`) {
		t.Fatal("tela sem QR ou chave")
	}
	segredo := strings.ReplaceAll(m[1], " ", "")
	if r := x.pedir("POST", "/conta/duas-etapas", url.Values{"acao": {"ligar"}, "codigo": {"12345"}}); r.status != 400 {
		t.Fatal("código errado ligou")
	}
	r := x.pedir("POST", "/conta/duas-etapas", url.Values{"acao": {"ligar"}, "codigo": {banco.CodigoAgora(segredo, time.Now())}})
	if r.status != 200 || len(regexp.MustCompile(`<li><code>[A-Z2-7]{4}-[A-Z2-7]{4}</code></li>`).FindAllString(r.corpo, -1)) != 8 {
		t.Fatalf("ligar: %d", r.status)
	}
	if !x.admin.DuasEtapas.Ativo || strings.Contains(x.admin.DuasEtapas.Segredo, segredo) {
		t.Fatal("segredo não cifrado")
	}
	x.s.D.Preferencias.ExigirDuasEtapas = true
	if r := x.pedir("POST", "/conta/duas-etapas", url.Values{"acao": {"desligar"}, "senha": {"senha-muito-forte-1"}}); !strings.Contains(r.corpo, "O administrador exige") {
		t.Fatal("desligou exigida")
	}
	h := banco.HashSenha("x")
	ana := &banco.Usuario{ID: banco.NovoID(), Nome: "Ana", Login: "ana", Papel: "analista", Ativo: true, Sal: h.Sal, Hash: h.Hash}
	x.s.D.Usuarios = append(x.s.D.Usuarios, ana)
	ck, cs := x.entrar(ana)
	if r := x.pedirComo(ck, cs, "GET", "/", nil); r.local != "/conta/duas-etapas" {
		t.Fatalf("exigida: %q", r.local)
	}
	x.s.D.Preferencias.ExigirDuasEtapas = false
	if r := x.pedir("POST", "/conta/duas-etapas", url.Values{"acao": {"desligar"}, "senha": {"senha-muito-forte-1"}, "codigo": {"000000"}}); r.status != 400 {
		t.Fatal("desligou com código errado")
	}
	codigo := banco.CodigoEm(segredo, time.Now().Unix()/30+1)
	if r := x.pedir("POST", "/conta/duas-etapas", url.Values{"acao": {"desligar"}, "senha": {"senha-muito-forte-1"}, "codigo": {codigo}}); r.status != 200 || x.admin.DuasEtapas != nil {
		t.Fatalf("desligar: %d", r.status)
	}
	if !strings.Contains(x.auditoria(), "duas_etapas_desligada") {
		t.Fatal("auditoria")
	}
}

// QR igual ao do JavaScript (sha256 do SVG gerado por app/banco.js).
func TestR1QR(t *testing.T) {
	for texto, quer := range map[string]string{
		"otpauth://totp/Sonda:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Sonda&algorithm=SHA1&digits=6&period=30": "9ed3024bfbeffbe2ee262844ef72a272587f7492b510a3ebc890537f63fb9dec",
		"oi":                     "3a5b7f073a63837b96465b0dd73ececd3bea9927452310de77c51b7ec3617510",
		strings.Repeat("x", 200): "444959537610b23eee6d7f6492c312fa0badf4f09fe56270c9127f3f8fd9c6ca",
	} {
		h := sha256.Sum256([]byte(r1QRSvg(texto, "QR")))
		if hex.EncodeToString(h[:]) != quer {
			t.Errorf("QR diferente do JavaScript para %.20q", texto)
		}
	}
}

// ---------- Conta da empresa (OpenID Connect) ----------

func TestR1SSO(t *testing.T) {
	chave, _ := rsa.GenerateKey(rand.Reader, 2048)
	intrusa, _ := rsa.GenerateKey(rand.Reader, 2048)
	assinar := chave
	email := ""
	codigos := map[string][2]string{} // código → nonce, desafio
	var prov *httptest.Server
	b64 := base64.RawURLEncoding.EncodeToString
	prov = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss := prov.URL
		js := func(o any, st int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			json.NewEncoder(w).Encode(o)
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			js(map[string]string{"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks"}, 200)
		case "/jwks":
			js(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "n": b64(chave.N.Bytes()), "e": b64(big.NewInt(int64(chave.E)).Bytes())}}}, 200)
		case "/token":
			r.ParseForm()
			c, ok := codigos[r.Form.Get("code")]
			dv := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if !ok || r.Form.Get("client_secret") != "segredo-oidc" || b64(dv[:]) != c[1] {
				js(map[string]string{"error": "invalid_grant"}, 400)
				return
			}
			agora := time.Now().Unix()
			parte := func(o any) string { b, _ := json.Marshal(o); return b64(b) }
			dados := parte(map[string]string{"alg": "RS256", "kid": "k1"}) + "." + parte(map[string]any{"iss": iss, "aud": "sonda-app", "email": email, "name": "Pessoa", "nonce": c[0], "iat": agora, "exp": agora + 300})
			h := sha256.Sum256([]byte(dados))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, assinar, crypto.SHA256, h[:])
			js(map[string]string{"id_token": dados + "." + b64(sig)}, 200)
		}
	}))
	defer prov.Close()

	x := r1Montar(t)
	cfg, _ := json.Marshal(map[string]any{"ativo": true, "provedor": "oidc", "emissor": prov.URL, "clientId": "sonda-app", "segredo": x.s.D.Cofre.Cifrar("segredo-oidc"), "dominios": []string{"empresa.com.br"}, "criar": false, "retorno": "http://sonda.test/login/empresa/retorno"})
	x.s.D.Preferencias.Resto = banco.Resto{"sso": cfg}
	if !ssoConfigurado(x.s) {
		t.Fatal("sso configurado")
	}
	entrar := func(e string) r1Resp {
		email = e
		r1 := x.pedirComo("", "", "GET", "/login/empresa", nil)
		if r1.status != 303 {
			t.Fatalf("começar: %d %s", r1.status, r1.corpo)
		}
		destino, _ := url.Parse(r1.local)
		q := destino.Query()
		code := strconv.Itoa(len(codigos) + 1)
		codigos[code] = [2]string{q.Get("nonce"), q.Get("code_challenge")}
		ck := strings.Split(r1.h.Get("Set-Cookie"), ";")[0]
		return x.pedirComo(ck, "", "GET", "/login/empresa/retorno?code="+code+"&state="+q.Get("state"), nil)
	}
	if r := entrar("bruno@empresa.com.br"); r.status != 401 || !strings.Contains(r.corpo, "não tem acesso") {
		t.Fatalf("sem usuário: %d", r.status)
	}
	x.admin.Email = "bruno@empresa.com.br"
	if r := entrar("bruno@empresa.com.br"); r.status != 200 || !strings.Contains(r.corpo, "Entrando") || !strings.Contains(strings.Join(r.h.Values("Set-Cookie"), "|"), x.s.cookie+"=") {
		t.Fatalf("entrar: %d", r.status)
	}
	if r := entrar("bruno@outra.com.br"); r.status != 401 {
		t.Fatal("domínio fora da lista")
	}
	assinar = intrusa
	if r := entrar("bruno@empresa.com.br"); r.status != 401 || !strings.Contains(x.auditoria(), "a assinatura do token não confere") {
		t.Fatal("assinatura falsa entrou")
	}
	assinar = chave
	r1 := x.pedirComo("", "", "GET", "/login/empresa", nil)
	st, _ := url.Parse(r1.local)
	if r := x.pedirComo("", "", "GET", "/login/empresa/retorno?code=x&state="+st.Query().Get("state"), nil); r.status != 401 {
		t.Fatal("retorno sem cookie")
	}
	// Criar no primeiro login
	cfg, _ = json.Marshal(map[string]any{"ativo": true, "provedor": "oidc", "emissor": prov.URL, "clientId": "sonda-app", "segredo": x.s.D.Cofre.Cifrar("segredo-oidc"), "dominios": []string{"empresa.com.br"}, "criar": true, "retorno": "http://sonda.test/login/empresa/retorno"})
	x.s.D.Preferencias.Resto = banco.Resto{"sso": cfg}
	if r := entrar("carla@empresa.com.br"); r.status != 200 {
		t.Fatalf("criar: %d", r.status)
	}
	if u := x.s.D.UsuarioPorLogin("carla"); u == nil || u.Papel != "analista" || string(u.Resto["sso"]) != "true" {
		t.Fatal("usuário não criado")
	}
}
