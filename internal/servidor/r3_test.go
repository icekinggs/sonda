package servidor

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// r3Amb: Sonda numa pasta temporária com um administrador logado.
type r3Amb struct {
	t     *testing.T
	s     *Servidor
	token string
	csrf  string
	admin *banco.Usuario
	saiu  chan int
}

const r3Senha = "senha-do-admin-123"

func r3Novo(t *testing.T) *r3Amb {
	t.Helper()
	d, err := banco.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := Novo(d)
	if err != nil {
		t.Fatal(err)
	}
	h := banco.HashSenha(r3Senha)
	u := &banco.Usuario{ID: banco.NovoID(), Nome: "Admin Teste", Login: "admin", Papel: "admin", Ativo: true, Sal: h.Sal, Hash: h.Hash}
	d.Usuarios = append(d.Usuarios, u)
	d.SalvarUsuarios()
	s.instalacao.token = ""
	a := &r3Amb{t: t, s: s, admin: u, saiu: make(chan int, 1)}
	s.Sair = func(c int) { a.saiu <- c }
	a.token = s.sessoes.Nova(u.ID)
	_, x, _ := s.sessoes.Pegar(a.token)
	a.csrf = x.CSRF
	return a
}

type r3Resp struct {
	status int
	local  string
	html   string
	cab    http.Header
}

func (a *r3Amb) pedir(caminho string, campos map[string]string) r3Resp {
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
	return a.enviar(req)
}

func (a *r3Amb) enviar(req *http.Request) r3Resp {
	req.RemoteAddr = "127.0.0.1:5000"
	req.Host = "sonda.local:8095"
	req.AddCookie(&http.Cookie{Name: "sonda", Value: a.token})
	w := httptest.NewRecorder()
	a.s.ServeHTTP(w, req)
	return r3Resp{w.Code, w.Header().Get("Location"), w.Body.String(), w.Header()}
}

// multipart: formulário com o arquivo do backup.
func r3Multipart(caminho string, campos map[string]string, arquivo []byte) *http.Request {
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	for k, v := range campos {
		m.WriteField(k, v)
	}
	p, _ := m.CreateFormFile("arquivo", "sonda.sonda-backup")
	p.Write(arquivo)
	m.Close()
	req := httptest.NewRequest("POST", caminho, &b)
	req.Header.Set("Content-Type", m.FormDataContentType())
	return req
}

func (a *r3Amb) auditoria() string {
	var l []string
	for _, r := range a.s.D.Auditoria.Ler(1000) {
		l = append(l, r.Acao+"|"+r.Detalhe)
	}
	return strings.Join(l, "\n")
}

func (a *r3Amb) arquivo(n string) string {
	b, _ := os.ReadFile(filepath.Join(a.s.D.Dir, n))
	return string(b)
}

func r3Tem(t *testing.T, corpo, trecho, msg string) {
	t.Helper()
	if !strings.Contains(corpo, trecho) {
		t.Fatalf("%s: não achei %q", msg, trecho)
	}
}

// r3Esperar: até a condição valer (ou 5 segundos).
func r3Esperar(cond func() bool) bool {
	fim := time.Now().Add(5 * time.Second)
	for time.Now().Before(fim) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// r3Captura: servidor HTTP falso que guarda os pedidos JSON (Telegram, webhook, Jira...).
type r3Captura struct {
	mu      sync.Mutex
	pedidos []map[string]any
}

func (c *r3Captura) lista() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]map[string]any(nil), c.pedidos...)
}

func (c *r3Captura) com(trecho string) int {
	n := 0
	for _, p := range c.lista() {
		b, _ := json.Marshal(p)
		if strings.Contains(string(b), trecho) {
			n++
		}
	}
	return n
}

func r3Falso(t *testing.T, responder func(w http.ResponseWriter, r *http.Request) bool) (*httptest.Server, *r3Captura) {
	c := &r3Captura{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var j map[string]any
		json.Unmarshal(b, &j)
		if j == nil {
			j = map[string]any{}
		}
		j["_url"], j["_auth"] = r.URL.RequestURI(), r.Header.Get("Authorization")
		c.mu.Lock()
		c.pedidos = append(c.pedidos, j)
		c.mu.Unlock()
		if responder == nil || !responder(w, r) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

func TestR3Avisos(t *testing.T) {
	a := r3Novo(t)
	tg, msgs := r3Falso(t, nil)
	t.Setenv("SONDA_API_TELEGRAM", tg.URL)
	t.Setenv("SONDA_CERT_HORA", "0")
	r3Tem(t, a.pedir("/avisos", nil).html, "Nenhum canal ligado", "sem canal")
	r := a.pedir("/avisos", map[string]string{"minimo": "alta", "telegramAtivo": "1", "telegramToken": "ruim", "telegramChat": "1"})
	if r.status != 400 {
		t.Fatal(r.status)
	}
	r3Tem(t, r.html, "Token do bot do Telegram inválido", "token ruim")
	r3Tem(t, a.pedir("/avisos", map[string]string{"minimo": "alta", "emailAtivo": "1", "smtpServidor": "smtp.empresa.com.br", "smtpPorta": "25", "smtpSeguranca": "nenhuma", "smtpUsuario": "x", "smtpSenha": "y", "smtpDe": "a@empresa.com.br", "smtpPara": "b@empresa.com.br"}).html, "senha iria aberta", "e-mail sem criptografia")
	r3Tem(t, a.pedir("/avisos", map[string]string{"minimo": "x"}).html, "Escolha a gravidade mínima", "mínimo")
	r3Tem(t, a.pedir("/avisos", map[string]string{"minimo": "alta", "endereco": "https://sonda.empresa.com.br/x"}).html, "Endereço da Sonda inválido", "endereço")

	token := "123456789:" + strings.Repeat("B", 35)
	base := map[string]string{"minimo": "baixa", "endereco": "https://sonda.empresa.com.br/", "atrasadas": "1", "certificados": "1", "telegramAtivo": "1", "telegramToken": token, "telegramChat": "-1001234", "testar": "telegram"}
	r = a.pedir("/avisos", base)
	r3Tem(t, r.html, "Aviso de teste enviado por Telegram", "teste")
	if msgs.com("/bot"+token+"/sendMessage") != 1 || msgs.com(`"chat_id":"-1001234"`) != 1 || msgs.com("aviso de teste") != 1 {
		t.Fatalf("telegram: %+v", msgs.lista())
	}
	if strings.Contains(a.arquivo("preferencias.json"), token) || a.s.D.Preferencias.Avisos.Endereco != "https://sonda.empresa.com.br" {
		t.Fatal("token aberto no arquivo ou endereço errado")
	}
	r3Tem(t, a.auditoria(), "aviso_teste|Telegram: enviado", "auditoria do teste")
	r3Tem(t, a.auditoria(), "avisos_configurados|Canais: Telegram; falhas novas a partir de baixa", "auditoria da configuração")

	// Webhook: mesmo servidor falso; o token do Telegram salvo continua valendo.
	hook := map[string]string{"minimo": "baixa", "endereco": "https://sonda.empresa.com.br", "telegramAtivo": "1", "telegramChat": "-1001234", "webhookAtivo": "1", "webhookUrl": tg.URL + "/hook-sonda", "webhookSegredo": "assina", "testar": "webhook"}
	r3Tem(t, a.pedir("/avisos", hook).html, "Aviso de teste enviado por Webhook", "webhook")
	if msgs.com(`"_url":"/hook-sonda"`) != 1 || msgs.com(`"origem":"sonda"`) != 1 || strings.Contains(a.arquivo("preferencias.json"), "hook-sonda") {
		t.Fatal("webhook")
	}
	r3Tem(t, a.pedir("/avisos", map[string]string{"minimo": "baixa", "slackAtivo": "1", "slackUrl": "https://outro-site.com/x"}).html, "webhook do Slack inválido", "slack")
	tela := a.pedir("/avisos", nil).html
	if strings.Contains(tela, token) || !strings.Contains(tela, "Último envio deu certo") || !strings.Contains(tela, "Funcionando") || strings.Contains(tela, "Nenhum canal ligado") {
		t.Fatal("tela de avisos depois de salvar")
	}
	// Canal com falha: o teste mostra o motivo (502).
	r = a.pedir("/avisos", map[string]string{"minimo": "baixa", "certificados": "1", "endereco": "https://sonda.empresa.com.br", "telegramAtivo": "1", "telegramChat": "-1001234", "webhookUrl": "http://127.0.0.1:1/x", "testar": "webhook"})
	if r.status != 502 || !strings.Contains(r.html, "Webhook: Não consegui falar com o webhook") {
		t.Fatalf("falha do webhook: %d", r.status)
	}

	// Certificado perto de vencer: avisa uma vez por faixa; o responsável recebe só o do seu sistema.
	sis := &banco.Sistema{ID: banco.NovoID(), Nome: "Portal com certificado curto", URL: "https://portal.empresa.com.br"}
	a.s.D.Sistemas = append(a.s.D.Sistemas, sis)
	antes := r3CertificadoDe
	t.Cleanup(func() { r3CertificadoDe = antes })
	r3CertificadoDe = func(origem string, loc *time.Location) *r3Certificado {
		if origem != "https://portal.empresa.com.br" {
			return nil
		}
		return &r3Certificado{Dias: 4, Vence: "13/12/2026", VenceIso: "2026-12-13T12:00:00.000Z"}
	}
	a.s.r3ConferirCertificados(time.Now())
	if msgs.com("Certificado HTTPS perto de vencer") != 1 || msgs.com("Portal com certificado curto (portal.empresa.com.br): vence em 4 dias, 13/12/2026") != 1 {
		t.Fatalf("certificado: %+v", msgs.lista())
	}
	a.s.r3ConferirCertificados(time.Now())
	a.s.D.Preferencias.Avisos.UltimaConferenciaCert = "" // outro dia, mesma faixa: não repete
	a.s.r3ConferirCertificados(time.Now())
	if msgs.com("Certificado HTTPS perto de vencer") != 1 {
		t.Fatal("repetiu o aviso do certificado")
	}
	r3Tem(t, a.auditoria(), "certificado_vencendo|Portal com certificado curto (portal.empresa.com.br): vence em 4 dias", "auditoria do certificado")

	// Fim da varredura agendada: falhas novas com o link do relatório.
	v := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Inicio: banco.AgoraISO(), Situacao: "concluída", Agendada: true,
		Achados: []banco.Achado{{ID: "teste-x", URL: "https://portal.empresa.com.br/a", Info: &banco.Info{Sev: "alta", Titulo: "Falha de teste", Risco: "r", Correcao: "c"}}}}
	a.s.D.Varreduras[v.ID] = v
	r3AvisarFim(a.s, v)
	if msgs.com("Portal com certificado curto: 1 falha nova") != 1 || msgs.com("https://sonda.empresa.com.br/varreduras/"+v.ID) != 1 || msgs.com("• [Alta] Falha de teste") != 1 {
		t.Fatalf("aviso do fim: %+v", msgs.lista()[len(msgs.lista())-1])
	}
	// Agendada que não testou nada.
	v2 := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Inicio: banco.AgoraISO(), Situacao: "falhou", Agendada: true, Erro: "fora do ar", Achados: []banco.Achado{}}
	r3AvisarFim(a.s, v2)
	if msgs.com("a varredura agendada não conseguiu testar") != 1 || msgs.com("Motivo: fora do ar") != 1 {
		t.Fatal("aviso de agendada que falhou")
	}
	// Gancho da descoberta.
	ganchoAvisar(a.s, "Título do gancho", []string{"linha"}, "")
	if msgs.com("Título do gancho") != 1 {
		t.Fatal("ganchoAvisar")
	}
}

func TestR3Chamados(t *testing.T) {
	t.Setenv("SONDA_CHAMADOS_LIVRE", "1")
	a := r3Novo(t)
	authOk := "Basic " + base64.StdEncoding.EncodeToString([]byte("sonda@exemplo.com:tok-jira"))
	var nJira int
	var muJ sync.Mutex
	jira, pedidos := r3Falso(t, func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != authOk {
			w.WriteHeader(401)
			w.Write([]byte(`{}`))
			return true
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/comment"):
			w.WriteHeader(201)
			w.Write([]byte(`{"id":"1"}`))
		case r.Method == "POST":
			muJ.Lock()
			nJira++
			n := nJira
			muJ.Unlock()
			w.WriteHeader(201)
			w.Write([]byte(`{"key":"SEG-` + string(rune('0'+n)) + `"}`))
		default:
			w.Write([]byte(`{"name":"Segurança"}`))
		}
		return true
	})
	cj := func(extra map[string]string) map[string]string {
		m := map[string]string{"tipo": "jira", "url": jira.URL, "projeto": "SEG", "tipoItem": "", "usuario": "sonda@exemplo.com"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	r3Tem(t, a.pedir("/chamados", cj(map[string]string{"projeto": "seg/../x", "token": "tok-jira"})).html, "chave do projeto", "projeto inválido")
	r := a.pedir("/chamados", cj(map[string]string{"token": "errado", "testar": "1"}))
	if r.status != 502 {
		t.Fatal(r.status)
	}
	r3Tem(t, r.html, "o teste falhou: O Jira recusou o login", "token errado")
	r3Tem(t, a.pedir("/chamados", cj(map[string]string{"token": "tok-jira", "testar": "1"})).html, "Conectado ao projeto Segurança", "teste ok")
	if strings.Contains(a.arquivo("preferencias.json"), "tok-jira") {
		t.Fatal("token aberto")
	}
	r3Tem(t, a.pedir("/chamados", cj(map[string]string{"url": "http://127.0.0.2:9", "token": ""})).html, "token de novo", "mudou o endereço")
	r3Tem(t, a.pedir("/chamados", cj(map[string]string{"token": ""})).html, "Chamados salvos", "mantém o token")
	r3Tem(t, a.pedir("/chamados", map[string]string{"tipo": "glpi", "url": jira.URL + "/x", "token": "t"}).html, "termina em /apirest.php", "glpi")
	r3Tem(t, a.auditoria(), "chamados_configurados|Jira em "+jira.URL+" (projeto SEG)", "auditoria")

	// Abrir pela falha (gancho do relatório), sem repetir.
	sis := &banco.Sistema{ID: banco.NovoID(), Nome: "Auto chamado", URL: "https://auto.empresa.com.br"}
	a.s.D.Sistemas = append(a.s.D.Sistemas, sis)
	ach := func(id, sev string) banco.Achado {
		return banco.Achado{ID: id, URL: "https://auto.empresa.com.br/" + id, Info: &banco.Info{Sev: sev, Titulo: "Falha " + id, Risco: "risco", Correcao: "corrigir"}}
	}
	v1 := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Inicio: "2026-12-01T10:00:00.000Z", Situacao: "concluída", Achados: []banco.Achado{ach("f1", "alta"), ach("f2", "baixa")}}
	a.s.D.Varreduras[v1.ID] = v1
	if !chamadosConfigurado(a.s) {
		t.Fatal("chamadosConfigurado")
	}
	ok, err := abrirChamadoFalha(a.s, v1, "f1", "admin", "Admin Teste", "1.2.3.4", "https://sonda.x")
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, _ := abrirChamadoFalha(a.s, v1, "f1", "admin", "Admin Teste", "", ""); ok || nJira != 1 {
		t.Fatal("abriu dois chamados para a mesma falha")
	}
	tr := a.s.D.Tratamentos[sis.ID]["f1"]
	if tr.Estado != "em_correcao" || tr.Nota != "Chamado SEG-1" || tr.Chamado.Chave != "SEG-1" || !strings.Contains(tr.Chamado.URL, "/browse/SEG-1") {
		t.Fatalf("tratamento: %+v", tr)
	}
	if pedidos.com("Relatório completo: https://sonda.x/varreduras/"+v1.ID+"#f-f1") != 1 || pedidos.com("[Sonda] Auto chamado: Falha f1") != 1 {
		t.Fatalf("texto do chamado: %+v", pedidos.lista())
	}
	r3Tem(t, a.auditoria(), "chamado_aberto|Auto chamado: Falha f1 → Jira SEG-1", "auditoria do chamado")

	// Automático: abre para as novas e comenta quando a falha some.
	a.pedir("/chamados", cj(map[string]string{"token": "", "autoAtivo": "1", "autoMinimo": "baixa", "autoComentar": "1"}))
	r3Tem(t, a.pedir("/chamados", nil).html, `name="autoAtivo" value="1" checked`, "opção automática salva")
	v2 := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Inicio: "2026-12-02T10:00:00.000Z", Situacao: "concluída", Achados: []banco.Achado{ach("f2", "baixa"), ach("f3", "média")}}
	a.s.D.Varreduras[v2.ID] = v2
	r3ChamadosDoFim(a.s, v2)
	if nJira != 2 || pedidos.com("Chamado aberto automaticamente pela Sonda.") != 1 || pedidos.com("Falha f3") < 1 {
		t.Fatalf("automático: %d", nJira)
	}
	r3Tem(t, a.auditoria(), "(automático)", "auditoria do automático")
	if pedidos.com("A Sonda não encontrou mais esta falha na varredura de 02/12/2026") != 1 || a.s.D.Tratamentos[sis.ID]["f1"].Chamado.SumiuEm == "" {
		t.Fatalf("comentário: %+v", pedidos.lista())
	}
	r3ChamadosDoFim(a.s, v2)
	if pedidos.com("A Sonda não encontrou mais esta falha") != 1 {
		t.Fatal("comentou duas vezes")
	}
	r3Tem(t, a.pedir("/chamados", map[string]string{"tipo": ""}).html, "Abertura de chamados desligada", "desligar")
	if a.s.D.Preferencias.Chamados != nil || chamadosConfigurado(a.s) {
		t.Fatal("não desligou")
	}
}

func TestR3Integracoes(t *testing.T) {
	a := r3Novo(t)
	sis := &banco.Sistema{ID: "11111111-2222-3333-4444-555555555555", Nome: "API", URL: "https://api.x"}
	a.s.D.Sistemas = append(a.s.D.Sistemas, sis)
	r3Tem(t, a.pedir("/integracoes", map[string]string{"nome": ""}).html, "Dê um nome à chave", "sem nome")
	r := a.pedir("/integracoes", map[string]string{"nome": "Pipeline da API", "sistema": sis.ID})
	chave := ""
	if i := strings.Index(r.html, "sonda_"); i >= 0 {
		chave = r.html[i : i+6+43]
	}
	if len(chave) != 49 {
		t.Fatal("a chave não apareceu")
	}
	if strings.Contains(a.pedir("/integracoes", nil).html, chave) || strings.Contains(a.arquivo("preferencias.json"), chave) || a.s.D.Preferencias.Integracoes[0].Hash != hashSessao(chave) {
		t.Fatal("a chave voltou para a tela ou ficou gravada")
	}
	r3Tem(t, a.pedir("/integracoes", map[string]string{"nome": "pipeline DA api"}).html, "Já existe uma chave com esse nome", "repetida")
	r3Tem(t, a.pedir("/integracoes", map[string]string{"nome": "Outra", "sistema": "99999999-2222-3333-4444-555555555555"}).html, "Escolha um sistema cadastrado", "sistema")
	r3Tem(t, a.auditoria(), "integracao_criada|Pipeline da API: API", "auditoria")
	if r := a.pedir("/integracoes/revogar", map[string]string{"id": a.s.D.Preferencias.Integracoes[0].ID}); r.local != "/integracoes?ok=revogada" || len(a.s.D.Preferencias.Integracoes) != 0 {
		t.Fatal("revogar")
	}
	if r := a.pedir("/integracoes/revogar", nil); r.local != "/integracoes" {
		t.Fatal("GET revogar")
	}
}

func TestR3ConfiguracoesERetencao(t *testing.T) {
	a := r3Novo(t)
	ok := map[string]string{"empresa": "", "prazo-critica": "3", "prazo-alta": "30", "prazo-media": "90", "prazo-baixa": "180"}
	com := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range ok {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	r3Tem(t, a.pedir("/configuracoes", com(map[string]string{"prazo-critica": "0"})).html, "entre 1 e 3650", "prazo")
	r3Tem(t, a.pedir("/configuracoes", com(map[string]string{"fuso": "Europe/Paris"})).html, "fuso horário da lista", "fuso")
	r3Tem(t, a.pedir("/configuracoes", com(map[string]string{"exigirDuasEtapas": "1"})).html, "Ligue a verificação em duas etapas na sua conta", "duas etapas")
	r3Tem(t, a.pedir("/configuracoes", com(map[string]string{"empresa": "ACME <Teste>\nLtda"})).html, "Configurações salvas.", "salvar")
	if a.s.D.Preferencias.Prazos["crítica"] != 3 || a.s.D.Preferencias.Empresa != "ACME <Teste> Ltda" {
		t.Fatal("não salvou")
	}
	r3Tem(t, a.auditoria(), `config_alterada|Empresa: "" → "ACME <Teste> Ltda"`, "auditoria empresa")
	r3Tem(t, a.auditoria(), "config_alterada|Prazos (dias): crítica 3, alta 30, média 90, baixa 180", "auditoria prazos")
	a.pedir("/configuracoes", com(map[string]string{"fuso": "America/Manaus"}))
	if a.s.D.FusoAtual() != "America/Manaus" {
		t.Fatal("fuso")
	}
	r3Tem(t, a.auditoria(), "Fuso horário: America/Manaus", "auditoria fuso")
	r3Tem(t, a.pedir("/configuracoes/prazos-sugeridos", map[string]string{}).html, "Prazos de volta aos sugeridos.", "sugeridos")
	if a.s.D.Preferencias.Prazos["crítica"] != 7 {
		t.Fatal("sugeridos")
	}
	r3Tem(t, a.auditoria(), "Prazos (dias) de volta aos sugeridos: crítica 7, alta 30, média 90, baixa 180", "auditoria sugeridos")

	// Retenção: a antiga perde os detalhes; a última concluída do sistema fica inteira.
	sid := banco.NovoID()
	a.s.D.Sistemas = append(a.s.D.Sistemas, &banco.Sistema{ID: sid, Nome: "S", URL: "https://s.x"})
	velho := time.Now().AddDate(-2, 0, 0)
	ach := []banco.Achado{{ID: "sqli", URL: "https://s.x/?id=123", Evidencia: "erro 123"}, {ID: "sqli", URL: "https://s.x/?id=124", Evidencia: "x"}}
	antiga := &banco.Varredura{ID: banco.NovoID(), SistemaID: sid, Sistema: "S", Inicio: banco.ISO(velho), Situacao: "concluída", Achados: ach}
	recente := &banco.Varredura{ID: banco.NovoID(), SistemaID: sid, Sistema: "S", Inicio: banco.ISO(velho.Add(time.Hour)), Situacao: "concluída", Achados: append([]banco.Achado(nil), ach...)}
	a.s.D.Varreduras[antiga.ID], a.s.D.Varreduras[recente.ID] = antiga, recente
	r := a.pedir("/configuracoes", com(map[string]string{"retencao": "12"}))
	r3Tem(t, r.html, "1 varredura antiga perdeu os detalhes agora", "retenção")
	b, _ := json.Marshal(antiga)
	// Confere os campos (o JSON inteiro pode ter "123" num horário, como .123Z).
	if antiga.Enxugada == "" || len(antiga.Achados) != 1 || antiga.Achados[0].ID != "sqli" || antiga.Achados[0].URL != "" || antiga.Achados[0].Evidencia != "" || recente.Enxugada != "" {
		t.Fatalf("retenção: %s", b)
	}
	r3Tem(t, a.arquivo(filepath.Join("varreduras", antiga.ID+".json")), `"apagado": true`, "gravou a varredura enxugada")
	r3Tem(t, a.auditoria(), "varreduras_enxugadas|1 varredura com mais de 12 meses", "auditoria retenção")
	r3Tem(t, a.pedir("/configuracoes", com(map[string]string{"retencao": "5"})).html, "quanto tempo guardar", "retenção fora da lista")
}

func TestR3Auditoria(t *testing.T) {
	a := r3Novo(t)
	a.s.D.Auditar("admin", "login_falhou", "senha incorreta", "1.2.3.4")
	a.s.D.Auditar("admin", "sistema_criado", "Portal", "1.2.3.4")
	r3Tem(t, a.pedir("/auditoria", nil).html, "Registros conferidos", "íntegra")
	r := a.pedir("/auditoria/exportar?acao=acessos", nil)
	if !strings.HasPrefix(r.cab.Get("Content-Type"), "text/csv") || !strings.HasPrefix(r.html, "\xef\xbb\xbf") || !strings.Contains(r.html, `"Login recusado"`) || strings.Contains(r.html, "Portal") {
		t.Fatalf("csv: %q", r.html)
	}
	if !strings.Contains(r.cab.Get("Content-Disposition"), "sonda-auditoria-") {
		t.Fatal("nome do arquivo")
	}
	r3Tem(t, a.auditoria(), "auditoria_exportada|", "exportação registrada")
	if a.pedir("/auditoria", map[string]string{}).status != 404 {
		t.Fatal("POST na auditoria")
	}
}

func TestR3Backup(t *testing.T) {
	a := r3Novo(t)
	const senha = "senha-do-backup-forte"
	r3Tem(t, a.pedir("/backup", nil).html, "Backup automático desligado", "sem automático")
	r3Tem(t, a.pedir("/backup/baixar", map[string]string{"senhaBackup": "curta", "senhaBackup2": "curta", "minhaSenha": r3Senha}).html, "pelo menos 12", "senha curta")
	if r := a.pedir("/backup/baixar", map[string]string{"senhaBackup": senha, "senhaBackup2": senha, "minhaSenha": "errada"}); r.status != 403 || !strings.Contains(r.html, "Sua senha da Sonda está incorreta") {
		t.Fatal("senha errada de quem baixa")
	}
	r := a.pedir("/backup/baixar", map[string]string{"senhaBackup": senha, "senhaBackup2": senha, "minhaSenha": r3Senha})
	bk := []byte(r.html)
	if !strings.Contains(r.cab.Get("Content-Disposition"), ".sonda-backup") || !bytes.HasPrefix(bk, []byte("SONDABK1")) || bytes.Contains(bk, []byte("admin")) {
		t.Fatal("download do backup")
	}
	r3Tem(t, a.pedir("/backup/automatico", map[string]string{"ativo": "1", "hora": "03:00", "manter": "2"}).html, "Escolha a senha dos backups", "sem senha")
	r3Tem(t, a.pedir("/backup/automatico", map[string]string{"ativo": "1", "hora": "3h", "manter": "2"}).html, "como 03:00", "hora")
	r3Tem(t, a.pedir("/backup/automatico", map[string]string{"ativo": "1", "hora": "03:00", "manter": "2", "senhaBackup": senha, "senhaBackup2": senha, "agora": "1"}).html, "Backup feito: sonda-", "agora")
	if strings.Contains(a.arquivo("preferencias.json"), senha) || len(banco.BackupsGuardados(a.s.D.Dir)) != 1 {
		t.Fatal("senha aberta ou backup não guardado")
	}
	r3Tem(t, a.pedir("/backup", nil).html, "Último backup automático", "último")
	nome := banco.BackupsGuardados(a.s.D.Dir)[0].Nome
	if r := a.pedir("/backup/arquivo", map[string]string{"nome": nome}); !bytes.HasPrefix([]byte(r.html), []byte("SONDABK1")) {
		t.Fatal("baixar guardado")
	}
	if r := a.pedir("/backup/arquivo", map[string]string{"nome": "../x"}); r.status != 404 {
		t.Fatal("nome inválido")
	}

	// Restaurar.
	envio := func(campos map[string]string, buf []byte) r3Resp {
		campos["csrf"] = a.csrf
		return a.enviar(r3Multipart("/backup/restaurar", campos, buf))
	}
	r3Tem(t, envio(map[string]string{"senhaBackup": "senha-errada-qualquer", "minhaSenha": r3Senha, "confirmo": "1"}, bk).html, "Senha do backup incorreta", "senha errada")
	r3Tem(t, envio(map[string]string{"senhaBackup": senha, "minhaSenha": r3Senha, "confirmo": "1"}, []byte("não é backup")).html, "não é um backup da Sonda", "arquivo errado")
	r3Tem(t, envio(map[string]string{"senhaBackup": senha, "minhaSenha": r3Senha}, bk).html, "Marque a caixa", "sem confirmar")
	r3Tem(t, a.auditoria(), "backup_restauracao_recusada|", "recusa registrada")
	r = envio(map[string]string{"senhaBackup": senha, "minhaSenha": r3Senha, "confirmo": "1"}, bk)
	r3Tem(t, r.html, "Restaurando o backup", "restaura")
	select {
	case c := <-a.saiu:
		if c != Reiniciar {
			t.Fatal(c)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("não reiniciou")
	}
	if _, err := os.Stat(filepath.Join(a.s.D.Dir, "restaurar", "pronto.json")); err != nil {
		t.Fatal("não preparou a restauração")
	}

	// Primeiro acesso: restaura pelo código de instalação.
	d2, _ := banco.Abrir(t.TempDir())
	s2, _ := Novo(d2)
	saiu := make(chan int, 1)
	s2.Sair = func(c int) { saiu <- c }
	pedir2 := func(campos map[string]string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := r3Multipart("/instalar/restaurar", campos, bk)
		req.RemoteAddr = "127.0.0.1:1"
		s2.ServeHTTP(w, req)
		return w
	}
	r3Tem(t, pedir2(map[string]string{"token": "errado", "senhaBackup": senha}).Body.String(), "Código de instalação incorreto", "código")
	r3Tem(t, pedir2(map[string]string{"token": s2.TokenInstalacao(), "senhaBackup": "errada-errada-x"}).Body.String(), "Senha do backup incorreta", "senha na instalação")
	r3Tem(t, pedir2(map[string]string{"token": s2.TokenInstalacao(), "senhaBackup": senha}).Body.String(), "Restaurando o backup", "restaura na instalação")
	if c := <-saiu; c != Reiniciar {
		t.Fatal(c)
	}
	if err := banco.AplicarRestauracao(d2.Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d2.Dir, "codigo-instalacao.txt")); err == nil {
		t.Fatal("o código de instalação continuou valendo")
	}
	_ = telas.Versao
}
