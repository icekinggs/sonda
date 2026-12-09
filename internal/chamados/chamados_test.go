package chamados

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type pedido struct {
	metodo, url string
	h           http.Header
	corpo       any
}

// Jira, GLPI e Azure DevOps de mentira (o mesmo de testes/chamados.js).
func servidorFalso(t *testing.T) (*httptest.Server, func() []pedido) {
	var mu sync.Mutex
	var pedidos []pedido
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var corpo any
		if len(b) > 0 {
			json.Unmarshal(b, &corpo)
		}
		u := r.URL.RequestURI()
		mu.Lock()
		pedidos = append(pedidos, pedido{r.Method, u, r.Header, corpo})
		mu.Unlock()
		js := func(st int, o string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			w.Write([]byte(o))
		}
		auth := r.Header.Get("Authorization")
		switch {
		case strings.HasPrefix(u, "/jira/"):
			if auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("sonda@exemplo.com:tok-jira")) {
				js(401, `{}`)
				return
			}
			switch u {
			case "/jira/rest/api/2/project/SEG":
				js(200, `{"name":"Segurança"}`)
			case "/jira/rest/api/2/issue":
				js(201, `{"key":"SEG-42"}`)
			case "/jira/rest/api/2/issue/SEG-42/comment":
				js(201, `{"id":"1"}`)
			default:
				js(404, `{"errorMessages":["nada"]}`)
			}
		case u == "/glpi/apirest.php/initSession":
			if auth == "user_token tok-glpi" {
				js(200, `{"session_token":"sess1"}`)
			} else {
				js(401, `["ERROR_LOGIN","login inválido"]`)
			}
		case u == "/glpi/apirest.php/Ticket" || u == "/glpi/apirest.php/Ticket/77/ITILFollowup":
			if r.Header.Get("Session-Token") != "sess1" {
				js(401, `[]`)
			} else if strings.HasSuffix(u, "Ticket") {
				js(201, `{"id":77}`)
			} else {
				js(201, `{"id":5}`)
			}
		case u == "/glpi/apirest.php/killSession":
			js(200, `{}`)
		case strings.HasPrefix(u, "/org/"):
			if auth != "Basic "+base64.StdEncoding.EncodeToString([]byte(":tok-azure")) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(203)
				w.Write([]byte("<html>login</html>"))
				return
			}
			switch u {
			case "/org/_apis/projects/Portal%20Web?api-version=7.0":
				js(200, `{"name":"Portal Web"}`)
			case "/org/Portal%20Web/_apis/wit/workItems/9/comments?api-version=7.0-preview.3":
				js(200, `{"id":3}`)
			case "/org/Portal%20Web/_apis/wit/workitems/%24Bug?api-version=7.0":
				js(200, `{"id":9,"_links":{"html":{"href":"https://dev.azure.com/org/Portal%20Web/_workitems/edit/9"}}}`)
			default:
				js(400, `{"message":"tipo de item não existe"}`)
			}
		default:
			js(404, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []pedido { mu.Lock(); defer mu.Unlock(); return append([]pedido(nil), pedidos...) }
}

func achar(l []pedido, f func(pedido) bool) *pedido {
	for i := range l {
		if f(l[i]) {
			return &l[i]
		}
	}
	return nil
}

func TestChamados(t *testing.T) {
	t.Setenv("SONDA_CHAMADOS_LIVRE", "1")
	srv, pedidos := servidorFalso(t)
	base := srv.URL
	item := Item{Titulo: "[Sonda] Portal: Possível SQL Injection", Texto: "O risco:\nalgo <b>grave</b>", Sev: "crítica"}

	if URLValida("https://u:s@x.com") != "" || URLValida("ftp://x.com") != "" || URLValida("https://x.com/a/") != "https://x.com/a" || URLValida("https://x.com/?a=1") != "" {
		t.Fatal("URLValida")
	}
	if !ProjetoValido("jira", "SEG") || ProjetoValido("jira", "seg/../x") || !ProjetoValido("azure", "Portal Web") || ProjetoValido("azure", "../x") || !ProjetoValido("glpi", "") {
		t.Fatal("ProjetoValido")
	}
	if !TipoItemValido("Bug") || !TipoItemValido("Tarefa técnica") || TipoItemValido("a/b") {
		t.Fatal("TipoItemValido")
	}
	if Nome("azure") != "Azure DevOps" || TipoValido("trello") {
		t.Fatal("Nome")
	}

	// Jira
	jira := Config{Tipo: "jira", URL: base + "/jira", Projeto: "SEG", Usuario: "sonda@exemplo.com", Token: "tok-jira"}
	if x, err := Testar(jira); err != nil || !strings.Contains(x, "Segurança") {
		t.Fatal(x, err)
	}
	if a, err := Abrir(jira, item); err != nil || a.Chave != "SEG-42" || a.URL != base+"/jira/browse/SEG-42" {
		t.Fatal(a, err)
	}
	pj := achar(pedidos(), func(p pedido) bool { return p.url == "/jira/rest/api/2/issue" }).corpo.(map[string]any)["fields"].(map[string]any)
	if pj["project"].(map[string]any)["key"] != "SEG" || pj["issuetype"].(map[string]any)["name"] != "Bug" || pj["summary"] != item.Titulo || pj["labels"].([]any)[0] != "sonda" {
		t.Fatalf("jira: %+v", pj)
	}
	ruim := jira
	ruim.Token = "errado-segredo"
	if _, err := Abrir(ruim, item); err == nil || !strings.Contains(err.Error(), "recusou o login") || strings.Contains(err.Error(), "errado-segredo") {
		t.Fatal(err)
	}

	// GLPI
	glpi := Config{Tipo: "glpi", URL: base + "/glpi/apirest.php", Token: "tok-glpi"}
	if a, err := Abrir(glpi, item); err != nil || a.Chave != "#77" || a.URL != base+"/glpi/front/ticket.form.php?id=77" {
		t.Fatal(a, err)
	}
	pg := achar(pedidos(), func(p pedido) bool { return p.url == "/glpi/apirest.php/Ticket" }).corpo.(map[string]any)["input"].(map[string]any)
	if pg["urgency"] != 5.0 || !strings.Contains(pg["content"].(string), "algo &lt;b&gt;grave&lt;/b&gt;") || !strings.Contains(pg["content"].(string), "<br>") {
		t.Fatalf("glpi: %+v", pg)
	}
	if achar(pedidos(), func(p pedido) bool { return p.url == "/glpi/apirest.php/killSession" }) == nil {
		t.Fatal("não fechou a sessão do GLPI")
	}
	g2 := glpi
	g2.Token = "x"
	if _, err := Testar(g2); err == nil || !strings.Contains(err.Error(), "recusou o login") {
		t.Fatal(err)
	}

	// Azure DevOps
	azure := Config{Tipo: "azure", URL: base + "/org", Projeto: "Portal Web", Token: "tok-azure"}
	if x, err := Testar(azure); err != nil || !strings.Contains(x, "Portal Web") {
		t.Fatal(x, err)
	}
	if a, err := Abrir(azure, item); err != nil || a.Chave != "#9" {
		t.Fatal(a, err)
	}
	pa := achar(pedidos(), func(p pedido) bool { return strings.Contains(p.url, "workitems") })
	if pa.h.Get("Content-Type") != "application/json-patch+json" || !strings.Contains(func() string { b, _ := json.Marshal(pa.corpo); return string(b) }(), "/fields/Microsoft.VSTS.TCM.ReproSteps") {
		t.Fatalf("azure: %+v", pa)
	}
	a2 := azure
	a2.Token = "x"
	if _, err := Testar(a2); err == nil || !strings.Contains(err.Error(), "recusou o login") {
		t.Fatal("203 é token inválido:", err)
	}
	a3 := azure
	a3.TipoItem = "Epico"
	if _, err := Abrir(a3, item); err == nil || !strings.Contains(err.Error(), "tipo de item não existe") {
		t.Fatal(err)
	}

	// Comentário quando a falha some
	nota := "A Sonda não encontrou mais esta falha."
	if err := Comentar(jira, "SEG-42", nota); err != nil {
		t.Fatal(err)
	}
	if achar(pedidos(), func(p pedido) bool { return p.url == "/jira/rest/api/2/issue/SEG-42/comment" }).corpo.(map[string]any)["body"] != nota {
		t.Fatal("jira: comentário")
	}
	if err := Comentar(glpi, "#77", nota); err != nil {
		t.Fatal(err)
	}
	fg := achar(pedidos(), func(p pedido) bool { return p.url == "/glpi/apirest.php/Ticket/77/ITILFollowup" }).corpo.(map[string]any)["input"].(map[string]any)
	if fg["items_id"] != 77.0 || fg["itemtype"] != "Ticket" || !strings.Contains(fg["content"].(string), nota) {
		t.Fatalf("glpi: %+v", fg)
	}
	if err := Comentar(azure, "#9", nota); err != nil {
		t.Fatal(err)
	}
	if err := Comentar(jira, "SEG-999", nota); err == nil || !strings.Contains(err.Error(), "O Jira") {
		t.Fatal(err)
	}
	fora := jira
	fora.URL = "http://127.0.0.1:1"
	if _, err := Testar(fora); err == nil || !strings.Contains(err.Error(), "Não consegui falar") || !strings.Contains(err.Error(), "ECONNREFUSED") {
		t.Fatal(err)
	}
	if CodificarURI("$Bug é/x") != "%24Bug%20%C3%A9%2Fx" {
		t.Fatal(CodificarURI("$Bug é/x"))
	}
}
