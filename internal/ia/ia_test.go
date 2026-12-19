package ia

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// falsa: uma API da Anthropic de mentira; responde com o texto de resp e guarda o último pedido.
type falsa struct {
	mu       sync.Mutex
	corpo    map[string]any
	cab      http.Header
	status   int
	parada   string
	resposta string
	modelo   string
}

func novaFalsa(t *testing.T) (*falsa, func()) {
	f := &falsa{status: 200, parada: "end_turn", resposta: "ok"}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.corpo = map[string]any{}
		json.Unmarshal(b, &f.corpo)
		f.cab = r.Header.Clone()
		st, parada, txt, modelo := f.status, f.parada, f.resposta, f.modelo
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if st != 200 {
			w.WriteHeader(st)
			w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
			return
		}
		if modelo == "" {
			modelo, _ = f.corpo["model"].(string)
		}
		out, _ := json.Marshal(map[string]any{"id": "msg_1", "type": "message", "role": "assistant", "model": modelo, "stop_reason": parada,
			"content": []map[string]any{{"type": "text", "text": txt}}, "usage": map[string]any{"input_tokens": 10, "output_tokens": 5}})
		w.Write(out)
	}))
	t.Setenv("SONDA_API_ANTHROPIC", s.URL)
	return f, s.Close
}

func TestTriagem(t *testing.T) {
	f, fim := novaFalsa(t)
	defer fim()
	f.resposta = `{"falhas":[{"id":"sqli_cego_bool","veredito":"falso_positivo","motivo":"A página muda de tamanho sozinha."},{"id":"inventado","veredito":"real","motivo":"x"},{"id":"xss_refletido","veredito":"talvez","motivo":"x"}]}`
	cfg := Config{Chave: "sk-ant-teste", Modelo: "claude-opus-5-5"}
	op, modelo, err := Triagem(context.Background(), cfg, []Falha{
		{ID: "sqli_cego_bool", Titulo: "SQLi cego", Certeza: "indicio", Locais: []string{"GET https://loja.empresa.com.br/produto?id=1&token=abc123def"}, Evidencias: []string{"contato admin@empresa.com.br no 10.0.0.5"}},
		{ID: "xss_refletido", Titulo: "XSS"},
	}, []string{"loja.empresa.com.br"})
	if err != nil {
		t.Fatal(err)
	}
	if modelo != "claude-opus-5-5" || len(op) != 1 || op["sqli_cego_bool"].Veredito != VereditoFalsoPositivo {
		t.Fatalf("vereditos: %v %s", op, modelo)
	}
	// O pedido: chave no cabeçalho, JSON estruturado, modelo reserva ligado e nada do sistema em claro.
	if (f.cab.Get("X-Api-Key") != "sk-ant-teste" && f.cab.Get("Authorization") != "Bearer sk-ant-teste") || !strings.Contains(f.cab.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") {
		t.Errorf("cabeçalhos: %v", f.cab)
	}
	if f.corpo["fallbacks"] != "default" {
		t.Errorf("fallbacks: %v", f.corpo["fallbacks"])
	}
	oc, _ := f.corpo["output_config"].(map[string]any)
	if fm, _ := oc["format"].(map[string]any); fm["type"] != "json_schema" || oc["effort"] != "medium" {
		t.Errorf("output_config: %v", oc)
	}
	b, _ := json.Marshal(f.corpo["messages"])
	for _, x := range []string{"loja.empresa.com.br", "admin@empresa.com.br", "10.0.0.5", "abc123def"} {
		if strings.Contains(string(b), x) {
			t.Errorf("vazou %q para a IA: %s", x, b)
		}
	}
	if !strings.Contains(string(b), "[sistema]") {
		t.Errorf("o endereço vira [sistema]: %s", b)
	}
}

func TestEscreverEErros(t *testing.T) {
	f, fim := novaFalsa(t)
	defer fim()
	// Haiku não tem modelo reserva no servidor: não manda fallbacks.
	f.resposta = "Use consultas parametrizadas."
	txt, _, err := Escrever(context.Background(), Config{Chave: "k", Modelo: "claude-haiku-5-5"}, TextoExplicar, map[string]any{"titulo": "SQLi", "local": "https://loja.empresa.com.br/a"}, []string{"loja.empresa.com.br"})
	if err != nil || txt != "Use consultas parametrizadas." {
		t.Fatalf("explicar: %q %v", txt, err)
	}
	if _, tem := f.corpo["fallbacks"]; tem {
		t.Error("Haiku sem fallbacks")
	}
	if _, tem := f.corpo["output_config"].(map[string]any)["format"]; tem {
		t.Error("texto livre não pede JSON")
	}

	f.parada = "refusal"
	if _, _, err := Escrever(context.Background(), Config{Chave: "k", Modelo: "claude-opus-5-5"}, TextoResumo, map[string]any{}, nil); err != ErrRecusou {
		t.Errorf("recusa: %v", err)
	}
	f.parada, f.status = "end_turn", 401
	if _, _, err := Testar(context.Background(), Config{Chave: "errada", Modelo: "claude-opus-5-5"}); err != ErrChave {
		t.Errorf("chave errada: %v", err)
	}
}

func TestMascarar(t *testing.T) {
	m := Mascarar(`GET https://Loja.Empresa.com.br/x?sessionid=XYZ123&q=1 Authorization: Bearer abcdefghijk.lmn eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig 192.168.0.10 fe80:0:0:0:200:f8ff:fe21:67cf senha=segredo123 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa http://127.0.0.1:9/ssrf`, []string{"loja.empresa.com.br"})
	for _, x := range []string{"Empresa", "XYZ123", "abcdefghijk", "eyJhbGci", "192.168", "fe80", "segredo123", "aaaaaaaaaaaaaaaa"} {
		if strings.Contains(m, x) {
			t.Errorf("não mascarou %q: %s", x, m)
		}
	}
	for _, x := range []string{"[sistema]", "q=1", "127.0.0.1"} {
		if !strings.Contains(m, x) {
			t.Errorf("devia manter %q: %s", x, m)
		}
	}
	if Cortar("ação", 2) != "aç…" {
		t.Error("cortar")
	}
}
