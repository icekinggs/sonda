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

// provedorFalso: um serviço compatível com OpenAI (/models e /chat/completions).
type provedorFalso struct {
	mu        sync.Mutex
	corpos    []map[string]any
	auth      string
	semFormat bool   // recusa response_format com 400 (como alguns provedores)
	texto     string // conteúdo da resposta
	fim       string // finish_reason
	refusal   string
}

func (p *provedorFalso) servir(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.auth = r.Header.Get("Authorization")
		if p.auth != "Bearer boa" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"message":"bad key"}}`))
			return
		}
		switch r.URL.Path {
		case "/v1/models":
			w.Write([]byte(`{"data":[{"id":"models/gemini-x"},{"id":"modelo-b"},{"id":"modelo-a"},{"id":"modelo-a"}]}`))
		case "/v1/chat/completions":
			b, _ := io.ReadAll(r.Body)
			var c map[string]any
			json.Unmarshal(b, &c)
			p.corpos = append(p.corpos, c)
			if _, tem := c["response_format"]; tem && p.semFormat {
				w.WriteHeader(400)
				w.Write([]byte(`{"error":{"message":"response_format not supported"}}`))
				return
			}
			fim := p.fim
			if fim == "" {
				fim = "stop"
			}
			msg := map[string]any{"role": "assistant", "content": p.texto}
			if p.refusal != "" {
				msg["refusal"] = p.refusal
			}
			json.NewEncoder(w).Encode(map[string]any{"model": c["model"], "choices": []map[string]any{{"finish_reason": fim, "message": msg}}})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestOpenAICompativel(t *testing.T) {
	p := &provedorFalso{}
	srv := p.servir(t)
	cfg := Config{Provedor: "outro", Endereco: srv.URL + "/v1", Chave: "boa"}
	ctx := context.Background()

	// Teste sem modelo: lista os modelos e pede para escolher.
	_, modelos, err := Testar(ctx, cfg)
	if err != ErrSemModelo || strings.Join(modelos, ",") != "gemini-x,modelo-a,modelo-b" {
		t.Fatalf("listar: %v %v", modelos, err)
	}
	cfg.Modelo = "modelo-a"
	p.texto = "ok"
	if quem, _, err := Testar(ctx, cfg); err != nil || quem != "modelo-a" {
		t.Fatalf("testar: %q %v", quem, err)
	}
	if _, _, err := Testar(ctx, Config{Provedor: "outro", Endereco: srv.URL + "/v1", Chave: "errada", Modelo: "x"}); err != ErrChave {
		t.Fatalf("chave errada: %v", err)
	}

	// Triagem com saída estruturada; o provedor que não aceita recebe de novo sem ela e o JSON vem no texto.
	falhas := []Falha{{ID: "sqli", Titulo: "SQL", Certeza: "provavel", Locais: []string{"https://loja.empresa.com.br/x?id=1"}, Evidencias: []string{"erro de ti@empresa.com.br"}}}
	p.texto = `{"falhas":[{"id":"sqli","veredito":"real","motivo":"Erro do banco."}]}`
	op, _, err := Triagem(ctx, cfg, falhas, []string{"loja.empresa.com.br"})
	if err != nil || op["sqli"].Veredito != "real" {
		t.Fatalf("triagem: %v %v", op, err)
	}
	if _, tem := p.corpos[len(p.corpos)-1]["response_format"]; !tem {
		t.Error("triagem sem formato JSON")
	}
	p.semFormat = true
	p.texto = "Aqui está:\n```json\n{\"falhas\":[{\"id\":\"sqli\",\"veredito\":\"falso_positivo\",\"motivo\":\"Página genérica.\"}]}\n```"
	op, _, err = Triagem(ctx, cfg, falhas, []string{"loja.empresa.com.br"})
	if err != nil || op["sqli"].Veredito != "falso_positivo" {
		t.Fatalf("triagem sem formato: %v %v", op, err)
	}
	ultimo, _ := json.Marshal(p.corpos[len(p.corpos)-1])
	if strings.Contains(string(ultimo), "response_format") || !strings.Contains(string(ultimo), "JSON Schema") {
		t.Errorf("segunda tentativa errada: %s", ultimo)
	}
	for _, c := range p.corpos {
		b, _ := json.Marshal(c)
		if strings.Contains(string(b), "loja.empresa") || strings.Contains(string(b), "ti@empresa") {
			t.Fatalf("enviou dado sem mascarar: %s", b)
		}
	}

	// Texto livre, recusa e resposta cortada.
	p.semFormat, p.texto = false, "Corrija assim."
	if txt, _, err := Escrever(ctx, cfg, TextoExplicar, map[string]any{"a": 1}, nil); err != nil || txt != "Corrija assim." {
		t.Fatalf("escrever: %q %v", txt, err)
	}
	p.refusal = "não posso"
	if _, _, err := Escrever(ctx, cfg, TextoResumo, map[string]any{}, nil); err != ErrRecusou {
		t.Fatalf("recusa: %v", err)
	}
	p.refusal, p.fim = "", "length"
	if _, _, err := Escrever(ctx, cfg, TextoResumo, map[string]any{}, nil); err != ErrCortada {
		t.Fatalf("cortada: %v", err)
	}
	// Sem chave (Ollama): nenhum cabeçalho Authorization.
	p.fim = ""
	Escrever(ctx, Config{Provedor: "ollama", Endereco: srv.URL + "/v1", Modelo: "m"}, TextoResumo, map[string]any{}, nil)
	if p.auth != "" {
		t.Fatalf("mandou Authorization sem chave: %q", p.auth)
	}
}

func TestEnderecoValido(t *testing.T) {
	for _, e := range []string{"https://api.openai.com/v1", "http://localhost:11434/v1", "http://127.0.0.1:1234/v1", "http://10.0.0.5:8000/v1", "http://192.168.1.20/v1"} {
		if err := EnderecoValido(e); err != nil {
			t.Errorf("%s: %v", e, err)
		}
	}
	for _, e := range []string{"http://api.exemplo.com/v1", "ftp://x/v1", "https://usuario:senha@x.com/v1", "https://x.com/v1?k=1", "api.openai.com", "http://8.8.8.8/v1"} {
		if EnderecoValido(e) == nil {
			t.Errorf("%s: deveria recusar", e)
		}
	}
	if Provedor("").ID != "anthropic" || Provedor("gemini").Protocolo != "openai" || Provedor("sumiu").ID != "anthropic" {
		t.Error("Provedor")
	}
}
