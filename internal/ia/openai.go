package ia

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---------- Provedores compatíveis com OpenAI (POST {url}/chat/completions, GET {url}/models) ----------
//
// OpenAI, Google Gemini, DeepSeek, Mistral, Groq, OpenRouter, Ollama, LM Studio, vLLM e outros falam este
// mesmo formato. Só o essencial é enviado, para valer em todos: mensagens de sistema e do usuário e, na triagem,
// o formato JSON (se o provedor não aceitar, a Sonda pede de novo sem ele e lê o JSON do texto).

const maxRespostaOpenAI = 4 << 20

var httpIA = &http.Client{
	Timeout: 4 * time.Minute,
	// A chave vai no cabeçalho: redirecionamento poderia entregá-la a outro endereço.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// erroHTTP: resposta de erro do provedor.
type erroHTTP struct {
	status int
	texto  string
}

func (e *erroHTTP) Error() string { return fmt.Sprintf("erro %d", e.status) }

// chamarOpenAI: um pedido ao provedor, com duas novas tentativas em limite de uso ou falha do servidor.
func chamarOpenAI(ctx context.Context, cfg Config, metodo, caminho string, corpo any, saida any) error {
	base := strings.TrimRight(cfg.URL(), "/")
	if err := EnderecoValido(base); err != nil {
		return err
	}
	var dados []byte
	if corpo != nil {
		dados, _ = json.Marshal(corpo)
	}
	var ultimo error
	for tentativa := 0; tentativa < 3; tentativa++ {
		if tentativa > 0 {
			select {
			case <-ctx.Done():
				return traduzirOpenAI(ctx.Err())
			case <-time.After(time.Duration(tentativa*2) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, metodo, base+caminho, bytes.NewReader(dados))
		if err != nil {
			return traduzirOpenAI(err)
		}
		req.Header.Set("Accept", "application/json")
		if corpo != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cfg.Chave != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Chave)
		}
		req.Header.Set("User-Agent", "Sonda")
		resp, err := httpIA.Do(req)
		if err != nil {
			ultimo = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespostaOpenAI))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			ultimo = &erroHTTP{resp.StatusCode, string(b)}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return &erroHTTP{resp.StatusCode, string(b)}
		}
		if err := json.Unmarshal(b, saida); err != nil {
			return errors.New("o provedor respondeu fora do padrão compatível com OpenAI (confira o endereço)")
		}
		return nil
	}
	return traduzirOpenAI(ultimo)
}

// traduzirOpenAI: o erro com uma frase que o administrador entende (a chave nunca aparece).
func traduzirOpenAI(err error) error {
	var e *erroHTTP
	if errors.As(err, &e) {
		switch {
		case e.status == http.StatusUnauthorized || e.status == http.StatusForbidden:
			return ErrChave
		case e.status == http.StatusTooManyRequests || e.status >= 500:
			return ErrLimite
		case e.status == http.StatusNotFound:
			return errors.New("o provedor não achou o endereço ou o modelo (confira os dois)")
		case e.status >= 300 && e.status < 400:
			return errors.New("o endereço da API redireciona para outro lugar; use o endereço final")
		}
		return fmt.Errorf("o provedor recusou o pedido (%d); confira o modelo escolhido", e.status)
	}
	if err == nil {
		return errors.New("o provedor não respondeu")
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errors.New("a IA demorou demais para responder")
	}
	if strings.HasPrefix(err.Error(), "endereço") || strings.HasPrefix(err.Error(), "sem HTTPS") || strings.HasPrefix(err.Error(), "o endereço") || strings.HasPrefix(err.Error(), "o provedor") {
		return err
	}
	return errors.New("não consegui falar com o provedor da IA (confira o endereço e se o servidor da Sonda alcança a internet)")
}

type respostaOpenAI struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content json.RawMessage `json:"content"`
			Refusal string          `json:"refusal"`
		} `json:"message"`
	} `json:"choices"`
}

// pedirOpenAI: uma conversa de uma pergunta. esquema != nil pede JSON nesse formato.
func pedirOpenAI(ctx context.Context, cfg Config, instrucoes, texto string, esquema json.RawMessage) (string, string, error) {
	corpo := map[string]any{
		"model": cfg.Modelo,
		"messages": []map[string]string{
			{"role": "system", "content": instrucoes},
			{"role": "user", "content": texto},
		},
	}
	if esquema != nil {
		corpo["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "resposta", "schema": esquema, "strict": true}}
	}
	var r respostaOpenAI
	err := chamarOpenAI(ctx, cfg, "POST", "/chat/completions", corpo, &r)
	var e *erroHTTP
	if esquema != nil && errors.As(err, &e) && (e.status == 400 || e.status == 422) {
		// Provedor sem saída estruturada: pede de novo só com a instrução de responder em JSON.
		delete(corpo, "response_format")
		corpo["messages"] = []map[string]string{
			{"role": "system", "content": instrucoes + "\n\nResponda só com um objeto JSON neste formato (JSON Schema), sem texto antes ou depois:\n" + string(esquema)},
			{"role": "user", "content": texto},
		}
		r = respostaOpenAI{}
		err = chamarOpenAI(ctx, cfg, "POST", "/chat/completions", corpo, &r)
	}
	if err != nil {
		return "", "", traduzirOpenAI(err)
	}
	if len(r.Choices) == 0 {
		return "", "", ErrSemResposta
	}
	c := r.Choices[0]
	if c.Message.Refusal != "" || c.FinishReason == "content_filter" {
		return "", "", ErrRecusou
	}
	if c.FinishReason == "length" {
		return "", "", ErrCortada
	}
	saida := strings.TrimSpace(textoConteudo(c.Message.Content))
	if saida == "" {
		return "", "", ErrSemResposta
	}
	modelo := r.Model
	if modelo == "" {
		modelo = cfg.Modelo
	}
	return saida, modelo, nil
}

// textoConteudo: content pode ser texto ou lista de partes ({"type":"text","text":...}).
func textoConteudo(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var partes []struct {
		Type, Text string
	}
	if json.Unmarshal(raw, &partes) == nil {
		var b strings.Builder
		for _, p := range partes {
			if p.Type == "text" || p.Type == "output_text" {
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return ""
}

// listarOpenAI: os modelos que a chave enxerga (GET /models), em ordem alfabética, no máximo 300.
func listarOpenAI(ctx context.Context, cfg Config) ([]string, error) {
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := chamarOpenAI(ctx, cfg, "GET", "/models", nil, &r); err != nil {
		return nil, traduzirOpenAI(err)
	}
	var l []string
	visto := map[string]bool{}
	for _, m := range r.Data {
		id := strings.TrimPrefix(m.ID, "models/") // o Gemini devolve "models/nome"
		if ModeloValido(id) && !visto[id] {
			visto[id] = true
			l = append(l, id)
		}
	}
	sort.Strings(l)
	if len(l) > 300 {
		l = l[:300]
	}
	return l, nil
}

// soJSON: o objeto JSON dentro do texto (modelos sem saída estruturada às vezes põem ```json ou uma frase antes).
func soJSON(t string) string {
	i, j := strings.Index(t, "{"), strings.LastIndex(t, "}")
	if i < 0 || j < i {
		return t
	}
	return t[i : j+1]
}
