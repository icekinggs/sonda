// Package ia: a inteligência artificial da Sonda. Anthropic (Claude) pela biblioteca oficial; os demais
// provedores (OpenAI, Gemini, DeepSeek, Mistral, Groq, OpenRouter, Ollama...) pelo padrão compatível com OpenAI.
//
// Três usos, todos defensivos e só com a IA ligada pelo administrador:
//   - Triagem: segunda opinião sobre as falhas que o motor não conseguiu provar (provável e indício).
//   - Escrever: explicação de uma falha para quem vai corrigir e resumo da varredura para a diretoria.
//   - Testar: confere a chave na tela de configuração.
//
// Nada sai daqui sem passar por Mascarar: endereço do sistema, e-mails, IPs, tokens e senhas viram marcadores.
// Modelos, limites e instruções vêm do servicos.json (bloco "ia"), não do código.
package ia

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/icekinggs/sonda/internal/regras"
)

// Config: o provedor, o endereço (vazio = o do provedor), a chave (já decifrada) e o modelo escolhido.
type Config struct {
	Provedor string
	Endereco string
	Chave    string
	Modelo   string
}

// Falha: o que a triagem recebe de cada tipo de falha (já mascarado por quem chama, ou aqui por Mascarar).
type Falha struct {
	ID         string   `json:"id"`
	Titulo     string   `json:"titulo"`
	Gravidade  string   `json:"gravidade"`
	Certeza    string   `json:"certeza"`
	Risco      string   `json:"risco"`
	Locais     []string `json:"locais"`
	Evidencias []string `json:"evidencias"`
}

// Opiniao: o veredito da triagem para uma falha.
type Opiniao struct {
	Veredito string // real | falso_positivo | incerto
	Motivo   string
}

// Vereditos aceitos na resposta da triagem.
const (
	VereditoReal          = "real"
	VereditoFalsoPositivo = "falso_positivo"
	VereditoIncerto       = "incerto"
)

// Erros com texto para mostrar na tela.
var (
	ErrRecusou     = errors.New("a IA recusou analisar este conteúdo pela política de uso")
	ErrCortada     = errors.New("a resposta da IA veio cortada; tente de novo")
	ErrChave       = errors.New("a chave da API foi recusada pelo provedor (confira a chave e se a conta tem crédito)")
	ErrLimite      = errors.New("o provedor recusou por limite de uso ou sobrecarga; tente de novo em alguns minutos")
	ErrSemModelo   = errors.New("escolha o modelo")
	ErrSemResposta = errors.New("a IA não devolveu texto")
)

// servico: o bloco "ia" das regras em uso.
func servico() regras.ServicoIA { return regras.ServicosExternos().IA }

var reModelo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,119}$`)

// ModeloValido: nome de modelo bem formado (cada provedor tem os seus; quem confere de verdade é o teste).
func ModeloValido(id string) bool { return reModelo.MatchString(id) }

// ModeloPadrao: o modelo usado quando o administrador não escolhe outro (só na Anthropic).
func ModeloPadrao() string { return servico().Padrao }

// Provedor: o provedor da configuração (o da Anthropic se o id não existe mais nas regras).
func Provedor(id string) regras.ProvedorIA {
	sv := servico()
	if p, ok := sv.ProvedorIADe(id); ok {
		return p
	}
	return regras.ProvedorIA{ID: regras.ProtocoloAnthropic, Nome: "Anthropic (Claude)", Protocolo: regras.ProtocoloAnthropic}
}

// Completar: preenche o modelo padrão (Anthropic) e confere o que falta para usar.
func (c Config) Completar() (Config, error) {
	p := Provedor(c.Provedor)
	c.Provedor = p.ID
	if c.Modelo == "" && p.Protocolo == regras.ProtocoloAnthropic {
		c.Modelo = ModeloPadrao()
	}
	if c.Modelo == "" {
		return c, ErrSemModelo
	}
	return c, nil
}

// URL: o endereço da API que a configuração usa.
func (c Config) URL() string {
	if c.Endereco != "" {
		return c.Endereco
	}
	p := Provedor(c.Provedor)
	if p.Protocolo == regras.ProtocoloAnthropic {
		return regras.Endereco("anthropic")
	}
	return p.URL
}

// EnderecoValido: https; http só para a própria máquina ou rede interna (Ollama, LM Studio, servidor da empresa).
// Sem usuário e senha na URL (a chave vai no cabeçalho).
func EnderecoValido(e string) error {
	u, err := url.Parse(e)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(e) > 300 {
		return errors.New("endereço inválido: use algo como https://api.exemplo.com/v1")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip, err := netip.ParseAddr(h); err == nil && (ip.IsLoopback() || ip.IsPrivate()) {
			return nil
		}
		return errors.New("sem HTTPS só vale para a própria máquina ou a rede interna; use https://")
	}
	return errors.New("o endereço precisa começar com https://")
}

func cliente(cfg Config) anthropic.Client {
	return anthropic.NewClient(
		option.WithAPIKey(cfg.Chave),
		option.WithBaseURL(cfg.URL()),
		option.WithRequestTimeout(4*time.Minute),
		option.WithMaxRetries(2),
	)
}

// pedir: uma mensagem à IA; devolve o texto e o modelo que respondeu (pode ser o reserva).
func pedir(ctx context.Context, cfg Config, instrucoes, texto string, esquema json.RawMessage, maxTokens int64) (string, string, error) {
	cfg, err := cfg.Completar()
	if err != nil {
		return "", "", err
	}
	if Provedor(cfg.Provedor).Protocolo == regras.ProtocoloOpenAI {
		return pedirOpenAI(ctx, cfg, instrucoes, texto, esquema)
	}
	return pedirAnthropic(ctx, cfg, instrucoes, texto, esquema, maxTokens)
}

// pedirAnthropic: pela biblioteca oficial, com saída estruturada, esforço e modelo reserva.
func pedirAnthropic(ctx context.Context, cfg Config, instrucoes, texto string, esquema json.RawMessage, maxTokens int64) (string, string, error) {
	sv := servico()
	if maxTokens <= 0 {
		maxTokens = sv.TokensResposta
	}
	p := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(cfg.Modelo),
		MaxTokens: maxTokens,
		System:    []anthropic.BetaTextBlockParam{{Text: instrucoes, CacheControl: anthropic.NewBetaCacheControlEphemeralParam()}},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(texto))},
	}
	if sv.Esforco != "" {
		p.OutputConfig.Effort = anthropic.BetaOutputConfigEffort(sv.Esforco)
	}
	if esquema != nil {
		p.OutputConfig.Format = anthropic.BetaJSONOutputFormatParam{Schema: esquema}
	}
	// Pedido de segurança às vezes cai no filtro de uso; o servidor tenta o modelo reserva na mesma chamada.
	if m, ok := sv.ModeloIADe(cfg.Modelo); ok && m.Reserva {
		p.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		p.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}
	c := cliente(cfg)
	msg, err := c.Beta.Messages.New(ctx, p)
	if err != nil {
		return "", "", traduzir(err)
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return "", "", ErrRecusou
	case anthropic.BetaStopReasonMaxTokens:
		return "", "", ErrCortada
	}
	var b strings.Builder
	for _, bloco := range msg.Content {
		if bloco.Type == "text" {
			b.WriteString(bloco.Text)
		}
	}
	saida := strings.TrimSpace(b.String())
	if saida == "" {
		return "", "", ErrSemResposta
	}
	modelo := string(msg.Model)
	if modelo == "" {
		modelo = cfg.Modelo
	}
	return saida, modelo, nil
}

// traduzir: o erro da API com uma frase que o administrador entende (a chave nunca aparece).
func traduzir(err error) error {
	var e *anthropic.Error
	if errors.As(err, &e) {
		switch e.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return ErrChave
		case http.StatusTooManyRequests, 529:
			return ErrLimite
		case http.StatusBadRequest, http.StatusNotFound:
			return fmt.Errorf("a Anthropic recusou o pedido (%d); confira o modelo escolhido", e.StatusCode)
		}
		return fmt.Errorf("a Anthropic respondeu com erro %d", e.StatusCode)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errors.New("a IA demorou demais para responder")
	}
	return errors.New("não consegui falar com a Anthropic (confira se o servidor da Sonda alcança api.anthropic.com)")
}

// Testar: confere chave e modelo com um pedido mínimo. Nos provedores compatíveis com OpenAI, também lista os
// modelos disponíveis (sugestões do campo Modelo); sem modelo escolhido, devolve a lista e ErrSemModelo.
func Testar(ctx context.Context, cfg Config) (string, []string, error) {
	var modelos []string
	if Provedor(cfg.Provedor).Protocolo == regras.ProtocoloOpenAI {
		l, err := listarOpenAI(ctx, cfg)
		if err != nil && cfg.Modelo == "" {
			return "", nil, err
		}
		modelos = l
	}
	if cfg.Modelo == "" && Provedor(cfg.Provedor).Protocolo == regras.ProtocoloOpenAI {
		return "", modelos, ErrSemModelo
	}
	_, modelo, err := pedir(ctx, cfg, "Responda só com a palavra ok.", "Teste de conexão da Sonda.", nil, 64)
	return modelo, modelos, err
}

// esquemaTriagem: a resposta da triagem em JSON (structured outputs).
var esquemaTriagem = json.RawMessage(`{"type":"object","properties":{"falhas":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"veredito":{"type":"string","enum":["real","falso_positivo","incerto"]},"motivo":{"type":"string"}},"required":["id","veredito","motivo"],"additionalProperties":false}}},"required":["falhas"],"additionalProperties":false}`)

// Triagem: segunda opinião sobre as falhas. Devolve o veredito de cada id recebido (os que a IA não citar ficam
// de fora) e o modelo que respondeu.
func Triagem(ctx context.Context, cfg Config, falhas []Falha, hosts []string) (map[string]Opiniao, string, error) {
	sv := servico()
	if len(falhas) > sv.MaxTriagem && sv.MaxTriagem > 0 {
		falhas = falhas[:sv.MaxTriagem]
	}
	ids := map[string]bool{}
	envio := make([]Falha, len(falhas))
	for i, f := range falhas {
		ids[f.ID] = true
		envio[i] = mascararFalha(f, hosts)
	}
	b, _ := json.Marshal(map[string]any{"falhas": envio})
	txt, modelo, err := pedir(ctx, cfg, sv.Instrucoes.Triagem, string(b), esquemaTriagem, 0)
	if err != nil {
		return nil, "", err
	}
	var r struct {
		Falhas []struct{ ID, Veredito, Motivo string }
	}
	if err := json.Unmarshal([]byte(soJSON(txt)), &r); err != nil {
		return nil, "", errors.New("a IA respondeu fora do formato combinado")
	}
	saida := map[string]Opiniao{}
	for _, x := range r.Falhas {
		if !ids[x.ID] || (x.Veredito != VereditoReal && x.Veredito != VereditoFalsoPositivo && x.Veredito != VereditoIncerto) {
			continue
		}
		saida[x.ID] = Opiniao{Veredito: x.Veredito, Motivo: Cortar(strings.TrimSpace(x.Motivo), 600)}
	}
	return saida, modelo, nil
}

// Tipos de texto que Escrever produz.
const (
	TextoExplicar = "explicar"
	TextoResumo   = "resumo"
)

// Analisar: uma análise pronta ou uma pergunta livre sobre a varredura. tarefa vem depois do contexto comum
// (instrucoes.analise); dados vira JSON depois de mascarado. A tarefa também passa por Mascarar.
func Analisar(ctx context.Context, cfg Config, tarefa string, dados any, hosts []string) (string, string, error) {
	sv := servico()
	b, err := json.Marshal(dados)
	if err != nil {
		return "", "", err
	}
	instrucoes := sv.Instrucoes.Analise + "\n\nTarefa:\n" + Mascarar(Cortar(tarefa, 4000), hosts)
	txt, modelo, err := pedir(ctx, cfg, instrucoes, Mascarar(string(b), hosts), nil, 0)
	if err != nil {
		return "", "", err
	}
	return Cortar(txt, 20000), modelo, nil
}

// Escrever: a explicação de uma falha ou o resumo da varredura. dados vira JSON depois de mascarado.
func Escrever(ctx context.Context, cfg Config, tipo string, dados any, hosts []string) (string, string, error) {
	sv := servico()
	instrucoes := sv.Instrucoes.Explicar
	if tipo == TextoResumo {
		instrucoes = sv.Instrucoes.Resumo
	}
	b, err := json.Marshal(dados)
	if err != nil {
		return "", "", err
	}
	txt, modelo, err := pedir(ctx, cfg, instrucoes, Mascarar(string(b), hosts), nil, 0)
	if err != nil {
		return "", "", err
	}
	return Cortar(txt, 12000), modelo, nil
}

func mascararFalha(f Falha, hosts []string) Falha {
	sv := servico()
	m := func(s string) string { return Cortar(Mascarar(s, hosts), sv.MaxEvidencia) }
	f.Titulo, f.Risco = m(f.Titulo), m(f.Risco)
	limite := sv.MaxLocais
	if limite <= 0 {
		limite = 3
	}
	var locais, evid []string
	for i, x := range f.Locais {
		if i >= limite {
			break
		}
		locais = append(locais, m(x))
	}
	for i, x := range f.Evidencias {
		if i >= limite {
			break
		}
		if x != "" {
			evid = append(evid, m(x))
		}
	}
	f.Locais, f.Evidencias = locais, evid
	return f
}

var (
	reEmail    = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	reJWT      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`)
	reBearer   = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reSegredo  = regexp.MustCompile(`(?i)((?:[a-z0-9_-]*(?:token|senha|password|passwd|pwd|secret|segredo|api[_-]?key|apikey|access[_-]?key|auth|session|sessao|sessionid|cookie|jsessionid|phpsessid|key))\s*[=:]\s*"?)[^&\s"';,<]+`)
	reLongo    = regexp.MustCompile(`\b[A-Za-z0-9+/_-]{32,}={0,2}`)
	reIPv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reIPv6     = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b`)
	rePublicos = []string{"127.0.0.1"} // endereço que o motor usa nos testes de SSRF: sem valor de privacidade
)

// Mascarar: troca o endereço do sistema, e-mails, IPs, tokens e valores de campos sensíveis por marcadores.
// hosts: os nomes do sistema (ex.: loja.empresa.com.br), que viram [sistema].
func Mascarar(s string, hosts []string) string {
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if len(h) < 3 {
			continue
		}
		s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(h)).ReplaceAllString(s, "[sistema]")
	}
	s = reJWT.ReplaceAllString(s, "[token]")
	s = reBearer.ReplaceAllString(s, "$1 [token]")
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reSegredo.ReplaceAllString(s, "${1}[token]")
	s = reLongo.ReplaceAllString(s, "[token]")
	s = reIPv4.ReplaceAllStringFunc(s, func(ip string) string {
		for _, p := range rePublicos {
			if ip == p {
				return ip
			}
		}
		return "[ip]"
	})
	s = reIPv6.ReplaceAllString(s, "[ip]")
	return s
}

// Cortar: no máximo n caracteres (sem quebrar letra acentuada).
func Cortar(s string, n int) string {
	if n <= 0 || utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}
