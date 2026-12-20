package servidor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/icekinggs/sonda/internal/banco"
)

// Inteligência artificial: configuração, segunda opinião automática, explicação, resumo e privacidade.
func TestR4IA(t *testing.T) {
	a := r3Novo(t)
	var resposta atomic.Value
	resposta.Store("ok")
	var recusar atomic.Bool
	api, pedidos := r3Falso(t, func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer sk-ant-boa" && r.Header.Get("X-Api-Key") != "sk-ant-boa" {
			w.WriteHeader(401)
			w.Write([]byte(`{"type":"error","error":{"type":"authentication_error","message":"invalid"}}`))
			return true
		}
		switch r.URL.Path {
		case "/v1/models":
			w.Write([]byte(`{"data":[{"id":"modelo-b"},{"id":"modelo-a"}]}`))
			return true
		case "/v1/chat/completions":
			b, _ := json.Marshal(map[string]any{"model": "modelo-a", "choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": resposta.Load().(string)}}}})
			w.Write(b)
			return true
		}
		parada := "end_turn"
		if recusar.Load() {
			parada = "refusal"
		}
		b, _ := json.Marshal(map[string]any{"id": "m", "type": "message", "role": "assistant", "model": "claude-opus-5-5", "stop_reason": parada,
			"content": []map[string]any{{"type": "text", "text": resposta.Load().(string)}}, "usage": map[string]any{"input_tokens": 1, "output_tokens": 1}})
		w.Write(b)
		return true
	})
	t.Setenv("SONDA_API_ANTHROPIC", api.URL)

	// Tela e menu
	r3Tem(t, a.pedir("/ia", nil).html, "Desligada.", "tela desligada")
	r3Tem(t, a.pedir("/", nil).html, `href="/ia"`, "menu")
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "inventado", "chave": "sk-ant-boa"}).html, "Escolha um dos provedores", "provedor fora da lista")
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "anthropic", "modelo": "claude opus; rm"}).html, "Nome de modelo inválido", "modelo mal formado")
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "anthropic", "modelo": "claude-opus-5-5"}).html, "Informe a chave", "sem chave")
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "outro", "chave": "x"}).html, "Informe o endereço da API", "outro sem endereço")
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "outro", "endereco": "http://ia.exemplo.com/v1", "chave": "x"}).html, "sem HTTPS só vale", "http na internet")
	r := a.pedir("/ia", map[string]string{"provedor": "anthropic", "modelo": "claude-opus-5-5", "chave": "sk-ant-errada", "testar": "1"})
	if r.status != 502 || !strings.Contains(r.html, "chave da API foi recusada") {
		t.Fatalf("chave errada: %d", r.status)
	}
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "anthropic", "modelo": "claude-opus-5-5", "chave": "sk-ant-boa", "triagem": "1", "testar": "1"}).html, "A IA respondeu", "teste ok")
	if strings.Contains(a.arquivo("preferencias.json"), "sk-ant-boa") {
		t.Fatal("chave gravada aberta")
	}
	r3Tem(t, a.pedir("/ia", nil).html, "revisa cada varredura (só opina", "situação")
	r3Tem(t, a.auditoria(), "ia_configurada|Ligada: Anthropic (Claude), claude-opus-5-5; revisa cada varredura; chave nova", "auditoria")

	// Varredura com uma falha confirmada e uma duvidosa
	sis := &banco.Sistema{ID: banco.NovoID(), Nome: "Loja", URL: "https://loja.empresa.com.br"}
	a.s.D.Sistemas = append(a.s.D.Sistemas, sis)
	v := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Alvo: "https://loja.empresa.com.br/", Inicio: "2026-12-01T10:00:00.000Z", Situacao: "concluída",
		Achados: []banco.Achado{
			{ID: "sqli_cego_bool", URL: "GET https://loja.empresa.com.br/produto?id=1 · parâmetro \"id\"", Evidencia: "contato ti@empresa.com.br", Certeza: "indicio"},
			{ID: "arquivo_sensivel", URL: "https://loja.empresa.com.br/.env", Evidencia: "APP_KEY=x", Certeza: "confirmada"},
		}}
	a.s.D.Varreduras[v.ID] = v
	resposta.Store(`{"falhas":[{"id":"sqli_cego_bool","veredito":"falso_positivo","motivo":"A página muda sozinha."}]}`)
	r4RevisaoNaVarredura(context.Background(), a.s, v)
	if v.IA == nil || v.IA.Triagem["sqli_cego_bool"] == nil || v.IA.Triagem["sqli_cego_bool"].Veredito != "falso_positivo" || v.IA.Triagem["arquivo_sensivel"] != nil {
		t.Fatalf("triagem automática: %+v", v.IA)
	}
	ultimo := pedidos.lista()[len(pedidos.lista())-1]
	b, _ := json.Marshal(ultimo["messages"])
	if strings.Contains(string(b), "loja.empresa.com.br") || strings.Contains(string(b), "ti@empresa") || strings.Contains(string(b), "arquivo_sensivel") {
		t.Fatalf("enviou o que não devia: %s", b)
	}
	rel := a.pedir("/varreduras/"+v.ID, nil).html
	r3Tem(t, rel, "IA: parece alarme falso", "selo da IA")
	r3Tem(t, rel, "A página muda sozinha.", "motivo")
	r3Tem(t, rel, "/ia-explicar", "botão explicar")
	r3Tem(t, rel, "Resumo para a diretoria", "botão resumo")

	if v.IA.Triagem["sqli_cego_bool"].Descartada || !strings.Contains(rel, "Possível SQL Injection") && !strings.Contains(rel, "sqli") {
		t.Fatal("sem o filtro, a IA só opina")
	}

	// Explicar uma falha
	resposta.Store("A chave do .env vazou.\n- Bloqueie o arquivo no servidor.\n```\nlocation ~ /\\. { deny all; }\n```")
	r = a.pedir("/varreduras/"+v.ID+"/ia-explicar", map[string]string{"falha": "arquivo_sensivel"})
	if r.status != 303 || !strings.Contains(r.local, "ok=ia#f-arquivo_sensivel") {
		t.Fatalf("explicar: %d %s %s", r.status, r.local, r.html)
	}
	rel = a.pedir("/varreduras/"+v.ID, nil).html
	r3Tem(t, rel, "<li>Bloqueie o arquivo no servidor.</li>", "texto da IA em lista")
	r3Tem(t, rel, "deny all;", "bloco de código")

	// Resumo para a diretoria; a recusa da IA aparece como erro na tela
	resposta.Store("Situação boa.\n- Corrigir o .env hoje.")
	if r = a.pedir("/varreduras/"+v.ID+"/ia-resumo", map[string]string{}); r.status != 303 {
		t.Fatalf("resumo: %d", r.status)
	}
	r3Tem(t, a.pedir("/varreduras/"+v.ID, nil).html, "Situação boa.", "resumo no relatório")
	recusar.Store(true)
	v.IA.Explicacoes = nil
	r = a.pedir("/varreduras/"+v.ID+"/ia-explicar", map[string]string{"falha": "arquivo_sensivel"})
	if r.status != 502 || !strings.Contains(r.html, "recusou analisar") {
		t.Fatalf("recusa: %d", r.status)
	}
	r3Tem(t, a.auditoria(), "ia_falhou|Loja: explicar", "falha auditada")
	r3Tem(t, a.auditoria(), "ia_usada|Loja: resumo para a diretoria", "uso auditado")

	// Revisão dentro da varredura, com o filtro: o alarme falso sai das contas antes de a varredura concluir.
	resposta.Store(`{"falhas":[{"id":"sqli_cego_bool","veredito":"falso_positivo","motivo":"A página muda sozinha."},{"id":"arquivo_sensivel","veredito":"falso_positivo","motivo":"x"}]}`)
	recusar.Store(false)
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "anthropic", "modelo": "claude-opus-5-5", "triagem": "1", "filtrar": "1"}).html, "tira do relatório os alarmes falsos", "filtro ligado")
	antes := motorVarredura
	defer func() { motorVarredura = antes }()
	var faseNaRevisao string
	motorVarredura = func(ctx context.Context, op OpcoesVarredura) (map[string]any, error) {
		return map[string]any{"paginas": 2, "achados": []banco.Achado{
			{ID: "sqli_cego_bool", URL: "GET " + op.Alvo + "?id=1", Evidencia: "tamanho mudou", Certeza: "indicio"},
			{ID: "arquivo_sensivel", URL: op.Alvo + ".env", Evidencia: "APP_KEY=x", Certeza: "confirmada"},
		}}, nil
	}
	antesDeConcluir = append(antesDeConcluir, func(_ context.Context, s *Servidor, v *banco.Varredura) { faseNaRevisao = v.Situacao })
	defer func() { antesDeConcluir = antesDeConcluir[:len(antesDeConcluir)-1] }()
	sis2 := &banco.Sistema{ID: banco.NovoID(), Nome: "Portal", URL: "http://127.0.0.1:9/portal"}
	a.s.D.Sistemas = append(a.s.D.Sistemas, sis2)
	r = a.pedir("/varreduras", map[string]string{"sistema": sis2.ID})
	if r.status != 303 {
		t.Fatalf("iniciar: %d %s", r.status, r.html)
	}
	id := strings.TrimPrefix(r.local, "/varreduras/")
	var v2 *banco.Varredura
	if !r3Esperar(func() bool {
		a.s.D.Mu.RLock()
		defer a.s.D.Mu.RUnlock()
		v2 = a.s.D.Varreduras[id]
		return v2 != nil && v2.Situacao == "concluída"
	}) {
		t.Fatal("a varredura não concluiu")
	}
	if faseNaRevisao != "rodando" {
		t.Fatalf("a revisão rodou com a varredura %q (devia ser antes de concluir)", faseNaRevisao)
	}
	o := v2.IA.Triagem["sqli_cego_bool"]
	if o == nil || !o.Descartada || v2.IA.Triagem["arquivo_sensivel"] != nil {
		t.Fatalf("filtro: %+v", v2.IA.Triagem)
	}
	rel = a.pedir("/varreduras/"+id, nil).html
	r3Tem(t, rel, "Descartada pela IA", "selo de descartada")
	r3Tem(t, rel, "descartadas pela IA como alarme falso", "seção desconsideradas")
	r3Tem(t, rel, "/ia-manter", "botão manter")
	r3Tem(t, a.pedir("/varreduras/"+id+"/imprimir", nil).html, "descartada pela IA como alarme falso (A página muda sozinha.)", "impressão")
	r3Tem(t, a.auditoria(), "ia_usada|Portal: revisão de 1 falha, 1 descartada como alarme falso", "auditoria do filtro")
	if r = a.pedir("/varreduras/"+id+"/ia-manter", map[string]string{"falha": "sqli_cego_bool"}); r.status != 303 || o.MantidaPor != "admin" {
		t.Fatalf("manter: %d %+v", r.status, o)
	}
	if strings.Contains(a.pedir("/varreduras/"+id, nil).html, "/ia-manter") {
		t.Fatal("continuou descartada depois de manter")
	}
	r3Tem(t, a.auditoria(), "ia_mantida|Portal: ", "auditoria de manter")

	// Análises: própria criada na tela, automática na varredura, botão no relatório e pergunta livre.
	r3Tem(t, a.pedir("/ia", map[string]string{"acao": "propria-nova", "titulo": "Auditoria", "instrucoes": "curta"}).html, "de 20 a 3000 letras", "própria curta")
	r3Tem(t, a.pedir("/ia", map[string]string{"acao": "propria-nova", "titulo": "Auditoria interna", "instrucoes": "Monte o checklist para a auditoria interna com responsável por item."}).html, "Análise criada: Auditoria interna", "própria criada")
	propria := a.s.D.Preferencias.IA.Proprias[0].ID
	req := map[string]string{"provedor": "anthropic", "modelo": "claude-opus-5-5", "triagem": "1", "filtrar": "1"}
	r = a.pedirMulti("/ia", req, map[string][]string{"auto": {"plano", propria, "inventada"}})
	r3Tem(t, r.html, "Inteligência artificial salva", "salvar automáticas")
	if got := strings.Join(a.s.D.Preferencias.IA.Automaticas, ","); got != "plano,"+propria || len(a.s.D.Preferencias.IA.Proprias) != 1 {
		t.Fatalf("automáticas: %q", got)
	}
	resposta.Store("Corrija primeiro o SQL.\n- Esta semana: SQL")
	v3 := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Alvo: "https://loja.empresa.com.br/", Inicio: "2026-12-02T10:00:00.000Z", Situacao: "rodando",
		Superficie: []string{"POST /login (usuario, senha)", "GET /pedido/7 (id)"},
		Achados:    []banco.Achado{{ID: "arquivo_sensivel", URL: "https://loja.empresa.com.br/.env", Evidencia: "APP_KEY=x", Certeza: "confirmada"}}}
	a.s.D.Varreduras[v3.ID] = v3
	r4RevisaoNaVarredura(context.Background(), a.s, v3)
	if v3.IA == nil || v3.IA.Analises["plano"] == nil || v3.IA.Analises[propria] == nil {
		t.Fatalf("análises automáticas: %+v", v3.IA)
	}
	b, _ = json.Marshal(pedidos.lista()[len(pedidos.lista())-1])
	if !strings.Contains(string(b), "POST /login (usuario, senha)") || !strings.Contains(string(b), "checklist para a auditoria") || strings.Contains(string(b), "loja.empresa") {
		t.Fatalf("pedido da análise: %s", b)
	}
	v3.Situacao = "concluída"
	rel = a.pedir("/varreduras/"+v3.ID, nil).html
	r3Tem(t, rel, "Análises com IA", "bloco de análises")
	r3Tem(t, rel, `id="analise-plano"`, "análise automática no relatório")
	r3Tem(t, rel, `name="analise" value="lgpd"`, "botão da análise que falta")
	r3Tem(t, rel, `/ia-pergunta`, "pergunta livre")
	resposta.Store("Riscos para dados pessoais: o .env.")
	if r = a.pedir("/varreduras/"+v3.ID+"/ia-analise", map[string]string{"analise": "lgpd"}); r.status != 303 || !strings.Contains(r.local, "#analise-lgpd") {
		t.Fatalf("análise pelo botão: %d %s", r.status, r.local)
	}
	r3Tem(t, a.pedir("/varreduras/"+v3.ID+"/ia-pergunta", map[string]string{"pergunta": "oi"}).html, "de 5 a 1000 letras", "pergunta curta")
	resposta.Store("Primeiro o arquivo .env.")
	if r = a.pedir("/varreduras/"+v3.ID+"/ia-pergunta", map[string]string{"pergunta": "O que alguém de fora usaria primeiro? Meu e-mail é ana@empresa.com.br"}); r.status != 303 || !strings.Contains(r.local, "#pergunta-1") {
		t.Fatalf("pergunta: %d %s", r.status, r.html)
	}
	b, _ = json.Marshal(pedidos.lista()[len(pedidos.lista())-1])
	if strings.Contains(string(b), "ana@empresa") {
		t.Fatal("pergunta enviada sem mascarar")
	}
	rel = a.pedir("/varreduras/"+v3.ID, nil).html
	r3Tem(t, rel, "Pergunta: O que alguém de fora usaria primeiro?", "pergunta no relatório")
	r3Tem(t, rel, "Primeiro o arquivo .env.", "resposta no relatório")
	r3Tem(t, a.pedir("/varreduras/"+v3.ID+"/imprimir", nil).html, "Riscos para dados pessoais", "análise na impressão")
	r3Tem(t, a.pedir("/ia", map[string]string{"acao": "propria-remover", "id": propria}).html, "Análise apagada", "apagar própria")
	if len(a.s.D.Preferencias.IA.Proprias) != 0 || strings.Join(a.s.D.Preferencias.IA.Automaticas, ",") != "plano" {
		t.Fatal("apagar própria não limpou as automáticas")
	}

	// Outro provedor (compatível com OpenAI): a chave salva da Anthropic não serve; o teste lista os modelos.
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "outro", "endereco": api.URL + "/v1"}).html, "informe a chave de novo", "trocou de provedor")
	r = a.pedir("/ia", map[string]string{"provedor": "outro", "endereco": api.URL + "/v1", "chave": "sk-ant-boa", "testar": "1"})
	r3Tem(t, r.html, "mostrou 2 modelos", "lista de modelos")
	r3Tem(t, r.html, `<option value="modelo-a">`, "sugestões no campo")
	r3Tem(t, r.html, "Falta o modelo", "aviso sem modelo")
	resposta.Store("ok")
	recusar.Store(false)
	r3Tem(t, a.pedir("/ia", map[string]string{"provedor": "outro", "endereco": api.URL + "/v1", "modelo": "modelo-a", "testar": "1"}).html, "A IA respondeu (modelo-a)", "teste no compatível")
	resposta.Store("Resumo vindo de outro provedor.")
	v.IA.Resumo = nil
	if r = a.pedir("/varreduras/"+v.ID+"/ia-resumo", map[string]string{}); r.status != 303 {
		t.Fatalf("resumo compatível: %d %s", r.status, r.html)
	}
	r3Tem(t, a.pedir("/varreduras/"+v.ID, nil).html, "Resumo vindo de outro provedor.", "resumo do compatível")
	r3Tem(t, a.auditoria(), "ia_usada|Loja: resumo para a diretoria (modelo-a)", "uso auditado no compatível")

	// Desligar apaga a chave; os botões somem, o que já foi escrito fica.
	r3Tem(t, a.pedir("/ia", map[string]string{"desligar": "1"}).html, "A chave foi apagada", "desligar")
	if strings.Contains(a.arquivo("preferencias.json"), `"ia"`) {
		t.Fatal("configuração da IA ficou gravada")
	}
	rel = a.pedir("/varreduras/"+v.ID, nil).html
	if strings.Contains(rel, "/ia-explicar") || !strings.Contains(rel, "Resumo vindo de outro provedor.") {
		t.Fatal("desligada: sem botões, com o texto antigo")
	}
}

// pedirMulti: POST com campos de vários valores (caixas marcadas).
func (a *r3Amb) pedirMulti(caminho string, campos map[string]string, multi map[string][]string) r3Resp {
	a.t.Helper()
	v := url.Values{"csrf": {a.csrf}}
	for k, x := range campos {
		v.Set(k, x)
	}
	for k, l := range multi {
		v[k] = l
	}
	req := httptest.NewRequest("POST", caminho, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return a.enviar(req)
}
