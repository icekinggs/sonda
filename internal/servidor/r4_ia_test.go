package servidor

import (
	"encoding/json"
	"net/http"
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
	r3Tem(t, a.pedir("/ia", map[string]string{"modelo": "gpt-qualquer", "chave": "sk-ant-boa"}).html, "Escolha um dos modelos", "modelo fora da lista")
	r3Tem(t, a.pedir("/ia", map[string]string{"modelo": "claude-opus-5-5"}).html, "Informe a chave", "sem chave")
	r := a.pedir("/ia", map[string]string{"modelo": "claude-opus-5-5", "chave": "sk-ant-errada", "testar": "1"})
	if r.status != 502 || !strings.Contains(r.html, "chave da API foi recusada") {
		t.Fatalf("chave errada: %d", r.status)
	}
	r3Tem(t, a.pedir("/ia", map[string]string{"modelo": "claude-opus-5-5", "chave": "sk-ant-boa", "triagem": "1", "testar": "1"}).html, "A Anthropic respondeu", "teste ok")
	if strings.Contains(a.arquivo("preferencias.json"), "sk-ant-boa") {
		t.Fatal("chave gravada aberta")
	}
	r3Tem(t, a.pedir("/ia", nil).html, "segunda opinião automática ligada", "situação")
	r3Tem(t, a.auditoria(), "ia_configurada|Ligada com claude-opus-5-5; segunda opinião automática; chave nova", "auditoria")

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
	r4TriagemDoFim(a.s, v)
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

	// Desligar apaga a chave; os botões somem, o que já foi escrito fica.
	r3Tem(t, a.pedir("/ia", map[string]string{"desligar": "1"}).html, "A chave foi apagada", "desligar")
	if strings.Contains(a.arquivo("preferencias.json"), `"ia"`) {
		t.Fatal("configuração da IA ficou gravada")
	}
	rel = a.pedir("/varreduras/"+v.ID, nil).html
	if strings.Contains(rel, "/ia-explicar") || !strings.Contains(rel, "Situação boa.") {
		t.Fatal("desligada: sem botões, com o texto antigo")
	}
}
