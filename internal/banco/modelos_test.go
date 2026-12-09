package banco

import (
	"encoding/json"
	"strings"
	"testing"
)

// Campo que esta versão não conhece precisa voltar igual ao gravar.
func TestRestoVoltaAoGravar(t *testing.T) {
	ent := `{"id":"s1","nome":"Portal","url":"https://x","obs":"","responsavel":null,"inseguro":false,"login":{"url":"https://x/l","usuario":"u","senha":"c","campoNovo":[1,2]},"login2":null,"agenda":null,"bloqueio":null,"manutencao":null,"openapi":null,"navegador":true,"futuro":{"a":"<b>&"}}`
	var s Sistema
	if err := json.Unmarshal([]byte(ent), &s); err != nil {
		t.Fatal(err)
	}
	if s.Login == nil || s.Login.Usuario != "u" || !s.Navegador || len(s.Resto) != 1 {
		t.Fatalf("leitura: %+v", s)
	}
	b, err := JSONCompacto(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, trecho := range []string{`"futuro":{"a":"<b>&"}`, `"campoNovo":[1,2]`, `"login2":null`, `"openapi":null`} {
		if !strings.Contains(string(b), trecho) {
			t.Fatalf("faltou %s em %s", trecho, b)
		}
	}
	var v Varredura
	json.Unmarshal([]byte(`{"id":"v","achados":[{"id":"sqli","url":"u","evidencia":"e","info":{"sev":"alta","titulo":"t","risco":"r","correcao":"c","x":1}}],"situacao":"concluída"}`), &v)
	if v.Achados[0].Info.Resto == nil {
		t.Fatal("resto dentro de lista")
	}
}
