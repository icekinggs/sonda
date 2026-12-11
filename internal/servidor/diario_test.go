package servidor

import (
	"strings"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/telas"
)

func TestDiarioEndereco(t *testing.T) {
	for _, c := range [][2]string{
		{"https://exemplo.com.br/busca?q=teste", "https://exemplo.com.br/busca?q=teste"},
		{"https://ana:segredo@exemplo.com.br/", "https://exemplo.com.br/"},
		{"https://exemplo.com.br/x?senha=123&id=4&access_token=abc", "https://exemplo.com.br/x?senha=***&id=4&access_token=***"},
		{"https://exemplo.com.br/x?Password=1", "https://exemplo.com.br/x?Password=***"},
	} {
		if g := diarioEndereco(c[0]); g != c[1] {
			t.Errorf("%s: %s", c[0], g)
		}
	}
	if g := diarioEndereco("https://exemplo.com.br/" + strings.Repeat("a", 400)); len([]rune(g)) != diarioMaxURL+1 {
		t.Errorf("corte: %d", len([]rune(g)))
	}
}

func TestDiarioVarredura(t *testing.T) {
	d := diarioNovo("v-teste")
	defer diarioFim("v-teste")
	d.fase("Rastreando páginas (3)")
	d.fase("Rastreando páginas (9)") // mesma etapa: não repete
	for i := 0; i < diarioMax+20; i++ {
		d.pedido("GET", "https://exemplo.com.br/p?token=x", 200, 12*time.Millisecond)
	}
	d.pedido("POST", "https://exemplo.com.br/<script>", 0, time.Second)
	linhas, total := telas.DiarioDe("v-teste")
	if total != diarioMax+21 || len(linhas) != diarioMax {
		t.Fatalf("total %d, linhas %d", total, len(linhas))
	}
	etapas := 0
	for _, l := range linhas {
		if l.Fase != "" {
			etapas++
		}
		if strings.Contains(l.URL, "token=x") {
			t.Fatal("token aparece")
		}
	}
	if etapas != 0 { // a etapa saiu do começo ao passar do limite
		t.Fatalf("etapas %d", etapas)
	}
	diarioFim("v-teste")
	if l, _ := telas.DiarioDe("v-teste"); l != nil {
		t.Fatal("diário continua depois do fim")
	}
}
