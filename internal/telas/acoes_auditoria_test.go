package telas

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestAcoesAuditoriaComRotulo: toda ação gravada com Auditar(...) em internal/ tem texto na tela de auditoria e
// está em algum grupo do filtro.
func TestAcoesAuditoriaComRotulo(t *testing.T) {
	re := regexp.MustCompile(`(?:Auditar\([^,()]*(?:\([^()]*\))?[^,()]*,|auditar\()\s*"([a-z_]+)"`)
	noGrupo := map[string]bool{}
	for _, g := range gruposAuditoria {
		for _, a := range g.Acoes {
			noGrupo[a] = true
		}
	}
	vistas := 0
	filepath.WalkDir("..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			vistas++
			if acoes[m[1]] == "" {
				t.Errorf("%s: ação %q sem texto em acoes (base.go)", p, m[1])
			}
			if !noGrupo[m[1]] {
				t.Errorf("%s: ação %q fora dos grupos do filtro (base.go)", p, m[1])
			}
		}
		return nil
	})
	if vistas < 30 {
		t.Fatal("achou poucas chamadas de Auditar: a expressão do teste quebrou?", vistas)
	}
	for _, a := range risco {
		if acoes[a] == "" {
			t.Errorf("risco: %q sem texto", a)
		}
	}
}
