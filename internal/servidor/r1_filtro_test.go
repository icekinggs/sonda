package servidor

import (
	"net/http/httptest"
	"testing"

	"github.com/icekinggs/sonda/internal/telas"
)

func TestR1Filtro(t *testing.T) {
	casos := map[string]telas.FiltroRelatorio{
		"/varreduras/x": {},
		"/varreduras/x?gravidade=alta&certeza=indicio&novas=1": {Gravidade: "alta", Certeza: "indicio", Novas: true},
		"/varreduras/x?gravidade=%3Cscript%3E&certeza=talvez":  {},
		"/varreduras/x?novas=sim":                              {},
	}
	for u, quer := range casos {
		if got := r1Filtro(httptest.NewRequest("GET", u, nil)); got != quer {
			t.Errorf("%s: %+v, esperava %+v", u, got, quer)
		}
	}
	if r1Filtro(nil) != (telas.FiltroRelatorio{}) {
		t.Error("sem requisição: sem filtro")
	}
}
