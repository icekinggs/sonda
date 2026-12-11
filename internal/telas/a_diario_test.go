package telas

import (
	"strings"
	"testing"
	"time"
)

func TestDiarioHTML(t *testing.T) {
	antes := DiarioDe
	defer func() { DiarioDe = antes }()
	DiarioDe = nil
	if diarioHTML("x") != "" {
		t.Fatal("sem diário deve ficar vazio")
	}
	agora := time.Now()
	DiarioDe = func(id string) ([]LinhaDiario, int) {
		return []LinhaDiario{{Em: agora, Fase: "Rastreando páginas"}, {Em: agora, Metodo: "GET", URL: `https://exemplo.com.br/?q=<script>`, Status: 404, Ms: 15}}, 1
	}
	h := diarioHTML("x")
	for _, s := range []string{"O que está fazendo agora", "1 requisição até agora", "Rastreando páginas", "diario-status--aviso", "15 ms"} {
		if !strings.Contains(h, s) {
			t.Errorf("falta %q", s)
		}
	}
	if strings.Contains(h, "<script>") {
		t.Fatal("endereço sem escapar")
	}
	if strings.Index(h, "15 ms") > strings.Index(h, "Rastreando") {
		t.Fatal("a mais recente deve vir primeiro")
	}
}
