package regras

import "testing"

func TestRegrasEmbutidas(t *testing.T) {
	c := Atual()
	if len(c.Catalogo) < 50 || c.OrdemFalhas[0] != "sqli" || c.InfoDe("sqli").Sev != "crítica" {
		t.Fatalf("catálogo: %d %v", len(c.Catalogo), c.OrdemFalhas[:3])
	}
	if c.OrdemPerfis[0] != "padrao" || c.Perfis["rapida"].Max != 20 || *c.Perfis["rapida"].Nuclei {
		t.Fatal("perfis")
	}
	if n := c.NormasDe("componente:php", nil); n == nil || n.Owasp != "A06" {
		t.Fatal("componente entra no OWASP A06")
	}
	if n := c.NormasDe("nuclei:x", []string{"cve", "rce"}); n == nil || n.Owasp != "A03" {
		t.Fatalf("nuclei pela etiqueta: %+v", n)
	}
	cves, cwes := c.ReferenciasDe("componente:jquery", nil, nil, []string{"Visto em: x\nCVE-2019-11358 (média): poluição de protótipo"})
	if len(cves) != 1 || cves[0].Resumo == "" || len(cwes) != 1 || cwes[0] != 1395 {
		t.Fatalf("referências: %+v %v", cves, cwes)
	}
	if _, cw := c.ReferenciasDe("xss_refletido", nil, nil, nil); len(cw) != 1 || cw[0] != 79 {
		t.Fatal("CWE da falha comum")
	}
}
