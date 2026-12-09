package servidor

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTextos(t *testing.T) {
	casos := map[string]string{ // entrada → esperado (como o JavaScript fazia)
		"https://Exemplo.com.br/portal/?x=1#a": "https://exemplo.com.br/portal",
		" http://h:80/ ":                       "http://h",
		"https://h:8443/a//":                   "https://h:8443/a",
		"https://h":                            "https://h",
	}
	for ent, quer := range casos {
		if got, ok := urlSistema(ent); !ok || got != quer {
			t.Errorf("urlSistema(%q) = %q, quer %q", ent, got, quer)
		}
	}
	for _, ruim := range []string{"ftp://h", "https://u:s@h", "javascript:alert(1)", "h.com"} {
		if _, ok := urlSistema(ruim); ok {
			t.Errorf("aceitou %q", ruim)
		}
	}
	if !dentroDoSistema("https://h/portal/x", "https://h/portal") || dentroDoSistema("https://h/portalx", "https://h/portal") || dentroDoSistema("https://outro/portal", "https://h/portal") {
		t.Error("dentroDoSistema")
	}
	if segredoTotp("otpauth://totp/x?secret=jbsw y3dp ehpk 3pxp&issuer=a") != "JBSWY3DPEHPK3PXP" || segredoTotp("curto") != "" {
		t.Error("segredoTotp")
	}
	if umaLinha("  a\n\tb\x00c  ", 100) != "a b c" || umaLinha("🔒🔒🔒", 3) != "🔒" {
		t.Errorf("umaLinha: %q", umaLinha("🔒🔒🔒", 3))
	}
}

func TestMultipart(t *testing.T) {
	corpo := "--XYZ\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\nabc\r\n--XYZ\r\nContent-Disposition: form-data; name=\"arquivo\"; filename=\"b.sonda-backup\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01binário\r\n--XYZ--\r\n"
	req := httptest.NewRequest("POST", "/", strings.NewReader(corpo))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=XYZ")
	f, err := lerForm(req, 1<<20)
	if err != nil || f.Get("csrf") != "abc" || string(f.Arquivos["arquivo"]) != "\x00\x01binário" {
		t.Fatalf("multipart: %v %+v", err, f)
	}
	req = httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 70000)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := lerForm(req, 0); err != errGrande {
		t.Fatal("aceitou formulário grande")
	}
}

func TestTentativasESessoes(t *testing.T) {
	tt := novasTentativas()
	for i := 0; i < 8; i++ {
		tt.Errou("ip:1", "u:ana")
	}
	if !tt.Bloqueado("u:ana") || tt.Bloqueado("u:bia") {
		t.Fatal("bloqueio")
	}
	dir := t.TempDir()
	s := abrirSessoes(dir, false)
	tok := s.Nova("u1")
	s2 := abrirSessoes(dir, false) // como depois de reiniciar
	if _, x, ok := s2.Pegar(tok); !ok || x.UsuarioID != "u1" || x.Expira < time.Now().UnixMilli() {
		t.Fatal("sessão não sobreviveu ao reinício")
	}
	if _, _, ok := abrirSessoes(dir, true).Pegar(tok); ok {
		t.Fatal("depois de restaurar backup, todo mundo entra de novo")
	}
	if ipDe(httptest.NewRequest("GET", "/", nil)) == "" {
		t.Fatal("ip")
	}
}
