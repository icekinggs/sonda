package regras

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/assinatura"
)

// m1ChaveTeste: troca a chave do projeto por uma de teste enquanto o teste roda.
func m1ChaveTeste(t *testing.T) ed25519.PrivateKey {
	pub, priv, _ := ed25519.GenerateKey(nil)
	antes := conferirAssinatura
	conferirAssinatura = func(tipo string, dados []byte, sig string) error {
		s, err := base64.StdEncoding.DecodeString(sig)
		if err != nil || !ed25519.Verify(pub, append(assinatura.Prefixo(tipo), dados...), s) {
			return assinatura.ErrAssinatura
		}
		return nil
	}
	t.Cleanup(func() { conferirAssinatura = antes })
	return priv
}

func m1Tar(t *testing.T, arquivos [][2]string, tipo byte) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, a := range arquivos {
		h := &tar.Header{Name: a[0], Mode: 0o644, Size: int64(len(a[1])), Typeflag: tipo}
		if tipo == tar.TypeSymlink {
			h.Size, h.Linkname = 0, "/etc/passwd"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if tipo != tar.TypeSymlink {
			tw.Write([]byte(a[1]))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestM1Pacote(t *testing.T) {
	priv := m1ChaveTeste(t)
	assinar := func(b []byte) string { return assinatura.Assinar(priv, assinatura.Regras, b) }
	dados := t.TempDir()
	pasta := filepath.Join(dados, "regras")
	os.MkdirAll(filepath.Join(pasta, "proprias"), 0o755)
	os.WriteFile(filepath.Join(pasta, "proprias", "minhas.json"), []byte(`{"jwtSegredos": ["da-empresa"]}`), 0o644)

	t1 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	tgz, err := EmpacotarPadrao(t1)
	if err != nil {
		t.Fatal(err)
	}
	if b2, _ := EmpacotarPadrao(t1); !bytes.Equal(tgz, b2) {
		t.Fatal("o mesmo conteúdo tem de gerar os mesmos bytes")
	}
	// Assinatura errada: recusa e não grava nada.
	if _, err := InstalarPacote(pasta, tgz, assinar(append([]byte{}, tgz[:len(tgz)-1]...))); !errors.Is(err, assinatura.ErrAssinatura) {
		t.Fatal("assinatura de outro conteúdo deveria ser recusada:", err)
	}
	if _, err := InstalarPacote(pasta, tgz, "lixo"); !errors.Is(err, assinatura.ErrAssinatura) {
		t.Fatal("assinatura lixo:", err)
	}
	if _, err := os.Stat(filepath.Join(pasta, "motor.json")); err == nil {
		t.Fatal("gravou com assinatura inválida")
	}
	i, err := InstalarPacote(pasta, tgz, assinar(tgz))
	if err != nil {
		t.Fatal(err)
	}
	if i.GeradoEm != "2026-12-09T10:00:00Z" || i.AvisoProprias != nil || len(i.Motor.JWTSegredos) != 11 || i.Conjunto.Catalogo["sqli"].Titulo == "" {
		t.Fatal("instalação", i.GeradoEm, i.AvisoProprias)
	}
	if b, _ := os.ReadFile(filepath.Join(pasta, "proprias", "minhas.json")); len(b) == 0 {
		t.Fatal("as regras próprias não podem ser apagadas")
	}
	// O mesmo pacote (ou um mais antigo, mesmo assinado) não volta.
	if _, err := InstalarPacote(pasta, tgz, assinar(tgz)); !errors.Is(err, ErrPacoteAntigo) {
		t.Fatal("mesmo pacote:", err)
	}
	velho, _ := EmpacotarPadrao(t1.Add(-time.Hour))
	if _, err := InstalarPacote(pasta, velho, assinar(velho)); !errors.Is(err, ErrPacoteAntigo) {
		t.Fatal("pacote antigo:", err)
	}
	// Pacote novo com o motor mudado e sem um arquivo: o que falta volta ao embutido.
	t2 := t1.Add(time.Hour)
	man := `{"versao":1,"geradoEm":"` + t2.Format(time.RFC3339) + `"}`
	novo := m1Tar(t, [][2]string{{"./pacote.json", man}, {"motor.json", `{"ua":"Novo/2"}`}, {"LEIAME.txt", "ignorado"}}, tar.TypeReg)
	i, err = InstalarPacote(pasta, novo, assinar(novo))
	if err != nil {
		t.Fatal(err)
	}
	if i.Motor.UA != "Novo/2" || len(i.Motor.Arquivos) != 45 {
		t.Fatal("pacote parcial")
	}
	if _, err := os.Stat(filepath.Join(pasta, "falhas.json")); err == nil {
		t.Fatal("arquivo que o pacote novo não traz deveria sair")
	}
	if _, err := os.Stat(filepath.Join(pasta, "LEIAME.txt")); err == nil {
		t.Fatal("arquivo desconhecido não pode ser extraído")
	}
	// Pacotes maliciosos ou quebrados.
	t3 := `{"versao":1,"geradoEm":"` + t2.Add(time.Hour).Format(time.RFC3339) + `"}`
	for nome, ruim := range map[string][]byte{
		"caminho com ..":        m1Tar(t, [][2]string{{"pacote.json", t3}, {"../motor.json", `{}`}}, tar.TypeReg),
		"caminho absoluto":      m1Tar(t, [][2]string{{"pacote.json", t3}, {"/etc/motor.json", `{}`}}, tar.TypeReg),
		"barra invertida":       m1Tar(t, [][2]string{{"pacote.json", t3}, {`x\motor.json`, `{}`}}, tar.TypeReg),
		"link":                  m1Tar(t, [][2]string{{"motor.json", ""}}, tar.TypeSymlink),
		"sem manifesto":         m1Tar(t, [][2]string{{"motor.json", `{}`}}, tar.TypeReg),
		"não é JSON":            m1Tar(t, [][2]string{{"pacote.json", t3}, {"motor.json", `{`}}, tar.TypeReg),
		"regra que não carrega": m1Tar(t, [][2]string{{"pacote.json", t3}, {"motor.json", `{"expressoes":{"sair":"(("}}`}}, tar.TypeReg),
		"repetido":              m1Tar(t, [][2]string{{"pacote.json", t3}, {"motor.json", `{}`}, {"./motor.json", `{}`}}, tar.TypeReg),
		"grande demais":         m1Tar(t, [][2]string{{"pacote.json", t3}, {"motor.json", `"` + string(bytes.Repeat([]byte("a"), int(Motor().Pacote.MaxArquivo))) + `"`}}, tar.TypeReg),
		"não é tar.gz":          []byte("oi"),
	} {
		if _, err := InstalarPacote(pasta, ruim, assinar(ruim)); !errors.Is(err, ErrPacoteInvalido) {
			t.Fatalf("%s: deveria ser inválido, deu %v", nome, err)
		}
	}
	if c, m, aviso, err := CarregarPasta(pasta); err != nil || aviso != nil || m.UA != "Novo/2" || c == nil {
		t.Fatal("carregar a pasta depois das recusas", err, aviso)
	}
	// Regra própria quebrada: o motor sobe sem as próprias e avisa.
	os.WriteFile(filepath.Join(pasta, "proprias", "quebrada.json"), []byte(`{"x": 1}`), 0o644)
	if _, m, aviso, err := CarregarPasta(pasta); err != nil || aviso == nil || len(m.JWTSegredos) != 10 {
		t.Fatal("própria quebrada", err, aviso)
	}
	if _, m, _, err := CarregarPasta(filepath.Join(dados, "nao-existe")); err != nil || m.UA != Motor().UA {
		t.Fatal("sem pasta: embutidas")
	}
}
