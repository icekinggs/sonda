package banco

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Dados gerados pela versão em JavaScript (testes/gerar-dados-js.mjs): a versão em Go precisa ler tudo igual.

type referencia struct {
	Senha, Cifrado, Claro, Base32, Recuperacao, App string
	Totp                                            [][3]any
	Conferencia                                     struct{ Ok bool }
}

func lerReferencia(t *testing.T) referencia {
	var r referencia
	b, err := os.ReadFile("testdata/js/js.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// copia testdata/js/dados para uma pasta temporária (os testes gravam nela).
func copiaDados(t *testing.T) string {
	dir := t.TempDir()
	ents, _ := os.ReadDir("testdata/js/dados")
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join("testdata/js/dados", e.Name()))
		os.WriteFile(filepath.Join(dir, e.Name()), b, 0o600)
	}
	return dir
}

func TestSenhaDoJavaScript(t *testing.T) {
	r := lerReferencia(t)
	var us []Senha
	if err := LerJSON("testdata/js/dados/usuarios.json", &us); err != nil {
		t.Fatal(err)
	}
	if !ConfereSenha(r.Senha, us[0].Sal, us[0].Hash) {
		t.Fatal("não confere a senha gravada pelo JavaScript")
	}
	if ConfereSenha(r.Senha+"x", us[0].Sal, us[0].Hash) || ConfereSenha(r.Senha, "", "") {
		t.Fatal("aceitou senha errada ou usuário inexistente")
	}
	n := HashSenha("outra")
	if !ConfereSenha("outra", n.Sal, n.Hash) {
		t.Fatal("senha nova não confere")
	}
}

func TestCifraDoJavaScript(t *testing.T) {
	r := lerReferencia(t)
	c, err := AbrirCofre(copiaDados(t))
	if err != nil {
		t.Fatal(err)
	}
	claro, err := c.Decifrar(r.Cifrado)
	if err != nil || claro != r.Claro {
		t.Fatalf("decifrar: %q %v", claro, err)
	}
	if d, _ := c.Decifrar(c.Cifrar("ida e volta ç")); d != "ida e volta ç" {
		t.Fatal("ida e volta")
	}
	if _, err := c.Decifrar(strings.Replace(r.Cifrado, "A", "B", 1)); err == nil {
		t.Fatal("aceitou dado alterado")
	}
}

func TestAuditoriaDoJavaScript(t *testing.T) {
	dir := copiaDados(t)
	c, _ := AbrirCofre(dir)
	a, err := AbrirAuditoria(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	if cf := a.Conferir(); !cf.OK || cf.Total != 9 {
		t.Fatalf("a corrente gravada pelo JavaScript não confere: %+v", cf)
	}
	// Continua a corrente com textos difíceis: o JavaScript confere depois (testes/gerar-dados-js.mjs não; ver TestMain abaixo).
	for _, d := range []string{"go <b> & \"x\"", "linha\nnova  ", "ção 🔒", "\u0007"} {
		if err := a.Auditar("go", "teste", d, "::1"); err != nil {
			t.Fatal(err)
		}
	}
	if cf := a.Conferir(); !cf.OK || cf.Total != 13 {
		t.Fatalf("depois de gravar pelo Go: %+v", cf)
	}
	if regs := a.Ler(3); len(regs) != 3 || regs[0].Detalhe != "\u0007" {
		t.Fatalf("ler: %+v", regs)
	}
	// Alterar uma linha quebra a corrente.
	b, _ := os.ReadFile(filepath.Join(dir, "auditoria.jsonl"))
	os.WriteFile(filepath.Join(dir, "auditoria.jsonl"), []byte(strings.Replace(string(b), "acentuação", "acentuacao", 1)), 0o644)
	if cf := a.Conferir(); cf.OK || !strings.Contains(cf.Problema, "nº 3 foi alterado") {
		t.Fatalf("não percebeu a alteração: %+v", cf)
	}
	if out := os.Getenv("SONDA_COMPAT_SAIDA"); out != "" { // para o JavaScript conferir o que o Go gravou
		os.WriteFile(filepath.Join(out, "auditoria.jsonl"), b, 0o644)
		s, _ := os.ReadFile(filepath.Join(dir, "auditoria-selo.json"))
		os.WriteFile(filepath.Join(out, "auditoria-selo.json"), s, 0o600)
		k, _ := os.ReadFile(filepath.Join(dir, "chave.bin"))
		os.WriteFile(filepath.Join(out, "chave.bin"), k, 0o600)
		bk, _ := GerarBackup(dir, "senha-do-go-12345", "Empresa", nil)
		os.WriteFile(filepath.Join(out, "go.sonda-backup"), bk, 0o600)
		os.WriteFile(filepath.Join(out, "go-cifrado.txt"), []byte(c.Cifrar("feito no go ç")), 0o600)
	}
}

func TestDuasEtapas(t *testing.T) {
	r := lerReferencia(t)
	for _, v := range r.Totp {
		if got := CodigoEm(v[0].(string), int64(v[1].(float64))); got != v[2] {
			t.Fatalf("TOTP %v: %s", v, got)
		}
	}
	if Base32([]byte("Sonda 2FA!")) != r.Base32 || HashRecuperacao("abcd-1o8z") != r.Recuperacao {
		t.Fatal("base32 ou código de recuperação diferente")
	}
	if got := EnderecoApp("ABC", "ana souza@empresa (teste)", "Sonda Empresa"); got != r.App {
		t.Fatalf("endereço do app:\n%s\n%s", got, r.App)
	}
	seg := NovoSegredo()
	agora := time.Now()
	p := ConferirCodigo(seg, CodigoAgora(seg, agora), 0, agora)
	if p == 0 || ConferirCodigo(seg, CodigoAgora(seg, agora), p, agora) != 0 {
		t.Fatal("código de agora deve valer uma vez só")
	}
	cods, hs := NovosCodigosRecuperacao(8)
	resto, ok := UsarRecuperacao(hs, strings.ToLower(cods[2]))
	if !ok || len(resto) != 7 {
		t.Fatal("código de recuperação")
	}
	if _, ok := UsarRecuperacao(resto, cods[2]); ok {
		t.Fatal("código de recuperação usado duas vezes")
	}
}

func TestBackupDoJavaScript(t *testing.T) {
	b, _ := os.ReadFile("testdata/js/js.sonda-backup")
	if _, err := AbrirBackup(b, "senha errada 123"); err == nil || !strings.Contains(err.Error(), "Senha do backup incorreta") {
		t.Fatalf("senha errada: %v", err)
	}
	ab, err := AbrirBackup(b, "senha-do-backup-123")
	if err != nil {
		t.Fatal(err)
	}
	if ab.Usuarios != 1 || ab.Cab["geradoPor"] != "teste" || len(ab.Arquivos) != 4 {
		t.Fatalf("conteúdo: %+v %d", ab.Cab, len(ab.Arquivos))
	}
	// Ida e volta pelo Go, com restauração.
	dir := copiaDados(t)
	meu, err := GerarBackup(dir, "outra-senha-longa", "Empresa", nil)
	if err != nil {
		t.Fatal(err)
	}
	ab2, err := AbrirBackup(meu, "outra-senha-longa")
	if err != nil {
		t.Fatal(err)
	}
	destino := t.TempDir()
	os.WriteFile(filepath.Join(destino, "usuarios.json"), []byte("[]"), 0o644)
	if err := PrepararRestauracao(destino, ab2, nil); err != nil {
		t.Fatal(err)
	}
	if err := AplicarRestauracao(destino); err != nil {
		t.Fatal(err)
	}
	u, _ := os.ReadFile(filepath.Join(destino, "usuarios.json"))
	if !strings.Contains(string(u), "admin") || !existe(filepath.Join(destino, "restaurado.json")) {
		t.Fatal("restauração não trocou os dados")
	}
	if _, err := GerarBackup(dir, "curta", "", nil); err == nil {
		t.Fatal("aceitou senha curta")
	}
}
