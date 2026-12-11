package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestServidorFixo(t *testing.T) {
	d := t.TempDir()
	if pastaServidorFixo([]string{"--dados", "x"}) != "" {
		t.Fatal("sem a opção não há pasta fixa")
	}
	pasta := filepath.Join(d, "servidor")
	if pastaServidorFixo([]string{"--dados", "x", argServidorEm, pasta}) != pasta {
		t.Fatal("lê a pasta da opção")
	}
	v1 := filepath.Join(d, "v1")
	os.WriteFile(v1, []byte("versão 1"), 0o755)
	p, err := copiarServidor(v1, pasta)
	if err != nil || filepath.Dir(p) != pasta {
		t.Fatalf("copiar: %q %v", p, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "versão 1" {
		t.Fatal("cópia diferente")
	}
	antes, _ := os.Stat(p)
	time.Sleep(20 * time.Millisecond)
	if p2, err := copiarServidor(v1, pasta); err != nil || p2 != p {
		t.Fatal("de novo")
	}
	if depois, _ := os.Stat(p); !depois.ModTime().Equal(antes.ModTime()) {
		t.Fatal("cópia igual não deve ser regravada")
	}
	v2 := filepath.Join(d, "v2")
	os.WriteFile(v2, []byte("versão 2, maior"), 0o755)
	if _, err := copiarServidor(v2, pasta); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "versão 2, maior" {
		t.Fatal("não trocou pela versão nova")
	}
	if l, _ := os.ReadDir(pasta); len(l) != 1 {
		t.Fatalf("sobrou arquivo temporário: %v", l)
	}
	// Cópia que não dá certo: roda a versão direto.
	if executavelDoServidor(filepath.Join(d, "nao-existe"), []string{argServidorEm, pasta}) != filepath.Join(d, "nao-existe") {
		t.Fatal("se a cópia falha, roda direto")
	}
	if executavelDoServidor(v2, nil) != v2 {
		t.Fatal("sem a opção, roda direto")
	}
}

func TestAmbienteNuclei(t *testing.T) {
	d := t.TempDir()
	t.Setenv("NUCLEI_BIN", "")
	os.Unsetenv("NUCLEI_BIN")
	exe := filepath.Join(d, "sonda.exe")
	if ambienteNuclei(exe) != nil {
		t.Fatal("sem bin/nuclei não passa nada")
	}
	nome := "nuclei"
	if runtime.GOOS == "windows" {
		nome += ".exe"
	}
	os.MkdirAll(filepath.Join(d, "bin"), 0o755)
	os.WriteFile(filepath.Join(d, "bin", nome), []byte("x"), 0o755)
	if a := ambienteNuclei(exe); len(a) != 1 || !strings.HasSuffix(a[0], filepath.Join("bin", nome)) || !strings.HasPrefix(a[0], "NUCLEI_BIN=") {
		t.Fatalf("passa o Nuclei instalado: %v", a)
	}
	t.Setenv("NUCLEI_BIN", "/outro/nuclei")
	if ambienteNuclei(exe) != nil {
		t.Fatal("variável já definida manda")
	}
}
