// assinar: gera X.sig para cada arquivo, com a chave privada do projeto (fora do repositório).
//
//	go run ./cmd/assinar -chave C:\caminho\chave-privada.pem -tipo regras arquivo...
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	"github.com/icekinggs/sonda/internal/assinatura"
)

func main() {
	arqChave := flag.String("chave", "", "chave privada Ed25519 (PEM PKCS#8)")
	tipo := flag.String("tipo", "", "regras ou executavel")
	flag.Parse()
	if *arqChave == "" || (*tipo != assinatura.Regras && *tipo != assinatura.Executavel) || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "uso: assinar -chave chave-privada.pem -tipo regras|executavel arquivo...")
		os.Exit(2)
	}
	b, err := os.ReadFile(*arqChave)
	if err != nil {
		falhar(err)
	}
	bl, _ := pem.Decode(b)
	if bl == nil {
		falhar(fmt.Errorf("chave não está em PEM"))
	}
	k, err := x509.ParsePKCS8PrivateKey(bl.Bytes)
	if err != nil {
		falhar(err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		falhar(fmt.Errorf("a chave não é Ed25519"))
	}
	for _, a := range flag.Args() {
		dados, err := os.ReadFile(a)
		if err != nil {
			falhar(err)
		}
		sig := assinatura.Assinar(priv, *tipo, dados)
		if err := assinatura.Conferir(*tipo, dados, sig); err != nil {
			falhar(fmt.Errorf("a chave não é a do projeto: %w", err))
		}
		if err := os.WriteFile(a+".sig", []byte(sig+"\n"), 0o644); err != nil {
			falhar(err)
		}
		fmt.Println("assinado:", a+".sig")
	}
}

func falhar(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
