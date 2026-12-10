// empacotar-regras: gera o regras.tar.gz com as regras embutidas (internal/regras/padrao) para publicar
// como asset da release. Depois, assinar com a chave privada do projeto:
//
//	go run ./cmd/empacotar-regras -saida regras.tar.gz
//	go run ./cmd/assinar -chave C:\caminho\chave-privada.pem -tipo regras regras.tar.gz
//
// Publicar regras.tar.gz e regras.tar.gz.sig na release: a Sonda instalada baixa da última release uma vez por dia.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

func main() {
	saida := flag.String("saida", "regras.tar.gz", "arquivo a gerar")
	quando := flag.String("gerado", "", "data do pacote (RFC 3339; padrão: agora). Pacote só é instalado se for mais novo que o instalado")
	flag.Parse()
	gerado := time.Now().UTC()
	if *quando != "" {
		t, err := time.Parse(time.RFC3339, *quando)
		if err != nil {
			falhar(fmt.Errorf("-gerado: %w", err))
		}
		gerado = t
	}
	// Confere que as regras embutidas carregam antes de empacotar.
	if _, err := regras.Carregar(""); err != nil {
		falhar(err)
	}
	if _, err := regras.CarregarMotor("", ""); err != nil {
		falhar(err)
	}
	b, err := regras.EmpacotarPadrao(gerado)
	if err != nil {
		falhar(err)
	}
	arquivos, err := regras.ExtrairPacote(b)
	if err != nil {
		falhar(err)
	}
	if err := os.WriteFile(*saida, b, 0o644); err != nil {
		falhar(err)
	}
	nomes := make([]string, 0, len(arquivos))
	for n := range arquivos {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	fmt.Printf("gerado: %s (%d bytes, %s)\n", *saida, len(b), gerado.Format(time.RFC3339))
	for _, n := range nomes {
		fmt.Printf("  %s\n", n)
	}
	fmt.Println("agora assine: go run ./cmd/assinar -chave <chave-privada.pem> -tipo regras", *saida)
}

func falhar(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
