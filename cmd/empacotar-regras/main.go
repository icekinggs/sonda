// empacotar-regras: gera o regras.tar.gz com as regras embutidas (internal/regras/padrao) para publicar
// como asset da release. Depois, assinar com a chave privada do projeto:
//
//	go run ./cmd/empacotar-regras -saida regras.tar.gz
//	go run ./cmd/assinar -chave C:\caminho\chave-privada.pem -tipo regras regras.tar.gz
//
// Publicar regras.tar.gz e regras.tar.gz.sig na release: a Sonda instalada baixa da última release uma vez por dia.
//
// Depois de mudar qualquer arquivo de internal/regras/padrao, carimbar as regras embutidas (data e resumo em
// padrao/pacote.json; um pacote baixado só vale se for mais novo que esse carimbo):
//
//	go run ./cmd/empacotar-regras -carimbar
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

func main() {
	saida := flag.String("saida", "regras.tar.gz", "arquivo a gerar")
	quando := flag.String("gerado", "", "data do pacote (RFC 3339; padrão: agora). Pacote só é instalado se for mais novo que o instalado")
	carimbar := flag.Bool("carimbar", false, "só grava o pacote.json das regras embutidas (data e resumo do conteúdo) e sai")
	pasta := flag.String("pasta", filepath.Join("internal", "regras", "padrao"), "pasta das regras embutidas (para -carimbar)")
	flag.Parse()
	if *carimbar {
		if err := carimbarPasta(*pasta, time.Now()); err != nil {
			falhar(err)
		}
		return
	}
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
	man, carimbo := regras.ManifestoEmbutido()
	if man.Conteudo != regras.ResumoConteudo(regras.ArquivosPadrao()) {
		falhar(fmt.Errorf("as regras embutidas mudaram depois do último carimbo: rode go run ./cmd/empacotar-regras -carimbar"))
	}
	if !gerado.After(carimbo) {
		falhar(fmt.Errorf("-gerado (%s) tem de ser depois do carimbo das regras embutidas (%s)", gerado.Format(time.RFC3339), man.GeradoEm))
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

// carimbarPasta: lê os .json da pasta (do disco, não os embutidos) e grava o pacote.json se o conteúdo mudou.
func carimbarPasta(pasta string, agora time.Time) error {
	ents, err := os.ReadDir(pasta)
	if err != nil {
		return err
	}
	arquivos := map[string][]byte{}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && e.Name() != regras.ArquivoManifesto {
			if arquivos[e.Name()], err = os.ReadFile(filepath.Join(pasta, e.Name())); err != nil {
				return err
			}
		}
	}
	destino := filepath.Join(pasta, regras.ArquivoManifesto)
	var atual regras.Manifesto
	if b, err := os.ReadFile(destino); err == nil && json.Unmarshal(b, &atual) == nil && atual.Conteudo == regras.ResumoConteudo(arquivos) {
		fmt.Println("as regras não mudaram; carimbo mantido:", atual.GeradoEm)
		return nil
	}
	if err := os.WriteFile(destino, regras.Carimbo(arquivos, agora), 0o644); err != nil {
		return err
	}
	fmt.Println("carimbado:", destino, agora.UTC().Format(time.RFC3339))
	return nil
}

func falhar(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
