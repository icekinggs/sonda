package main

import (
	"fmt"
	"os"

	"github.com/icekinggs/sonda/internal/atualizador"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/servidor"
	"github.com/icekinggs/sonda/internal/telas"
)

// Versão deste executável, preenchida no build (ferramentas/publicar-go.ps1):
//
//	go build -ldflags "-X main.versaoNumero=2.1.0 -X main.versaoCommit=<sha> -X main.versaoData=2026-12-09T12:00:00Z" ./cmd/sonda
//
// Sem elas é uma versão de desenvolvimento (a tela mostra "desenvolvimento").
var (
	versaoNumero string
	versaoCommit string
	versaoData   string
)

// antesDeTudo: "--versao" responde e sai (o atualizador usa para conferir o executável baixado antes de
// ativá-lo): número na 1ª linha, commit na 2ª, data na 3ª. Não toca na pasta de dados.
func antesDeTudo() {
	for _, a := range os.Args[1:] {
		if a == "--versao" || a == "-versao" {
			fmt.Println(versaoNumero)
			fmt.Println(versaoCommit)
			fmt.Println(versaoData)
			if atualizador.ChaveDeTesteAceita {
				fmt.Println("build de teste: aceita SONDA_CHAVE_TESTE (não publicar)")
			}
			os.Exit(0)
		}
	}
	if ehServidor() && defeitoDeTeste() {
		sair(1, "Defeito de teste: esta versão não sobe (build de teste).")
	}
}

// ligarAtualizador: passa a versão para as telas e liga o atualizador no servidor.
func ligarAtualizador(d *banco.Dados) {
	telas.Versao.Numero, telas.Versao.Commit, telas.Versao.Data = versaoNumero, versaoCommit, versaoData
	servidor.UsarAtualizador(atualizador.Novo(atualizador.Opcoes{
		Dir:   d.Dir,
		Cofre: d.Cofre,
		Atual: atualizador.Versao{Numero: versaoNumero, Commit: versaoCommit, Data: versaoData},
		Auditar: func(acao, detalhe string) {
			d.Auditar("atualizador", acao, detalhe, "")
		},
	}))
}
