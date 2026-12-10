//go:build testechave

package main

// versaoDefeito: com -tags testechave e -ldflags "-X main.versaoDefeito=1", o servidor sai com erro ao
// subir (mas "--versao" responde). Serve para o testes/sistema.js conferir a volta automática.
var versaoDefeito string

func defeitoDeTeste() bool { return versaoDefeito == "1" }
