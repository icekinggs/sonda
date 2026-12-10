//go:build !testechave

package main

// defeitoDeTeste: só o build de teste tem como simular uma versão que não sobe.
func defeitoDeTeste() bool { return false }
