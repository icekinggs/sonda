//go:build !testechave

package atualizador

import "github.com/icekinggs/sonda/internal/assinatura"

// ChaveDeTesteAceita: só o build de teste (-tags testechave) aceita trocar a chave pública.
const ChaveDeTesteAceita = false

// conferirExecutavel: no build normal, só a chave do projeto (embutida em internal/assinatura) vale.
// SONDA_CHAVE_TESTE é ignorada. Variável para os testes do pacote trocarem.
var conferirExecutavel = func(dados []byte, sig string) error {
	return assinatura.Conferir(assinatura.Executavel, dados, sig)
}
