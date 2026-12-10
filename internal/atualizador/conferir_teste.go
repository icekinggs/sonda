//go:build testechave

package atualizador

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"strings"

	"github.com/icekinggs/sonda/internal/assinatura"
)

// ChaveDeTesteAceita: este executável foi compilado com -tags testechave e aceita SONDA_CHAVE_TESTE.
// NUNCA publique um executável compilado assim: quem controlar o ambiente dele instala o que quiser.
const ChaveDeTesteAceita = true

// conferirExecutavel: com SONDA_CHAVE_TESTE (base64 dos 32 bytes da chave pública Ed25519) definida,
// vale a chave de teste no lugar da do projeto. Usado pelo testes/sistema.js no modo Go.
var conferirExecutavel = func(dados []byte, sig string) error {
	k := os.Getenv("SONDA_CHAVE_TESTE")
	if k == "" {
		return assinatura.Conferir(assinatura.Executavel, dados, sig)
	}
	pub, err := base64.StdEncoding.DecodeString(k)
	s, err2 := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(s) != ed25519.SignatureSize {
		return assinatura.ErrAssinatura
	}
	if !ed25519.Verify(pub, append(assinatura.Prefixo(assinatura.Executavel), dados...), s) {
		return assinatura.ErrAssinatura
	}
	return nil
}
