// Package assinatura confere o que a Sonda baixa da internet (pacotes de regras e versões novas
// do executável). Só a chave pública fica aqui; a privada nunca entra no repositório.
//
// Formato: para cada arquivo X publicado existe X.sig, com a assinatura Ed25519 em base64 de
// Prefixo(tipo) + bytes de X. O tipo separa os usos: uma assinatura de regras não vale como
// executável e vice-versa.
package assinatura

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

// Tipos de conteúdo assinado.
const (
	Regras     = "regras"
	Executavel = "executavel"
)

// chavePublica: chave Ed25519 do projeto (base64 dos 32 bytes).
const chavePublica = "wPqkoLGg0x1HhGpdRLa2tx352BMVVbcBu1xi1nrL1MY="

// Prefixo: o que vem antes dos bytes assinados.
func Prefixo(tipo string) []byte { return []byte("sonda-" + tipo + "-v1\n") }

// ErrAssinatura: o arquivo não foi assinado pela chave do projeto (ou foi alterado).
var ErrAssinatura = errors.New("assinatura inválida: o arquivo não veio do projeto ou foi alterado")

// Conferir: nil só se assinatura (texto base64 do arquivo .sig) vale para dados do tipo dado.
func Conferir(tipo string, dados []byte, assinatura string) error {
	return conferirCom(chave(), tipo, dados, assinatura)
}

func conferirCom(pub ed25519.PublicKey, tipo string, dados []byte, assinatura string) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(assinatura))
	if err != nil || len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return ErrAssinatura
	}
	if !ed25519.Verify(pub, append(Prefixo(tipo), dados...), sig) {
		return ErrAssinatura
	}
	return nil
}

// Assinar: usado só pela ferramenta cmd/assinar, na máquina de quem publica.
func Assinar(priv ed25519.PrivateKey, tipo string, dados []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, append(Prefixo(tipo), dados...)))
}

func chave() ed25519.PublicKey {
	b, _ := base64.StdEncoding.DecodeString(chavePublica)
	return b
}
