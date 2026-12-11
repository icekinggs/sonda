package main

import (
	"crypto"
	"os"
	"testing"
)

// Certificados de teste (autoassinados, sem uso real) gerados no Windows com Export-PfxCertificate:
// o padrão (3DES) e com -CryptoAlgorithmOption AES256_SHA256. Senha: Senha+Teste/123==
func TestLerPfx(t *testing.T) {
	for _, arq := range []string{"testdata/windows-3des.pfx", "testdata/windows-aes256.pfx"} {
		b, err := os.ReadFile(arq)
		if err != nil {
			t.Fatal(err)
		}
		c, err := lerPfx(b, "Senha+Teste/123==")
		if err != nil {
			t.Fatalf("%s: %v", arq, err)
		}
		pub, ok := c.PrivateKey.(interface{ Public() crypto.PublicKey })
		if !ok || !pub.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(c.Leaf.PublicKey) {
			t.Fatalf("%s: a chave não é a do certificado", arq)
		}
		if _, err := lerPfx(b, "errada"); err == nil {
			t.Fatalf("%s: senha errada abriu", arq)
		}
	}
}
