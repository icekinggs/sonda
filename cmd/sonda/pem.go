package main

import (
	"crypto/tls"
	"errors"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// lerPfx: certificado e chave de um .pfx/.p12 com senha, com a cadeia (intermediários) junto.
// Aceita o formato antigo (3DES/RC2, o do Export-PfxCertificate padrão) e o novo (AES-256 com PBKDF2,
// o padrão do OpenSSL 3 e do Windows com AES256_SHA256): o Node lia os dois.
func lerPfx(b []byte, senha string) (tls.Certificate, error) {
	chave, cert, cadeia, err := pkcs12.DecodeChain(b, senha)
	if err != nil {
		return tls.Certificate{}, err
	}
	if cert == nil || chave == nil {
		return tls.Certificate{}, errors.New("o .pfx não tem certificado e chave")
	}
	c := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: chave, Leaf: cert}
	for _, x := range cadeia {
		c.Certificate = append(c.Certificate, x.Raw)
	}
	return c, nil
}
