// Package dominio: endereço e certificado da própria Sonda (o dominio.js). Aponta um nome (DNS) para o IP
// desta máquina e gera o certificado HTTPS, próprio (autoassinado) ou gratuito (Let's Encrypt, validado pelo DNS):
// chave e certificado, cliente ACME, atualização dinâmica de DNS (RFC 2136, com TSIG) e API da Cloudflare.
package dominio

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// NovaChave: chave EC P-256.
func NovaChave() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// ChavePem: a chave em PKCS#8 PEM ("PRIVATE KEY"), como o export do Node.
func ChavePem(k *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// LerChave: chave EC em PEM (PKCS#8 ou SEC1).
func LerChave(texto string) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(texto))
	if b == nil {
		return nil, errors.New("chave inválida")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		if ec, ok := k.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, errors.New("a chave não é EC")
	}
	return x509.ParseECPrivateKey(b.Bytes)
}

func ehIPv4(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Is4() }

// Autoassinado: o certificado "próprio". O navegador avisa, mas a conexão é cifrada.
// dias = 0 usa o prazo das regras (825). Devolve o certificado e a chave em PEM.
func Autoassinado(nomes []string, dias int) (cert, chave string, err error) {
	if len(nomes) == 0 {
		return "", "", errors.New("sem nomes para o certificado")
	}
	if dias <= 0 {
		dias = regras.RegrasDominio().DiasCertificado
	}
	k := NovaChave()
	serial := make([]byte, 16)
	rand.Read(serial)
	serial[0] = (serial[0] & 0x7f) | 0x40
	agora := time.Now().Add(-time.Hour)
	t := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: nomes[0]},
		NotBefore:    agora,
		NotAfter:     agora.Add(time.Duration(dias) * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range nomes {
		if ehIPv4(n) {
			t.IPAddresses = append(t.IPAddresses, net.ParseIP(n).To4())
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), ChavePem(k), nil
}

// PedidoAssinatura: pedido de assinatura (CSR, PKCS#10) em DER com os nomes no subjectAltName.
func PedidoAssinatura(k *ecdsa.PrivateKey, nomes []string) ([]byte, error) {
	t := &x509.CertificateRequest{Subject: pkix.Name{CommonName: nomes[0]}, SignatureAlgorithm: x509.ECDSAWithSHA256}
	for _, n := range nomes {
		if ehIPv4(n) {
			t.IPAddresses = append(t.IPAddresses, net.ParseIP(n).To4())
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	return x509.CreateCertificateRequest(rand.Reader, t, k)
}

// InfoCertificado: resumo de um certificado (o lerCertificado do JS).
type InfoCertificado struct {
	Emissor      string
	Nomes        []string
	ValidoDe     string // ISO, como o toISOString
	ValidoAte    string
	Autoassinado bool
}

// LerCertificado: resumo do primeiro certificado do PEM.
func LerCertificado(texto string) (InfoCertificado, error) {
	b, _ := pem.Decode([]byte(texto))
	if b == nil {
		return InfoCertificado{}, errors.New("certificado inválido")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return InfoCertificado{}, err
	}
	emissor := c.Issuer.CommonName
	if emissor == "" {
		emissor = c.Issuer.String()
	}
	return InfoCertificado{Emissor: emissor, Nomes: nomesSAN(c), ValidoDe: banco.ISO(c.NotBefore), ValidoAte: banco.ISO(c.NotAfter),
		Autoassinado: bytes.Equal(c.RawIssuer, c.RawSubject)}, nil
}

// nomesSAN: DNS e IPs do subjectAltName na ordem do certificado (o Go separa por tipo).
func nomesSAN(c *x509.Certificate) []string {
	for _, e := range c.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var lista asn1.RawValue
		if _, err := asn1.Unmarshal(e.Value, &lista); err != nil {
			break
		}
		out := []string{}
		resto := lista.Bytes
		for len(resto) > 0 {
			var v asn1.RawValue
			var err error
			if resto, err = asn1.Unmarshal(resto, &v); err != nil {
				break
			}
			switch v.Tag {
			case 2:
				out = append(out, string(v.Bytes))
			case 7:
				out = append(out, net.IP(v.Bytes).String())
			}
		}
		return out
	}
	// Sem subjectAltName: o JS devolvia [""].
	return []string{""}
}

// ---------- Nome DNS ----------

var (
	reRotulo   = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)
	reNumerico = regexp.MustCompile(`^\d+$`)
)

// NomeValido: nome completo (com domínio), em minúsculas, sem rótulo começando ou terminando em hífen
// e sem terminar em número (um IP não é nome).
func NomeValido(n string) bool {
	if len(n) < 1 || len(n) > 253 {
		return false
	}
	partes := strings.Split(n, ".")
	if len(partes) < 2 {
		return false
	}
	for _, p := range partes {
		if !reRotulo.MatchString(p) || p[0] == '-' || p[len(p)-1] == '-' {
			return false
		}
	}
	return !reNumerico.MatchString(partes[len(partes)-1])
}

// SoInterno: domínios que só existem na rede interna; nenhuma autoridade pública emite certificado para eles.
func SoInterno(n string) bool {
	for _, s := range regras.RegrasDominio().SufixosInternos {
		if strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	return false
}
