package motor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type aiaCert struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func aiaEmitir(t *testing.T, nome string, ca bool, pai *aiaCert, aia string) *aiaCert {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: nome},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(200 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tpl.DNSNames = []string{"localhost"}
	}
	if aia != "" {
		tpl.IssuingCertificateURL = []string{aia}
	}
	assinante, chaveAss := tpl, k
	if pai != nil {
		assinante, chaveAss = pai.cert, pai.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, assinante, &k.PublicKey, chaveAss)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &aiaCert{c, der, k}
}

// Servidor que manda só o certificado do site; o intermediário fica no endereço do AIA (como no Linux, onde o
// sistema não completa a cadeia sozinho).
func TestCadeiaIncompletaPeloAia(t *testing.T) {
	raiz := aiaEmitir(t, "Raiz de teste", true, nil, "")
	var inter *aiaCert
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(inter.der) }))
	defer ca.Close()
	inter = aiaEmitir(t, "Intermediaria de teste", true, raiz, "")
	folha := aiaEmitir(t, "site", false, inter, ca.URL+"/inter.crt")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{folha.der}, PrivateKey: folha.key}}}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	antes := m2Raizes
	defer func() { m2Raizes = antes }()
	m2Raizes = x509.NewCertPool()
	m2Raizes.AddCert(raiz.cert)
	m2AiaMu.Lock()
	m2AiaCache = map[string]*x509.Certificate{}
	m2AiaMu.Unlock()

	porta := srv.Listener.Addr().(*net.TCPAddr).Port
	c := ConectarTls(context.Background(), "127.0.0.1", porta)
	if c == nil || c.Erro != CadeiaIncompleta {
		t.Fatalf("esperava cadeia incompleta: %+v", c)
	}
	// O cliente das varreduras completa a cadeia e consegue ler o sistema (antes: nenhuma página).
	r := Pedir(context.Background(), srv.URL+"/", OpcoesPedido{})
	if r == nil || r.Status != 200 || r.Corpo != "ok" {
		t.Fatalf("pedido: %+v", r)
	}
	// Autoridade desconhecida de verdade continua recusada.
	m2Raizes = x509.NewCertPool()
	m2Cliente(false).Transport.(*http.Transport).CloseIdleConnections()
	if Pedir(context.Background(), srv.URL+"/", OpcoesPedido{}) != nil {
		t.Fatal("aceitou cadeia sem autoridade confiável")
	}
	if c := ConectarTls(context.Background(), "127.0.0.1", porta); c == nil || c.Erro == CadeiaIncompleta || c.Erro == "" {
		t.Fatalf("sem raiz: %+v", c)
	}
	if !strings.Contains(srv.URL, "127.0.0.1") {
		t.Skip()
	}
}
