package motor

// Cadeia incompleta: o servidor manda só o certificado do site, sem o intermediário. O navegador busca o
// intermediário no endereço que o próprio certificado indica (AIA, "CA Issuers") e mostra o cadeado; o Go
// não faz isso sozinho. Aqui a Sonda faz o mesmo que o navegador: busca, guarda na memória e confere a cadeia
// de novo contra as autoridades do sistema. O que vem do AIA só completa a cadeia, nunca vira autoridade.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// m2Raizes: as autoridades confiáveis (nil = as do sistema; os testes trocam por uma autoridade de teste).
var m2Raizes *x509.CertPool

var (
	m2AiaMu    sync.Mutex
	m2AiaCache = map[string]*x509.Certificate{} // endereço -> intermediário (nil = falhou)
	m2AiaCli   = &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableCompression: true, TLSClientConfig: &tls.Config{}},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
)

func m2AiaRegras() regras.AiaTls {
	a := regras.Rede().TLS.AIA
	if a.TempoMs <= 0 {
		a.TempoMs = 8000
	}
	if a.MaxBytes <= 0 {
		a.MaxBytes = 64 * 1024
	}
	if a.Niveis <= 0 {
		a.Niveis = 3
	}
	return a
}

// m2BaixarIntermediario: o certificado de autoridade do endereço (DER ou PEM). nil = não serve.
func m2BaixarIntermediario(ctx context.Context, endereco string) *x509.Certificate {
	u, err := url.Parse(endereco)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil
	}
	m2AiaMu.Lock()
	c, ja := m2AiaCache[endereco]
	m2AiaMu.Unlock()
	if ja {
		return c
	}
	r := m2AiaRegras()
	ctx, fim := context.WithTimeout(ctx, time.Duration(r.TempoMs)*time.Millisecond)
	defer fim()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endereco, nil)
	if err != nil {
		return nil
	}
	resp, err := m2AiaCli.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, int64(r.MaxBytes)))
			if p, _ := pem.Decode(b); p != nil {
				b = p.Bytes
			}
			if x, err := x509.ParseCertificate(b); err == nil && x.IsCA {
				c = x
			}
		}
	}
	if ctx.Err() != nil && c == nil && errors.Is(ctx.Err(), context.Canceled) {
		return nil // cancelada: não guarda a falha
	}
	m2AiaMu.Lock()
	m2AiaCache[endereco] = c
	m2AiaMu.Unlock()
	return c
}

// m2CompletarCadeia: os intermediários que faltam, subindo pelo AIA a partir do último certificado da cadeia.
func m2CompletarCadeia(ctx context.Context, cadeia []*x509.Certificate) []*x509.Certificate {
	var extra []*x509.Certificate
	atual := cadeia[len(cadeia)-1]
	for i := 0; i < m2AiaRegras().Niveis; i++ {
		var achou *x509.Certificate
		for _, e := range atual.IssuingCertificateURL {
			if c := m2BaixarIntermediario(ctx, e); c != nil && atual.CheckSignatureFrom(c) == nil {
				achou = c
				break
			}
		}
		if achou == nil || (achou.Subject.String() == achou.Issuer.String()) {
			break
		}
		extra = append(extra, achou)
		atual = achou
	}
	return extra
}

// m2VerificarComAia: confere a cadeia (com nome) completando pelo AIA quando a autoridade é desconhecida.
// Devolve completou = true quando só conferiu graças ao intermediário buscado.
func m2VerificarComAia(ctx context.Context, cadeia []*x509.Certificate, host string, agora time.Time) (completou bool, err error) {
	inter := x509.NewCertPool()
	for _, c := range cadeia[1:] {
		inter.AddCert(c)
	}
	op := x509.VerifyOptions{Intermediates: inter, CurrentTime: agora, DNSName: host, Roots: m2Raizes}
	_, err = cadeia[0].Verify(op)
	var ua x509.UnknownAuthorityError
	if err == nil || !errors.As(err, &ua) {
		return false, err
	}
	extra := m2CompletarCadeia(ctx, cadeia)
	if len(extra) == 0 {
		return false, err
	}
	for _, c := range extra {
		inter.AddCert(c)
	}
	if _, err2 := cadeia[0].Verify(op); err2 != nil {
		return false, err
	}
	return true, nil
}

// m2ConferirConexao: o VerifyConnection do cliente HTTP (conferindo o certificado como o navegador).
func m2ConferirConexao(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("o servidor não mandou certificado")
	}
	_, err := m2VerificarComAia(context.Background(), cs.PeerCertificates, cs.ServerName, time.Now())
	return err
}
