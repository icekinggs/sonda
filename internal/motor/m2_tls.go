package motor

// TLS e certificado: prazo, conexão comum (crypto/tls) e as sondas de protocolo antigo, cifra fraca e troca de
// chave sem sigilo. As sondas não dependem do Go aceitar a cifra: mandam um ClientHello montado à mão com os
// bytes das regras (rede.json, tls.sondas) e leem só o ServerHello.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// Prazo do certificado: gravidade sobe conforme chega perto do fim (faixas em rede.json).
type Prazo struct {
	Dias     int
	Sev      string // "" = longe de vencer
	Vence    string // dd/mm/aaaa no fuso do servidor
	VenceIso string // UTC, com milissegundos (toISOString)
	Emissor  string
}

func PrazoCertificado(cert *x509.Certificate, agora time.Time) Prazo {
	fim := cert.NotAfter
	dias := int(math.Floor(float64(fim.Sub(agora).Milliseconds()) / 864e5))
	sev := ""
	for _, f := range regras.Rede().TLS.Prazo {
		if dias <= f.Dias {
			sev = f.Sev
			break
		}
	}
	emissor := "emissor desconhecido"
	if len(cert.Issuer.Organization) > 0 && cert.Issuer.Organization[0] != "" {
		emissor = cert.Issuer.Organization[0]
	} else if cert.Issuer.CommonName != "" {
		emissor = cert.Issuer.CommonName
	}
	return Prazo{Dias: dias, Sev: sev, Vence: fim.Local().Format("02/01/2006"), VenceIso: fim.UTC().Format("2006-01-02T15:04:05.000Z"), Emissor: emissor}
}

// CadeiaIncompleta: o código de ConexaoTls.Erro quando o certificado é válido mas o servidor não manda o
// intermediário (a cadeia confere depois de buscá-lo pelo AIA, como o navegador faz).
const CadeiaIncompleta = "CADEIA_INCOMPLETA"

// ConexaoTls: o que a conexão comum mostrou.
type ConexaoTls struct {
	Autorizado bool
	Erro       string            // código no estilo do Node/OpenSSL (DEPTH_ZERO_SELF_SIGNED_CERT, CERT_HAS_EXPIRED...)
	Cert       *x509.Certificate // nil = o servidor não mandou certificado
	BitsRsa    int               // tamanho da chave, se for RSA (0 = outra)
	Cifra      string
	Versao     string // TLSv1.2, TLSv1.3
}

func m2Host(h string) string { return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]") }

// ConectarTls: conexão TLS comum, sem recusar certificado (para poder avaliar). nil = não conectou.
// SNI só com nome (sem ele muitos servidores, como IIS e CDNs, derrubam a conexão).
func ConectarTls(ctx context.Context, host string, porta int) *ConexaoTls {
	host = m2Host(host)
	ctx, fim := context.WithTimeout(ctx, time.Duration(regras.Rede().TLS.TempoMs)*time.Millisecond)
	defer fim()
	cfg := &tls.Config{InsecureSkipVerify: true}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host
	}
	d := tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err != nil {
		return nil
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	t := &ConexaoTls{Cifra: tls.CipherSuiteName(st.CipherSuite), Versao: strings.Replace(tls.VersionName(st.Version), "TLS 1", "TLSv1", 1)}
	if len(st.PeerCertificates) == 0 {
		t.Erro = "UNABLE_TO_GET_ISSUER_CERT"
		return t
	}
	t.Cert = st.PeerCertificates[0]
	if k, ok := t.Cert.PublicKey.(*rsa.PublicKey); ok {
		t.BitsRsa = k.N.BitLen()
	}
	t.Erro = m2ConferirCadeia(st.PeerCertificates, host, time.Now())
	if t.Erro == "UNABLE_TO_VERIFY_LEAF_SIGNATURE" || t.Erro == "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" {
		nome := host
		if net.ParseIP(host) != nil {
			nome = ""
		}
		if completou, err := m2VerificarComAia(ctx, st.PeerCertificates, nome, time.Now()); completou && err == nil {
			t.Erro = CadeiaIncompleta
		}
	}
	t.Autorizado = t.Erro == ""
	return t
}

// m2ConferirCadeia: "" se a cadeia é confiável e o nome confere; senão o código que o Node daria.
func m2ConferirCadeia(cadeia []*x509.Certificate, host string, agora time.Time) string {
	folha := cadeia[0]
	inter := x509.NewCertPool()
	for _, c := range cadeia[1:] {
		inter.AddCert(c)
	}
	verificar := func(t time.Time) error {
		_, err := folha.Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: t, Roots: m2Raizes})
		return err
	}
	desconhecido := func() string {
		ultimo := cadeia[len(cadeia)-1]
		autoassinado := bytes.Equal(ultimo.RawIssuer, ultimo.RawSubject) && ultimo.CheckSignature(ultimo.SignatureAlgorithm, ultimo.RawTBSCertificate, ultimo.Signature) == nil
		switch {
		case len(cadeia) == 1 && autoassinado:
			return "DEPTH_ZERO_SELF_SIGNED_CERT"
		case autoassinado:
			return "SELF_SIGNED_CERT_IN_CHAIN"
		case len(cadeia) == 1:
			return "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
		}
		return "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
	}
	err := verificar(agora)
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) && inv.Reason == x509.Expired {
		// O OpenSSL acusa antes a cadeia desconhecida: confere de novo dentro da validade da folha.
		dentro := folha.NotBefore.Add(folha.NotAfter.Sub(folha.NotBefore) / 2)
		if e2 := verificar(dentro); e2 != nil {
			var ua x509.UnknownAuthorityError
			if errors.As(e2, &ua) {
				return desconhecido()
			}
		}
		if agora.Before(folha.NotBefore) {
			return "CERT_NOT_YET_VALID"
		}
		return "CERT_HAS_EXPIRED"
	}
	if err != nil {
		var ua x509.UnknownAuthorityError
		if errors.As(err, &ua) {
			return desconhecido()
		}
		var se x509.SystemRootsError
		if errors.As(err, &se) {
			return "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
		}
		return err.Error()
	}
	if folha.VerifyHostname(host) != nil {
		return "ERR_TLS_CERT_ALTNAME_INVALID"
	}
	return ""
}

// Certificado: o prazo e se é confiável, para a conferência diária (sem varredura).
type Certificado struct {
	Prazo
	Valido bool
	Erro   string // com Valido false e Prazo zerado: não conectou ou não veio certificado
}

// CertificadoDe: certificado de um endereço HTTPS. nil = não é https.
func CertificadoDe(ctx context.Context, endereco string) *Certificado {
	u, ok := m2ParseURL(endereco, "")
	if !ok || u.Scheme != "https" {
		return nil
	}
	porta, _ := strconv.Atoi(u.Port())
	if porta == 0 {
		porta = 443
	}
	t := ConectarTls(ctx, u.Hostname(), porta)
	if t == nil {
		return &Certificado{Erro: "Não foi possível abrir conexão TLS"}
	}
	if t.Cert == nil {
		return &Certificado{Erro: "O servidor não mandou certificado"}
	}
	return &Certificado{Prazo: PrazoCertificado(t.Cert, time.Now()), Valido: t.Autorizado || t.Erro == CadeiaIncompleta, Erro: t.Erro}
}

// ---------- Sondas: ClientHello à mão ----------

// m2ClientHello monta o registro TLS com o ClientHello da sonda (SNI acrescentado quando o host é nome).
func m2ClientHello(s regras.SondaTls, host string) []byte {
	var ext []byte
	pôrExt := func(tipo, dados []byte) {
		ext = append(ext, tipo...)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(dados)))
		ext = append(ext, dados...)
	}
	if net.ParseIP(host) == nil && host != "" {
		var sni []byte
		sni = binary.BigEndian.AppendUint16(sni, uint16(len(host)+3))
		sni = append(sni, 0)
		sni = binary.BigEndian.AppendUint16(sni, uint16(len(host)))
		sni = append(sni, host...)
		pôrExt([]byte{0, 0}, sni)
	}
	for _, e := range s.Extensoes {
		pôrExt(e.BytesTipo, e.BytesDados)
	}
	corpo := append([]byte{}, s.BytesHello...)
	aleatorio := make([]byte, 32)
	rand.Read(aleatorio)
	corpo = append(corpo, aleatorio...)
	corpo = append(corpo, 0) // sem sessão
	corpo = binary.BigEndian.AppendUint16(corpo, uint16(2*len(s.Cifras)))
	for _, c := range s.Cifras {
		corpo = append(corpo, c.Bytes...)
	}
	corpo = append(corpo, 1, 0) // compressão: nenhuma
	corpo = binary.BigEndian.AppendUint16(corpo, uint16(len(ext)))
	corpo = append(corpo, ext...)

	hs := []byte{1, byte(len(corpo) >> 16), byte(len(corpo) >> 8), byte(len(corpo))}
	hs = append(hs, corpo...)
	reg := append([]byte{0x16}, s.BytesRegistro...)
	reg = binary.BigEndian.AppendUint16(reg, uint16(len(hs)))
	return append(reg, hs...)
}

// m2LerServerHello: versão e cifra escolhidas pelo servidor; ok false se veio alerta ou outra coisa.
func m2LerServerHello(r io.Reader) (versao, cifra []byte, ok bool) {
	var hs []byte
	cab := make([]byte, 5)
	for len(hs) < 1<<16 {
		if _, err := io.ReadFull(r, cab); err != nil {
			return nil, nil, false
		}
		n := int(binary.BigEndian.Uint16(cab[3:]))
		if cab[0] != 0x16 || cab[1] != 3 || n == 0 || n > 18432 {
			return nil, nil, false // alerta, SSLv2 ou lixo
		}
		dados := make([]byte, n)
		if _, err := io.ReadFull(r, dados); err != nil {
			return nil, nil, false
		}
		hs = append(hs, dados...)
		if len(hs) < 4 {
			continue
		}
		if hs[0] != 2 {
			return nil, nil, false
		}
		tam := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+tam {
			continue
		}
		m := hs[4 : 4+tam]
		if len(m) < 2+32+1 {
			return nil, nil, false
		}
		sid := int(m[34])
		if len(m) < 35+sid+2 {
			return nil, nil, false
		}
		return m[0:2], m[35+sid : 35+sid+2], true
	}
	return nil, nil, false
}

// SondarTls: manda o ClientHello da sonda (antigo, cifraFraca, semPfs) e diz se o servidor aceitou, com o
// nome da cifra que ele escolheu.
func SondarTls(ctx context.Context, host string, porta int, sonda string) (bool, string) {
	s, ok := regras.Rede().SondaTls(sonda)
	if !ok {
		return false, ""
	}
	host = m2Host(host)
	ctx, fim := context.WithTimeout(ctx, time.Duration(regras.Rede().TLS.TempoMs)*time.Millisecond)
	defer fim()
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err != nil {
		return false, ""
	}
	defer c.Close()
	if prazo, tem := ctx.Deadline(); tem {
		c.SetDeadline(prazo)
	}
	go func() { <-ctx.Done(); c.SetDeadline(time.Now()) }()
	if _, err := c.Write(m2ClientHello(s, host)); err != nil {
		return false, ""
	}
	versao, cifra, ok := m2LerServerHello(c)
	if !ok {
		return false, ""
	}
	aceita := false
	for _, v := range s.Aceitas {
		aceita = aceita || bytes.Equal(v, versao)
	}
	if !aceita {
		return false, ""
	}
	for _, x := range s.Cifras {
		if bytes.Equal(x.Bytes, cifra) {
			return true, x.Nome
		}
	}
	return false, ""
}
