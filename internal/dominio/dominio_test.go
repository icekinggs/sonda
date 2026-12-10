package dominio

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Certificado e nomes ----------

func TestAutoassinado(t *testing.T) {
	cert, chave, err := Autoassinado([]string{"sonda.empresa.com.br", "localhost", "192.168.0.50"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(cert))
	x, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.CheckSignature(x.SignatureAlgorithm, x.RawTBSCertificate, x.Signature); err != nil {
		t.Fatal("assinatura do certificado:", err)
	}
	if x.VerifyHostname("sonda.empresa.com.br") != nil || x.VerifyHostname("192.168.0.50") != nil {
		t.Fatal("nomes do certificado")
	}
	if time.Until(x.NotAfter) < 800*24*time.Hour {
		t.Fatal("deveria valer 825 dias")
	}
	if x.SerialNumber.BitLen() != 127 {
		t.Fatal("número de série", x.SerialNumber.BitLen())
	}
	info, err := LerCertificado(cert)
	if err != nil || strings.Join(info.Nomes, ",") != "sonda.empresa.com.br,localhost,192.168.0.50" || !info.Autoassinado || info.Emissor != "sonda.empresa.com.br" {
		t.Fatalf("LerCertificado: %+v %v", info, err)
	}
	// Conexão TLS confiável quando a CA é o próprio certificado.
	par, err := tls.X509KeyPair([]byte(cert), []byte(chave))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{par}}
	srv.StartTLS()
	defer srv.Close()
	raiz := x509.NewCertPool()
	raiz.AddCert(x)
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: raiz, ServerName: "localhost"})
	if err != nil {
		t.Fatal("TLS com o certificado gerado:", err)
	}
	c.Close()

	csr, err := PedidoAssinatura(NovaChave(), []string{"a.empresa.com.br"})
	if err != nil || len(csr) < 200 {
		t.Fatal("pedido de assinatura", err, len(csr))
	}
	r, err := x509.ParseCertificateRequest(csr)
	if err != nil || r.CheckSignature() != nil || r.DNSNames[0] != "a.empresa.com.br" {
		t.Fatal("CSR inválido", err)
	}
}

func TestNomes(t *testing.T) {
	for _, n := range []string{"sonda.empresa.com.br", "a-b.c.io"} {
		if !NomeValido(n) {
			t.Fatal("válido:", n)
		}
	}
	for _, n := range []string{"sonda", "-x.com", "x-.com", "192.168.0.1", "x<b>.com", "Sonda.com", strings.Repeat("a", 64) + ".com"} {
		if NomeValido(n) {
			t.Fatal("inválido:", n)
		}
	}
	if !SoInterno("sonda.empresa.local") || SoInterno("sonda.empresa.com.br") {
		t.Fatal("soInterno")
	}
}

// ---------- DNS de mentira: atualização dinâmica (confere o TSIG) e consultas ----------

type dnsRecebida struct {
	opcode   int
	zona     string
	mudancas [][4]string // nome, tipo, classe, valor
	tsigOk   *bool
}

type dnsFalso struct {
	segredo  []byte
	conn     *net.UDPConn
	mu       sync.Mutex
	recs     map[string][]string // "nome|tipo" → valores
	recebida []dnsRecebida
}

func lerNomeDNS(b []byte, p int) (string, int) {
	var partes []string
	for b[p] != 0 {
		partes = append(partes, string(b[p+1:p+1+int(b[p])]))
		p += int(b[p]) + 1
	}
	return strings.Join(partes, "."), p + 1
}

func encNome(s string) []byte { return nomeWire(s) }

func novoDNSFalso(t *testing.T, segredo []byte) *dnsFalso {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	d := &dnsFalso{segredo: segredo, conn: c, recs: map[string][]string{"empresa.com.br|6": {"soa"}}}
	t.Cleanup(func() { c.Close() })
	go d.servir()
	return d
}

func (d *dnsFalso) endereco() string { return d.conn.LocalAddr().String() }
func (d *dnsFalso) porta() int       { return d.conn.LocalAddr().(*net.UDPAddr).Port }

func (d *dnsFalso) ultima() dnsRecebida {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.recebida[len(d.recebida)-1]
}

func (d *dnsFalso) valores(nome string, tipo int) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.recs[nome+"|"+strconv.Itoa(tipo)]...)
}

func (d *dnsFalso) definir(nome string, tipo int, v ...string) {
	d.mu.Lock()
	d.recs[nome+"|"+strconv.Itoa(tipo)] = v
	d.mu.Unlock()
}

func (d *dnsFalso) servir() {
	buf := make([]byte, 65535)
	for {
		n, de, err := d.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		m := append([]byte(nil), buf[:n]...)
		be := binary.BigEndian
		opcode := int(be.Uint16(m[2:])>>11) & 0xf
		if opcode == 0 {
			d.conn.WriteToUDP(d.responder(m), de)
			continue
		}
		upcount, adcount := int(be.Uint16(m[8:])), int(be.Uint16(m[10:]))
		zona, p := lerNomeDNS(m, 12)
		p += 4
		r := dnsRecebida{opcode: opcode, zona: zona}
		type mud struct {
			nome         string
			tipo, classe int
			valor        string
		}
		var muds []mud
		for i := 0; i < upcount; i++ {
			var nome string
			nome, p = lerNomeDNS(m, p)
			tipo, classe, tam := int(be.Uint16(m[p:])), int(be.Uint16(m[p+2:])), int(be.Uint16(m[p+8:]))
			dados := m[p+10 : p+10+tam]
			p += 10 + tam
			valor := ""
			if tipo == 1 && tam == 4 {
				valor = net.IP(dados).String()
			} else if tipo == 16 && tam > 0 {
				valor = string(dados[1 : 1+int(dados[0])])
			}
			muds = append(muds, mud{nome, tipo, classe, valor})
			r.mudancas = append(r.mudancas, [4]string{nome, strconv.Itoa(tipo), strconv.Itoa(classe), valor})
		}
		if adcount > 0 {
			inicio := p
			var chave, alg string
			chave, p = lerNomeDNS(m, p)
			p += 10
			alg, p = lerNomeDNS(m, p)
			tempo, fudge := m[p:p+6], m[p+6:p+8]
			tamMac := int(be.Uint16(m[p+8:]))
			mac := m[p+10 : p+10+tamMac]
			sem := append([]byte(nil), m[:inicio]...)
			be.PutUint16(sem[10:], uint16(adcount-1))
			vars := juntar(encNome(chave), []byte{0, 255, 0, 0, 0, 0}, encNome(alg), tempo, fudge, make([]byte, 4))
			h := hmac.New(sha256.New, d.segredo)
			h.Write(sem)
			h.Write(vars)
			ok := hmac.Equal(h.Sum(nil), mac)
			r.tsigOk = &ok
		}
		rcode := 0
		if zona == "recusa.com.br" {
			rcode = 5
		} else if r.tsigOk != nil && !*r.tsigOk {
			rcode = 9
		}
		d.mu.Lock()
		d.recebida = append(d.recebida, r)
		if rcode == 0 {
			for _, x := range muds {
				k := x.nome + "|" + strconv.Itoa(x.tipo)
				switch x.classe {
				case 255:
					delete(d.recs, k)
				case 1:
					d.recs[k] = append(d.recs[k], x.valor)
				case 254:
					var fica []string
					for _, v := range d.recs[k] {
						if v != x.valor {
							fica = append(fica, v)
						}
					}
					d.recs[k] = fica
				}
			}
		}
		d.mu.Unlock()
		resp := make([]byte, 12)
		copy(resp, m[:2])
		be.PutUint16(resp[2:], uint16(0x8000|(5<<11)|rcode))
		d.conn.WriteToUDP(resp, de)
	}
}

func (d *dnsFalso) responder(q []byte) []byte {
	be := binary.BigEndian
	nome, p := lerNomeDNS(q, 12)
	tipo := int(be.Uint16(q[p:]))
	vals := d.valores(nome, tipo)
	r := append([]byte(nil), q[:p+4]...)
	be.PutUint16(r[2:], 0x8180)
	be.PutUint16(r[6:], uint16(len(vals)))
	for _, v := range vals {
		var dados []byte
		switch tipo {
		case 1:
			dados = net.ParseIP(v).To4()
		case 16:
			dados = rdata("TXT", v)
		default:
			dados = juntar(encNome("ns."+nome), encNome("ti."+nome), make([]byte, 20))
		}
		r = juntar(r, []byte{0xc0, 12}, u16(tipo), u16(1), u32(60), u16(len(dados)), dados)
	}
	return r
}

func TestDNSEmpresa(t *testing.T) {
	segredo := make([]byte, 32)
	rand.Read(segredo)
	seg64 := base64.StdEncoding.EncodeToString(segredo)
	d := novoDNSFalso(t, segredo)
	ctx := context.Background()
	e := &DNSEmpresa{Servidor: "127.0.0.1", Porta: d.porta(), Zona: "empresa.com.br", Tsig: &Tsig{Nome: "sonda-chave", Segredo: seg64}}
	if err := e.Apontar(ctx, "sonda.empresa.com.br", "192.168.0.50", false); err != nil {
		t.Fatal(err)
	}
	u := d.ultima()
	if u.opcode != 5 || u.zona != "empresa.com.br" {
		t.Fatalf("%+v", u)
	}
	if fmt.Sprint(u.mudancas) != "[[sonda.empresa.com.br 1 255 ] [sonda.empresa.com.br 1 1 192.168.0.50]]" {
		t.Fatal("apaga o A antigo e cria o novo:", u.mudancas)
	}
	if u.tsigOk == nil || !*u.tsigOk {
		t.Fatal("assinatura TSIG não confere")
	}
	if _, err := e.IncluirTxt(ctx, "_acme-challenge.sonda.empresa.com.br", "valor-de-teste"); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(d.ultima().mudancas) != "[[_acme-challenge.sonda.empresa.com.br 16 1 valor-de-teste]]" {
		t.Fatal("cria o TXT:", d.ultima().mudancas)
	}
	if v := Consultar(ctx, []string{d.endereco()}, "_acme-challenge.sonda.empresa.com.br", "TXT"); fmt.Sprint(v) != "[valor-de-teste]" {
		t.Fatal("consulta TXT:", v)
	}
	if err := e.RemoverTxt(ctx, "_acme-challenge.sonda.empresa.com.br", "valor-de-teste"); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(d.ultima().mudancas) != "[[_acme-challenge.sonda.empresa.com.br 16 254 valor-de-teste]]" {
		t.Fatal("apaga só aquele TXT (classe NONE):", d.ultima().mudancas)
	}
	if v := Consultar(ctx, []string{d.endereco()}, "sonda.empresa.com.br", "A"); fmt.Sprint(v) != "[192.168.0.50]" {
		t.Fatal("consulta A:", v)
	}
	if v := Consultar(ctx, []string{d.endereco()}, "nada.empresa.com.br", "A"); v == nil || len(v) != 0 {
		t.Fatal("sem registro: lista vazia", v)
	}
	outro := make([]byte, 32)
	rand.Read(outro)
	e2 := &DNSEmpresa{Servidor: "127.0.0.1", Porta: d.porta(), Zona: "empresa.com.br", Tsig: &Tsig{Nome: "sonda-chave", Segredo: base64.StdEncoding.EncodeToString(outro)}}
	if err := e2.Apontar(ctx, "sonda.empresa.com.br", "10.0.0.1", false); err == nil || !strings.Contains(err.Error(), "NOTAUTH") {
		t.Fatal("chave errada é recusada:", err)
	}
	e3 := &DNSEmpresa{Servidor: "127.0.0.1", Porta: d.porta(), Zona: "recusa.com.br"}
	if err := e3.Apontar(ctx, "sonda.recusa.com.br", "10.0.0.1", false); err == nil || !strings.Contains(err.Error(), "Não seguras e seguras") {
		t.Fatal("REFUSED explica o que mudar no DNS do Windows:", err)
	}
	if d.ultima().tsigOk != nil {
		t.Fatal("sem chave, vai sem TSIG")
	}
	// Sem zona informada: descobre pelo SOA subindo os níveis.
	e4 := &DNSEmpresa{Servidor: "127.0.0.1", Porta: d.porta(), Tsig: e.Tsig}
	if err := e4.Apontar(ctx, "x.sonda.empresa.com.br", "10.0.0.2", false); err != nil || d.ultima().zona != "empresa.com.br" {
		t.Fatal("zona pelo SOA:", err, d.ultima().zona)
	}
	if _, err := AssinarTsig(MensagemAtualizacao("a.b", nil, 1), Tsig{Nome: "k", Segredo: seg64, Algoritmo: "hmac-md5"}, 0); err == nil {
		t.Fatal("algoritmo fora da lista")
	}
}

// ---------- Cloudflare de mentira ----------

type cfFalsa struct {
	srv       *httptest.Server
	mu        sync.Mutex
	chamadas  []string
	registros []map[string]any
	n         int
}

func novaCfFalsa(t *testing.T) *cfFalsa {
	c := &cfFalsa{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		corpo, _ := io.ReadAll(q.Body)
		c.chamadas = append(c.chamadas, q.Method+" "+q.URL.RequestURI())
		js := func(o any, st int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			json.NewEncoder(w).Encode(o)
		}
		if q.Header.Get("Authorization") != "Bearer token-de-teste-1234567890" {
			js(map[string]any{"success": false, "errors": []any{map[string]string{"message": "Invalid token"}}}, 403)
			return
		}
		p := q.URL.Path
		switch {
		case p == "/zones":
			l := []any{}
			if q.URL.Query().Get("name") == "empresa.com.br" {
				l = append(l, map[string]string{"id": "z1"})
			}
			js(map[string]any{"success": true, "result": l}, 200)
		case p == "/zones/z1/dns_records" && q.Method == "GET":
			l := []any{}
			for _, r := range c.registros {
				if r["type"] == q.URL.Query().Get("type") && r["name"] == q.URL.Query().Get("name") {
					l = append(l, r)
				}
			}
			js(map[string]any{"success": true, "result": l}, 200)
		case p == "/zones/z1/dns_records" && q.Method == "POST":
			var r map[string]any
			json.Unmarshal(corpo, &r)
			r["id"] = "r" + strconv.Itoa(c.n)
			c.n++
			c.registros = append(c.registros, r)
			js(map[string]any{"success": true, "result": r}, 200)
		case strings.HasPrefix(p, "/zones/z1/dns_records/"):
			id := strings.TrimPrefix(p, "/zones/z1/dns_records/")
			for i, r := range c.registros {
				if r["id"] != id {
					continue
				}
				if q.Method == "PUT" {
					json.Unmarshal(corpo, &r)
				} else if q.Method == "DELETE" {
					c.registros = append(c.registros[:i], c.registros[i+1:]...)
				}
				break
			}
			js(map[string]any{"success": true, "result": map[string]any{}}, 200)
		default:
			js(map[string]any{"success": false, "errors": []any{map[string]string{"message": "rota"}}}, 404)
		}
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func TestCloudflare(t *testing.T) {
	cf := novaCfFalsa(t)
	ctx := context.Background()
	c := &Cloudflare{Token: "token-de-teste-1234567890", API: cf.srv.URL}
	if err := c.Apontar(ctx, "sonda.empresa.com.br", "192.168.0.50", false); err != nil {
		t.Fatal(err)
	}
	if err := c.Apontar(ctx, "sonda.empresa.com.br", "192.168.0.51", true); err != nil {
		t.Fatal(err)
	}
	if len(cf.registros) != 1 {
		t.Fatal("não duplica o registro A", cf.registros)
	}
	if cf.registros[0]["content"] != "192.168.0.51" || cf.registros[0]["proxied"] != true || cf.registros[0]["ttl"] != float64(1) {
		t.Fatal("atualiza o IP e liga o proxy", cf.registros[0])
	}
	todas := strings.Join(cf.chamadas, "\n")
	if !strings.Contains(todas, "GET /zones?name=sonda.empresa.com.br") || !strings.Contains(todas, "GET /zones?name=empresa.com.br") {
		t.Fatal("descobre a zona subindo os níveis", todas)
	}
	id, err := c.IncluirTxt(ctx, "_acme-challenge.sonda.empresa.com.br", "abc")
	if err != nil || id == "" {
		t.Fatal(err)
	}
	if err := c.RemoverTxt(ctx, "_acme-challenge.sonda.empresa.com.br", id); err != nil || len(cf.registros) != 1 {
		t.Fatal("TXT criado e apagado", err)
	}
	err = (&Cloudflare{Token: "outro-token-qualquer-123456", API: cf.srv.URL}).Apontar(ctx, "sonda.empresa.com.br", "1.1.1.1", false)
	if err == nil || !strings.Contains(err.Error(), "Zone → DNS → Edit") || !strings.Contains(err.Error(), "Invalid token") {
		t.Fatal("token sem permissão explica o que falta:", err)
	}
}

// ---------- Let's Encrypt de mentira (ACME com desafio DNS-01 conferido no DNS falso) ----------

type acmeFalso struct {
	t       *testing.T
	srv     *httptest.Server
	dns     *dnsFalso
	caCert  *x509.Certificate
	caChave *ecdsa.PrivateKey
	caPem   string
	dias    int

	mu       sync.Mutex
	nonces   map[string]bool
	n        int
	badNonce bool // responde badNonce uma vez
	contas   map[string]*ecdsa.PublicKey
	nomes    []string
	token    string
	autValid bool
	status   string // da ordem
	cert     string
	polls    int
}

func novoAcmeFalso(t *testing.T, d *dnsFalso, dias int) *acmeFalso {
	a := &acmeFalso{t: t, dns: d, dias: dias, nonces: map[string]bool{}, contas: map[string]*ecdsa.PublicKey{}, badNonce: true}
	a.caChave, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Sonda CA de teste"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &a.caChave.PublicKey, a.caChave)
	a.caCert, _ = x509.ParseCertificate(der)
	a.caPem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	a.srv = httptest.NewServer(http.HandlerFunc(a.tratar))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *acmeFalso) nonce(w http.ResponseWriter) {
	a.n++
	n := "n" + strconv.Itoa(a.n)
	a.nonces[n] = true
	w.Header().Set("Replay-Nonce", n)
}

func (a *acmeFalso) erro(w http.ResponseWriter, st int, tipo, det string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(st)
	json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + tipo, "detail": det})
}

func (a *acmeFalso) tratar(w http.ResponseWriter, q *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u := a.srv.URL
	js := func(o any, st int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(st)
		json.NewEncoder(w).Encode(o)
	}
	if q.URL.Path == "/dir" {
		js(map[string]string{"newNonce": u + "/nonce", "newAccount": u + "/conta", "newOrder": u + "/pedido"}, 200)
		return
	}
	a.nonce(w)
	if q.Method == "HEAD" {
		return
	}
	var jws struct{ Protected, Payload, Signature string }
	json.NewDecoder(q.Body).Decode(&jws)
	dec := base64.RawURLEncoding.DecodeString
	pb, _ := dec(jws.Protected)
	var cab struct {
		Alg, Nonce, URL, Kid string
		Jwk                  *struct{ Crv, Kty, X, Y string }
	}
	json.Unmarshal(pb, &cab)
	if !a.nonces[cab.Nonce] {
		a.erro(w, 400, "badNonce", "nonce desconhecido")
		return
	}
	delete(a.nonces, cab.Nonce)
	if a.badNonce {
		a.badNonce = false
		a.erro(w, 400, "badNonce", "tente de novo")
		return
	}
	if cab.URL != u+q.URL.Path || cab.Alg != "ES256" {
		a.erro(w, 400, "malformed", "url ou alg")
		return
	}
	var chave *ecdsa.PublicKey
	if cab.Jwk != nil {
		x, _ := dec(cab.Jwk.X)
		y, _ := dec(cab.Jwk.Y)
		chave = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	} else {
		chave = a.contas[cab.Kid]
	}
	sig, _ := dec(jws.Signature)
	h := sha256.Sum256([]byte(jws.Protected + "." + jws.Payload))
	if chave == nil || len(sig) != 64 || !ecdsa.Verify(chave, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		a.erro(w, 401, "unauthorized", "assinatura")
		return
	}
	carga, _ := dec(jws.Payload)
	switch q.URL.Path {
	case "/conta":
		if cab.Jwk == nil {
			a.erro(w, 400, "malformed", "conta sem jwk")
			return
		}
		jwk := `{"crv":"P-256","kty":"EC","x":"` + cab.Jwk.X + `","y":"` + cab.Jwk.Y + `"}`
		ip := sha256.Sum256([]byte(jwk))
		kid := u + "/conta/" + b64u(ip[:8])
		a.contas[kid] = chave
		w.Header().Set("Location", kid)
		js(map[string]string{"status": "valid"}, 201)
	case "/pedido":
		var p struct {
			Identifiers []struct{ Type, Value string }
		}
		json.Unmarshal(carga, &p)
		a.nomes = nil
		for _, i := range p.Identifiers {
			a.nomes = append(a.nomes, i.Value)
		}
		a.token, a.autValid, a.status, a.polls = "tok"+strconv.Itoa(a.n), false, "pending", 0
		w.Header().Set("Location", u+"/ordem")
		js(a.ordem(), 201)
	case "/ordem":
		a.polls++
		if a.status == "processing" && a.polls > 1 {
			a.status = "valid"
		}
		js(a.ordem(), 200)
	case "/aut":
		st := "pending"
		if a.autValid {
			st = "valid"
		}
		js(map[string]any{"status": st, "identifier": map[string]string{"type": "dns", "value": a.nomes[0]},
			"challenges": []any{map[string]string{"type": "http-01", "url": u + "/x", "token": a.token},
				map[string]string{"type": "dns-01", "url": u + "/desafio", "token": a.token}}}, 200)
	case "/desafio":
		jwk := `{"crv":"P-256","kty":"EC","x":"` + b64u(chave.X.FillBytes(make([]byte, 32))) + `","y":"` + b64u(chave.Y.FillBytes(make([]byte, 32))) + `"}`
		ip := sha256.Sum256([]byte(jwk))
		esperado := sha256.Sum256([]byte(a.token + "." + b64u(ip[:])))
		for _, v := range a.dns.valores("_acme-challenge."+a.nomes[0], 16) {
			if v == b64u(esperado[:]) {
				a.autValid = true
			}
		}
		js(map[string]string{"status": "processing"}, 200)
	case "/finalizar":
		var p struct{ Csr string }
		json.Unmarshal(carga, &p)
		der, _ := dec(p.Csr)
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil || csr.CheckSignature() != nil || fmt.Sprint(csr.DNSNames) != fmt.Sprint(a.nomes) {
			a.erro(w, 400, "badCSR", "CSR inválido")
			return
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(a.n)), Subject: pkix.Name{CommonName: a.nomes[0]}, DNSNames: csr.DNSNames,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(a.dias) * 24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		c, _ := x509.CreateCertificate(rand.Reader, tpl, a.caCert, csr.PublicKey, a.caChave)
		a.cert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})) + a.caPem
		a.status, a.polls = "processing", 0
		js(a.ordem(), 200)
	case "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		io.WriteString(w, a.cert)
	default:
		a.erro(w, 404, "malformed", "rota")
	}
}

func (a *acmeFalso) ordem() map[string]any {
	o := map[string]any{"status": a.status, "authorizations": []string{a.srv.URL + "/aut"}, "finalize": a.srv.URL + "/finalizar"}
	if a.status == "valid" {
		o["certificate"] = a.srv.URL + "/cert"
	}
	return o
}

// ---------- O módulo inteiro: configurar, aplicar, gratuito automático e manual, renovação ----------

type auditoria struct {
	mu sync.Mutex
	l  []string
}

func (a *auditoria) add(quem, acao, det string) {
	a.mu.Lock()
	a.l = append(a.l, quem+"|"+acao+"|"+det)
	a.mu.Unlock()
}

func (a *auditoria) tem(trecho string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Contains(strings.Join(a.l, "\n"), trecho)
}

func esperarTarefa(t *testing.T, m *Modulo) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if !m.Estado().Tarefa.Rodando {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a tarefa não terminou: ", m.Estado().Tarefa.Fase)
}

func TestModulo(t *testing.T) {
	esperaAcme, esperaDNS = 10*time.Millisecond, 50*time.Millisecond
	dir := t.TempDir()
	cofre, err := banco.AbrirCofre(dir)
	if err != nil {
		t.Fatal(err)
	}
	segredo := make([]byte, 32)
	rand.Read(segredo)
	seg64 := base64.StdEncoding.EncodeToString(segredo)
	d := novoDNSFalso(t, segredo)
	acme := novoAcmeFalso(t, d, 20)
	cf := novaCfFalsa(t)
	t.Setenv("SONDA_ACME", acme.srv.URL+"/dir")
	t.Setenv("SONDA_DNS_VALIDACAO", d.endereco())
	t.Setenv("SONDA_API_CLOUDFLARE", cf.srv.URL)
	aud := &auditoria{}
	m := Abrir(Opcoes{Dir: dir, Cofre: cofre, Auditar: aud.add})
	var trocas int
	var tmu sync.Mutex
	m.QuandoTrocarCertificado(func(cert, chave []byte) {
		if _, err := tls.X509KeyPair(cert, chave); err != nil {
			t.Error("certificado trocado inválido:", err)
		}
		tmu.Lock()
		trocas++
		tmu.Unlock()
	})
	if _, _, ok := m.TLSAtual(); ok {
		t.Fatal("sem certificado ainda")
	}

	// Gratuito validado pelo DNS da empresa (com TSIG): vai sozinho até o fim.
	conf := Configuracao{Nome: "sonda.empresa.com.br", IP: "192.168.0.50", DNSTipo: "empresa", DNSServidor: "127.0.0.1", DNSPorta: d.porta(),
		DNSZona: "empresa.com.br", TsigNome: "sonda-chave", TsigSegredo: seg64, TsigAlg: "hmac-sha256", CertTipo: "gratuito", Email: "ti@empresa.com.br", Validacao: "empresa"}
	if err := m.Configurar(conf); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "dominio.json"))
	if strings.Contains(string(b), seg64) || !strings.Contains(string(b), `"tsigSegredo"`) {
		t.Fatal("segredo TSIG deveria ir cifrado:", string(b))
	}
	if err := m.AplicarTudo("admin"); err != nil {
		t.Fatal(err)
	}
	if err := m.GerarCertificado("admin"); err == nil || !strings.Contains(err.Error(), "Já existe uma tarefa") {
		t.Fatal("uma tarefa por vez:", err)
	}
	esperarTarefa(t, m)
	e := m.Estado()
	if e.Tarefa.Erro != "" || !strings.Contains(e.Tarefa.Ok, "sonda.empresa.com.br agora aponta para 192.168.0.50.") || !strings.Contains(e.Tarefa.Ok, "Certificado do Let's Encrypt instalado. Vale até ") {
		t.Fatalf("aplicar: %+v", e.Tarefa)
	}
	if fmt.Sprint(d.valores("sonda.empresa.com.br", 1)) != "[192.168.0.50]" {
		t.Fatal("registro A no DNS da empresa")
	}
	if len(d.valores("_acme-challenge.sonda.empresa.com.br", 16)) != 0 {
		t.Fatal("o TXT de validação deveria ser apagado no fim")
	}
	cert, chave, ok := m.TLSAtual()
	if !ok {
		t.Fatal("TLSAtual")
	}
	if _, err := tls.X509KeyPair(cert, chave); err != nil {
		t.Fatal(err)
	}
	c := m.Conf()
	if c.Certificado == nil || c.Certificado.Tipo != "gratuito" || c.Certificado.Emissor != "Sonda CA de teste" || c.Certificado.Autoassinado || c.ContaAcme == "" || c.Apontado == nil || c.Apontado.IP != "192.168.0.50" {
		t.Fatalf("conf: %+v", c)
	}
	if !aud.tem("admin|dns_apontado|sonda.empresa.com.br → 192.168.0.50 (servidor DNS 127.0.0.1)") || !aud.tem("admin|certificado_instalado|Let's Encrypt: sonda.empresa.com.br (vale até ") {
		t.Fatal("auditoria:", aud.l)
	}
	if !m.TemCertificadoProprioAtivo() {
		t.Fatal("TemCertificadoProprioAtivo")
	}
	if _, pend := m.RenovacaoManualPendente(); pend {
		t.Fatal("validação automática não pede renovação manual")
	}

	// Renovação: vale 20 dias (menos de 30) e a validação é automática → a rotina pede outro.
	antes := c.Certificado.Em
	time.Sleep(5 * time.Millisecond)
	m.Rotina()
	esperarTarefa(t, m)
	if e := m.Estado(); e.Tarefa.Erro != "" || m.Conf().Certificado.Em == antes {
		t.Fatalf("renovação: %+v", e.Tarefa)
	}

	// Gratuito com DNS manual: para mostrando o TXT; depois de criado, continua.
	if err := m.ContinuarGratuito("admin"); err == nil || !strings.Contains(err.Error(), "expirou") {
		t.Fatal("continuar sem pedido:", err)
	}
	conf.DNSTipo, conf.Validacao, conf.TsigSegredo = "manual", "manual", ""
	if err := m.Configurar(conf); err != nil {
		t.Fatal(err)
	}
	if m.Conf().DNS.TsigSegredo == "" {
		t.Fatal("segredo vazio mantém o salvo")
	}
	if err := m.AplicarTudo("admin"); err != nil {
		t.Fatal(err)
	}
	esperarTarefa(t, m)
	e = m.Estado()
	if !e.Tarefa.Aguardando || len(e.Tarefa.Registros) != 1 || e.Tarefa.Registros[0].Nome != "_acme-challenge.sonda.empresa.com.br" || e.Tarefa.Erro != "" {
		t.Fatalf("manual: %+v", e.Tarefa)
	}
	m.Rotina() // aguardando: não faz nada
	if m.Estado().Tarefa.Rodando {
		t.Fatal("rotina não mexe enquanto espera o TXT")
	}
	d.definir(e.Tarefa.Registros[0].Nome, 16, "outro", e.Tarefa.Registros[0].Valor)
	if err := m.ContinuarGratuito("admin"); err != nil {
		t.Fatal(err)
	}
	esperarTarefa(t, m)
	e = m.Estado()
	if e.Tarefa.Erro != "" || e.Tarefa.Aguardando || !strings.Contains(e.Tarefa.Ok, "no modo manual, a Sonda avisa") {
		t.Fatalf("continuar: %+v", e.Tarefa)
	}
	if ate, pend := m.RenovacaoManualPendente(); !pend || ate != m.Conf().Certificado.ValidoAte {
		t.Fatal("manual com menos de 30 dias: avisa o administrador")
	}
	// Cancelar o manual.
	m.GerarCertificado("admin")
	esperarTarefa(t, m)
	if !m.Estado().Tarefa.Aguardando {
		t.Fatal("aguardando de novo")
	}
	m.CancelarManual()
	if e := m.Estado(); e.Tarefa.Aguardando || e.Tarefa.Registros != nil {
		t.Fatal("cancelar")
	}

	// Próprio atrás do proxy da Cloudflare: gera o certificado e aponta com o proxy ligado.
	conf = Configuracao{Nome: "sonda.empresa.com.br", IP: "192.168.0.60", DNSTipo: "cloudflare", DNSPorta: 53, CfToken: "token-de-teste-1234567890", CertTipo: "cloudflare", Validacao: "manual"}
	if err := m.Configurar(conf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustRead(t, filepath.Join(dir, "dominio.json"))), "token-de-teste") {
		t.Fatal("token da Cloudflare deveria ir cifrado")
	}
	m.AplicarTudo("admin")
	esperarTarefa(t, m)
	e = m.Estado()
	if e.Tarefa.Erro != "" || !strings.Contains(e.Tarefa.Ok, `deixe o modo SSL/TLS em "Full"`) {
		t.Fatalf("cloudflare: %+v", e.Tarefa)
	}
	if len(cf.registros) != 1 || cf.registros[0]["content"] != "192.168.0.60" || cf.registros[0]["proxied"] != true {
		t.Fatal("registro na Cloudflare:", cf.registros)
	}
	if c := m.Conf(); c.Certificado.Tipo != "cloudflare" || !c.Certificado.Autoassinado || !c.Apontado.Proxy {
		t.Fatalf("%+v", c.Certificado)
	}

	// Próprio com DNS manual: não aponta, só gera.
	conf = Configuracao{Nome: "sonda.empresa.com.br", IP: "127.0.0.1", DNSTipo: "manual", CertTipo: "proprio", Validacao: "manual"}
	m.Configurar(conf)
	m.AplicarTudo("admin")
	esperarTarefa(t, m)
	e = m.Estado()
	if e.Tarefa.Ok != "Certificado próprio instalado. O navegador vai avisar que ele não é reconhecido: é esperado." {
		t.Fatalf("proprio: %+v", e.Tarefa)
	}
	if n := m.Conf().Certificado.Nomes; n[0] != "sonda.empresa.com.br" || n[len(n)-1] != "127.0.0.1" {
		t.Fatal("nomes do próprio:", n)
	}
	if err := m.Apontar("admin"); err != nil {
		t.Fatal(err)
	}
	esperarTarefa(t, m)
	if !strings.Contains(m.Estado().Tarefa.Erro, "No modo manual") {
		t.Fatal("apontar no manual")
	}
	tmu.Lock()
	if trocas != 5 {
		t.Fatal("trocas de certificado:", trocas)
	}
	tmu.Unlock()

	// Reabrir: lê o que gravou.
	m2 := Abrir(Opcoes{Dir: dir, Cofre: cofre})
	if m2.Conf().Certificado.Tipo != "proprio" || m2.Estado().Conf.CfToken == "" || len(m2.Estado().PortasProxyCloudflare) == 0 {
		t.Fatal("reabrir")
	}
	antesPub := dnsPublicos
	dnsPublicos = func() []string { return []string{d.endereco()} }
	defer func() { dnsPublicos = antesPub }()
	conf2 := m2.Conferir(context.Background())
	if conf2.Empresa != nil || conf2.Esperado != "127.0.0.1" || fmt.Sprint(conf2.Publico) != "[192.168.0.50]" {
		t.Fatalf("conferir: %+v", conf2)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
