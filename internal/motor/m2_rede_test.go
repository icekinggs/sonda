package motor

// Testes da parte M2 com servidores falsos: cliente HTTP, TLS (conexão comum e sondas com ClientHello à mão),
// Nuclei (executável falso), descoberta de nomes (crt.sh falso), portas, tomada de subdomínio e e-mail.
// Equivalem aos de testes/motor.js para essas funções.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Nuclei falso: o próprio binário de teste, chamado com M2_NUCLEI_FALSO=1 ----------

func init() {
	if os.Getenv("M2_NUCLEI_FALSO") == "" {
		return
	}
	nome, _ := json.Marshal(strings.Join(os.Args[1:], " "))
	fmt.Print(`{"template-id":"cve-2021-x","info":{"name":"Falha X","severity":"high","description":"desc","tags":["cve","rce"],"classification":{"cve-id":["CVE-2021-1234","nada"],"cwe-id":"CWE-79","cvss-score":"9.8"},"remediation":"Atualizar"},"matched-at":"http://alvo/x","extracted-results":["a","b"]}` + "\n")
	fmt.Print(`{"template-id":"t2","info":{"severity":"estranha"}}` + "\n")
	fmt.Print("isto não é JSON\n")
	fmt.Print(`{"template-id":"args","info":{"name":` + string(nome) + `}}` + "\n")
	fmt.Print(`{"template-id":"sem-fim-de-linha"}`)
	os.Exit(0)
}

func TestM2Nuclei(t *testing.T) {
	t.Setenv("M2_NUCLEI_FALSO", "1")
	t.Setenv("NUCLEI_BIN", os.Args[0])
	var achados []AchadoNuclei
	ok := Nuclei(context.Background(), "http://alvo/", [][2]string{{"Cookie", "a=b"}}, func(a AchadoNuclei) { achados = append(achados, a) }, "cve-2021-x")
	if !ok || len(achados) != 3 {
		t.Fatalf("ok=%v achados=%+v", ok, achados)
	}
	a := achados[0]
	if a.ID != "nuclei:cve-2021-x" || a.URL != "http://alvo/x" || a.Evidencia != "a, b" || a.Sev != "alta" || a.Titulo != "Falha X" || a.Risco != "desc" ||
		a.Tags != "cve,rce" || a.Correcao != "Atualizar" || len(a.CVEs) != 1 || a.CVEs[0].ID != "CVE-2021-1234" || a.CVEs[0].CVSS != 9.8 || !reflect.DeepEqual(a.CWEs, []int{79}) {
		t.Errorf("achado: %+v", a)
	}
	b := achados[1]
	if b.Sev != "info" || b.Titulo != "t2" || b.URL != "http://alvo/" || b.Risco != "Detectado por template do Nuclei." || b.Correcao != "Ver as referências do template t2." {
		t.Errorf("padrões: %+v", b)
	}
	if args := achados[2].Titulo; !strings.Contains(args, "-u http://alvo/ -jsonl") || !strings.Contains(args, "-etags dos,intrusive,fuzz -id cve-2021-x -H Cookie: a=b") {
		t.Errorf("argumentos: %s", args)
	}
	t.Setenv("NUCLEI_BIN", os.Args[0]+"-nao-existe")
	if Nuclei(context.Background(), "http://alvo/", nil, func(AchadoNuclei) {}, "") {
		t.Error("sem nuclei instalado tem de devolver false")
	}
}

// ---------- Cliente HTTP ----------

func TestM2Pedir(t *testing.T) {
	var mu sync.Mutex
	var ultimo *http.Request
	var corpo string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		ultimo, corpo = r, string(b)
		mu.Unlock()
		switch r.URL.Path {
		case "/ir":
			http.Redirect(w, r, "/destino", http.StatusFound)
		case "/grande":
			w.Write([]byte(strings.Repeat("a", 2500000)))
		default:
			w.Header().Add("X-Varios", "um")
			w.Header().Add("X-Varios", "dois")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte("olá \xff fim"))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	cli := regras.Rede().Cliente

	r := Pedir(ctx, srv.URL+"/x", OpcoesPedido{})
	if r == nil || r.Status != 200 || r.Corpo != "olá � fim" || r.Cabecalho("x-varios") != "um, dois" || !r.EhHtml() || r.URL != srv.URL+"/x" {
		t.Fatalf("GET: %+v", r)
	}
	if ultimo.Header.Get("User-Agent") != cli.Agente || ultimo.Header.Get("Accept") != cli.Aceitar || ultimo.Header.Get("Accept-Language") != cli.Idioma || ultimo.Header.Get("Accept-Encoding") != "" {
		t.Errorf("cabeçalhos: %v", ultimo.Header)
	}
	dados := "a=1&b=2"
	r = Pedir(ctx, srv.URL+"/post", OpcoesPedido{Metodo: "POST", Corpo: &dados, Cabecalhos: map[string]string{"accept": "application/json", "host": "outro.exemplo"}})
	if r == nil || ultimo.Method != "POST" || corpo != dados || ultimo.Header.Get("Content-Type") != cli.TipoFormulario || ultimo.Header.Get("Accept") != "application/json" || ultimo.Host != "outro.exemplo" {
		t.Errorf("POST: %v %q %v %s", ultimo.Method, corpo, ultimo.Header, ultimo.Host)
	}
	if r = Pedir(ctx, srv.URL+"/ir", OpcoesPedido{}); r == nil || r.Status != 302 || r.Cabecalho("location") != "/destino" {
		t.Errorf("não pode seguir redirecionamento: %+v", r)
	}
	if r = Pedir(ctx, srv.URL+"/grande", OpcoesPedido{}); r == nil || len(r.Corpo) != cli.MaxCorpo {
		t.Errorf("corpo cortado em 2 MB: %d", len(r.Corpo))
	}
	if Pedir(ctx, "nada disso", OpcoesPedido{}) != nil || Pedir(ctx, "ftp://x/", OpcoesPedido{}) != nil {
		t.Error("endereço inválido devolve nil")
	}
	fechada := m2PortaFechada(t)
	if Pedir(ctx, "http://127.0.0.1:"+strconv.Itoa(fechada)+"/", OpcoesPedido{}) != nil {
		t.Error("porta fechada devolve nil")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("seguro")) }))
	defer tlsSrv.Close()
	if Pedir(ctx, tlsSrv.URL, OpcoesPedido{}) != nil {
		t.Error("certificado que não confere: nil sem inseguro")
	}
	if r = Pedir(ctx, tlsSrv.URL, OpcoesPedido{Inseguro: true}); r == nil || r.Corpo != "seguro" {
		t.Errorf("inseguro: %+v", r)
	}

	l := Limitador(2)
	var ativos, maximo int
	var g sync.WaitGroup
	for i := 0; i < 8; i++ {
		g.Add(1)
		go func() {
			defer g.Done()
			l.Fazer(func() {
				mu.Lock()
				ativos++
				maximo = max(maximo, ativos)
				mu.Unlock()
				time.Sleep(5 * time.Millisecond)
				mu.Lock()
				ativos--
				mu.Unlock()
			})
		}()
	}
	g.Wait()
	if maximo != 2 || ComLimite(l, func() int { return 7 }) != 7 {
		t.Errorf("limitador: máximo %d", maximo)
	}
}

func m2PortaFechada(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

// ---------- TLS ----------

func m2Certificado(t *testing.T, chave any, publica any, dias float64) tls.Certificate {
	t.Helper()
	modelo := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost", Organization: []string{"Teste"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(dias * float64(24*time.Hour))),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, modelo, modelo, publica, chave)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: chave, Leaf: c}
}

func m2ServidorTls(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				c.(*tls.Conn).Handshake()
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// HTTPS moderno (ECDSA, TLS 1.2/1.3, só ECDHE): nenhum alerta falso de cifra, chave ou sigilo. Prazo do certificado por faixa.
func TestM2TlsModerno(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := m2Certificado(t, k, &k.PublicKey, 400)
	porta := m2ServidorTls(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	ctx := context.Background()
	c := ConectarTls(ctx, "localhost", porta)
	if c == nil || c.Autorizado || c.Erro != "DEPTH_ZERO_SELF_SIGNED_CERT" || c.Cert == nil || c.BitsRsa != 0 || c.Versao != "TLSv1.3" {
		t.Fatalf("conexão: %+v", c)
	}
	for _, s := range []string{"antigo", "cifraFraca", "semPfs"} {
		if ok, cifra := SondarTls(ctx, "localhost", porta, s); ok {
			t.Errorf("HTTPS moderno não pode acusar %s (%s)", s, cifra)
		}
	}
	ce := CertificadoDe(ctx, "https://localhost:"+strconv.Itoa(porta)+"/")
	if ce == nil || ce.Valido || ce.Erro != "DEPTH_ZERO_SELF_SIGNED_CERT" || ce.Dias != 399 || ce.Emissor != "Teste" || ce.Sev != "" {
		t.Errorf("certificadoDe: %+v", ce)
	}
	if CertificadoDe(ctx, "http://localhost/") != nil {
		t.Error("http não tem certificado")
	}
	if ce = CertificadoDe(ctx, "https://127.0.0.1:"+strconv.Itoa(m2PortaFechada(t))+"/"); ce == nil || ce.Erro != "Não foi possível abrir conexão TLS" {
		t.Errorf("porta fechada: %+v", ce)
	}
	if c = ConectarTls(ctx, "127.0.0.1", porta); c == nil || c.Erro != "DEPTH_ZERO_SELF_SIGNED_CERT" {
		t.Errorf("por IP: %+v", c)
	}

	var sevs []string
	agora := time.Now()
	for _, d := range []int{40, 30, 15, 7, 0} {
		x := &x509.Certificate{NotAfter: agora.Add(time.Duration(d)*24*time.Hour + time.Hour), Issuer: pkix.Name{Organization: []string{"Teste"}}}
		p := PrazoCertificado(x, agora)
		sevs = append(sevs, p.Sev)
		if p.Dias != d || p.Emissor != "Teste" {
			t.Errorf("prazo: %+v", p)
		}
	}
	if !reflect.DeepEqual(sevs, []string{"", "baixa", "média", "alta", "alta"}) {
		t.Errorf("gravidade do prazo (30 baixa, 15 média, 7 alta): %q", sevs)
	}
	p := PrazoCertificado(&x509.Certificate{NotAfter: time.Date(2026, 3, 5, 12, 0, 0, 0, time.UTC)}, agora)
	if p.VenceIso != "2026-03-05T12:00:00.000Z" || p.Emissor != "emissor desconhecido" {
		t.Errorf("prazo: %+v", p)
	}
}

// Servidor que aceita TLS antigo, RSA sem sigilo e 3DES (o que o crypto/tls do Go ainda negocia quando pedido).
func TestM2TlsFraco(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	cert := m2Certificado(t, k, &k.PublicKey, 400)
	porta := m2ServidorTls(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}})
	ctx := context.Background()
	if c := ConectarTls(ctx, "localhost", porta); c == nil || c.BitsRsa != 1024 {
		t.Fatalf("conexão: %+v", c)
	}
	esperado := map[string]string{"antigo": "", "cifraFraca": "DES-CBC3-SHA", "semPfs": "AES128-SHA"}
	for s, cifra := range esperado {
		ok, c := SondarTls(ctx, "localhost", porta, s)
		if !ok || (cifra != "" && c != cifra) {
			t.Errorf("sonda %s: %v %q, esperava %q", s, ok, c, cifra)
		}
	}
}

// Servidor escrito à mão: escolhe RC4 (que o Go nem conhece) e devolve sessão; outro responde com alerta.
func TestM2TlsClientHelloBruto(t *testing.T) {
	ouvir := func(resposta func(hello []byte) []byte) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				cab := make([]byte, 5)
				io.ReadFull(c, cab)
				hello := make([]byte, binary.BigEndian.Uint16(cab[3:]))
				io.ReadFull(c, hello)
				c.Write(resposta(append(cab, hello...)))
				c.Close()
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	var visto []byte
	var mu sync.Mutex
	rc4 := ouvir(func(h []byte) []byte {
		mu.Lock()
		visto = h
		mu.Unlock()
		m := append([]byte{3, 3}, make([]byte, 32)...)
		m = append(m, 32)
		m = append(m, make([]byte, 32)...)
		m = append(m, 0x00, 0x05, 0)
		hs := append([]byte{2, 0, byte(len(m) >> 8), byte(len(m))}, m...)
		// em dois registros, para conferir a junção
		r := append([]byte{0x16, 3, 3, 0, 3}, hs[:3]...)
		r = append(r, 0x16, 3, 3, 0, byte(len(hs)-3))
		return append(r, hs[3:]...)
	})
	alerta := ouvir(func([]byte) []byte { return []byte{0x15, 3, 3, 0, 2, 2, 40} })
	ctx := context.Background()
	if ok, c := SondarTls(ctx, "localhost", rc4, "cifraFraca"); !ok || c != "RC4-SHA" {
		t.Errorf("RC4: %v %q", ok, c)
	}
	mu.Lock()
	if !strings.Contains(string(visto), "localhost") || visto[0] != 0x16 || visto[5] != 1 || visto[9] != 3 || visto[10] != 3 {
		t.Errorf("ClientHello com SNI e TLS 1.2: % x", visto[:16])
	}
	mu.Unlock()
	if ok, _ := SondarTls(ctx, "127.0.0.1", rc4, "antigo"); ok {
		t.Error("TLS 1.2 não é protocolo antigo")
	}
	if ok, _ := SondarTls(ctx, "127.0.0.1", rc4, "semPfs"); ok {
		t.Error("RC4 não foi oferecida na sonda sem sigilo")
	}
	if ok, _ := SondarTls(ctx, "127.0.0.1", alerta, "cifraFraca"); ok {
		t.Error("alerta não é aceitar")
	}
}

// ---------- DNS falso ----------

type m2DnsFalso struct {
	cname map[string]string // nome → CNAME | "NX" (não existe)
	txt   map[string][][]string
	mx    []Mx
	ns    []string
	ip    map[string]string
	erro  error // erro em toda consulta TXT
}

func (d *m2DnsFalso) Cname(_ context.Context, n string) ([]string, error) {
	switch v := d.cname[n]; v {
	case "NX":
		return nil, ErrDnsNaoExiste
	case "":
		return nil, ErrDnsSemDados
	default:
		return []string{v}, nil
	}
}

func (d *m2DnsFalso) Txt(_ context.Context, n string) ([][]string, error) {
	if d.erro != nil {
		return nil, d.erro
	}
	if v, ok := d.txt[n]; ok {
		return v, nil
	}
	return nil, ErrDnsSemDados
}
func (d *m2DnsFalso) Mx(context.Context, string) ([]Mx, error)     { return d.mx, nil }
func (d *m2DnsFalso) Ns(context.Context, string) ([]string, error) { return d.ns, nil }
func (d *m2DnsFalso) Endereco(_ context.Context, n string) (string, error) {
	if v := d.ip[n]; v != "" {
		return v, nil
	}
	return "", ErrDnsNaoExiste
}

// ---------- E-mail do domínio: SPF e DMARC ----------

func TestM2Email(t *testing.T) {
	var got []string
	for _, h := range []string{"portal.empresa.com.br", "app.exemplo.com", "a.b.empresa.co.uk", "exemplo.com.br", "127.0.0.1", "intranet", "app.empresa.local", "sub.gov.br", "[::1]"} {
		got = append(got, DominioDeEmail(h))
	}
	if esp := []string{"empresa.com.br", "exemplo.com", "empresa.co.uk", "exemplo.com.br", "", "", "", "sub.gov.br", ""}; !reflect.DeepEqual(got, esp) {
		t.Errorf("domínio do e-mail: %q", got)
	}
	ids := func(l []AchadoRede) []string {
		out := []string{}
		for _, a := range l {
			s := a.Sev
			if s == "" {
				s = "média"
			}
			out = append(out, a.ID+":"+s)
		}
		sort.Strings(out)
		return out
	}
	mx := []Mx{{"mx.exemplo.com.br", 10}}
	casos := []struct {
		txt, dmarc [][]string
		mx         []Mx
		esp        []string
	}{
		{[][]string{{"v=spf1 include:_spf.exemplo.net -all"}}, [][]string{{"v=DMARC1; p=reject"}}, mx, []string{}},
		{[][]string{{"outro texto"}}, nil, mx, []string{"email_sem_dmarc:média", "email_sem_spf:média"}},
		{[][]string{{"v=spf1 +all"}}, [][]string{{"v=DMARC1; p=none; rua=mailto:x@exemplo.com.br"}}, mx, []string{"email_sem_dmarc:baixa", "email_sem_spf:alta"}},
		{[][]string{{"v=spf1 ", "include:a ?all"}}, [][]string{{"v=DMARC1;p=quarantine"}}, mx, []string{"email_sem_spf:média"}},
		{[][]string{{"v=spf1 -all"}, {"v=spf1 include:b ~all"}}, [][]string{{"v=DMARC1; p=reject"}}, mx, []string{"email_sem_spf:média"}},
		{nil, nil, nil, []string{"email_sem_dmarc:baixa", "email_sem_spf:baixa"}},
		{[][]string{{"v=spf1 redirect=_spf.exemplo.com"}}, [][]string{{"v=DMARC1; p=reject"}}, mx, []string{}},
	}
	for i, c := range casos {
		if g := ids(AvaliarEmail("exemplo.com.br", c.txt, c.dmarc, c.mx)); !reflect.DeepEqual(g, c.esp) {
			t.Errorf("caso %d: %q, esperava %q", i, g, c.esp)
		}
	}
	l := AvaliarEmail("exemplo.com.br", [][]string{{"v=spf1 +all"}}, nil, nil)
	if l[0].Evidencia != `exemplo.com.br: SPF "v=spf1 +all" termina em +all: autoriza qualquer servidor (o domínio não recebe e-mail, mas pode ser usado como remetente falso)` {
		t.Errorf("evidência: %s", l[0].Evidencia)
	}
	ctx := context.Background()
	dns := &m2DnsFalso{txt: map[string][][]string{"exemplo.com.br": {{"v=spf1 mx ~all"}}}, mx: mx}
	if g := ids(ConferirEmail(ctx, "portal.exemplo.com.br", dns)); !reflect.DeepEqual(g, []string{"email_sem_dmarc:média"}) {
		t.Errorf("consulta o domínio da empresa e o _dmarc: %q", g)
	}
	if g := ConferirEmail(ctx, "portal.naoexiste.com.br", &m2DnsFalso{}); len(g) != 0 {
		t.Errorf("domínio fora do DNS público não acusa: %v", g)
	}
	if g := ConferirEmail(ctx, "portal.exemplo.com.br", &m2DnsFalso{erro: fmt.Errorf("ETIMEOUT")}); len(g) != 0 {
		t.Errorf("DNS fora do ar não acusa: %v", g)
	}
}

// ---------- Subdomínio que pode ser tomado ----------

func TestM2Tomada(t *testing.T) {
	paginas := map[string]string{"https://site.exemplo.com.br/": "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"}
	buscas := 0
	buscar := func(_ context.Context, u string) (string, error) {
		buscas++
		if p, ok := paginas[u]; ok {
			return p, nil
		}
		return "ok", nil
	}
	dns := &m2DnsFalso{cname: map[string]string{"antigo.exemplo.com.br": "app-antigo.azurewebsites.net", "app-antigo.azurewebsites.net": "NX", "portal.exemplo.com.br": "portal.azurewebsites.net",
		"site.exemplo.com.br": "empresa.github.io", "blog.exemplo.com.br": "outra.github.io", "x.exemplo.com.br": "y.dominio-sumido.com.br", "y.dominio-sumido.com.br": "NX", "sumido.exemplo.com.br": "NX"}}
	ctx := context.Background()
	t1 := RiscoTomada(ctx, "antigo.exemplo.com.br", dns, buscar)
	if t1 == nil || t1.Sev != "alta" || t1.Provedor != "Microsoft Azure" || t1.Motivo != "antigo.exemplo.com.br aponta para app-antigo.azurewebsites.net (Microsoft Azure), que não existe mais" {
		t.Errorf("CNAME para Azure que não existe: %+v", t1)
	}
	if RiscoTomada(ctx, "portal.exemplo.com.br", dns, buscar) != nil || buscas != 0 {
		t.Error("Azure que existe: nada, sem abrir a página")
	}
	if t2 := RiscoTomada(ctx, "site.exemplo.com.br", dns, buscar); t2 == nil || !regexp.MustCompile(`GitHub Pages.*There isn't a GitHub Pages site here`).MatchString(t2.Motivo) {
		t.Errorf("GitHub Pages sem site: %+v", t2)
	}
	if RiscoTomada(ctx, "blog.exemplo.com.br", dns, buscar) != nil {
		t.Error("GitHub Pages com site: nada")
	}
	if t3 := RiscoTomada(ctx, "x.exemplo.com.br", dns, buscar); t3 == nil || t3.Sev != "média" || t3.Provedor != "" {
		t.Errorf("CNAME pendurado fora de provedor conhecido: %+v", t3)
	}
	if RiscoTomada(ctx, "sumido.exemplo.com.br", dns, buscar) != nil || RiscoTomada(ctx, "sem-cname.exemplo.com.br", dns, buscar) != nil {
		t.Error("nome que não existe ou sem CNAME: nada")
	}
	// https fora do ar: tenta http
	paginas["http://site2.exemplo.com.br/"] = "There isn't a GitHub Pages site here"
	dns.cname["site2.exemplo.com.br"] = "x.github.io"
	so := func(_ context.Context, u string) (string, error) {
		if strings.HasPrefix(u, "https") {
			return "", fmt.Errorf("recusou")
		}
		return paginas[u], nil
	}
	if RiscoTomada(ctx, "site2.exemplo.com.br", dns, so) == nil {
		t.Error("tenta http quando https falha")
	}
}

// ---------- Portas de serviços internos ----------

func TestM2Portas(t *testing.T) {
	tcp := func(responder func(string) string) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 1024)
					for {
						n, err := c.Read(buf)
						if err != nil {
							return
						}
						if r := responder(string(buf[:n])); r != "" {
							c.Write([]byte(r))
							return
						}
					}
				}()
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	redisAberto := tcp(func(d string) string {
		if strings.HasPrefix(d, "PING") {
			return "+PONG\r\n"
		}
		return ""
	})
	redisComSenha := tcp(func(d string) string {
		if strings.HasPrefix(d, "PING") {
			return "-NOAUTH Authentication required.\r\n"
		}
		return ""
	})
	banco := tcp(func(string) string { return "" })
	elastic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(`{"name":"no","cluster_name":"producao"}`))
	}))
	defer elastic.Close()
	pe := elastic.Listener.Addr().(*net.TCPAddr).Port
	fechada := m2PortaFechada(t)
	rp := regras.Rede().Portas
	achar := func(n int) regras.PortaServico {
		for _, p := range rp.Lista {
			if p.Porta == n {
				return p
			}
		}
		t.Fatalf("porta %d fora das regras", n)
		return regras.PortaServico{}
	}
	com := func(p regras.PortaServico, porta int) regras.PortaServico { p.Porta = porta; return p }
	r := ConferirPortas(context.Background(), "127.0.0.1", []regras.PortaServico{com(achar(6379), redisAberto), com(achar(6379), redisComSenha), com(achar(3306), banco), com(achar(9200), pe), com(achar(5432), fechada)})
	por := func(id string) []string {
		var out []string
		for _, a := range r {
			if a.ID == id {
				out = append(out, a.Evidencia)
			}
		}
		return out
	}
	s := por("servico_sem_senha")
	if len(s) != 2 || !strings.Contains(strings.Join(s, "|"), "Redis respondeu PING sem pedir senha") || !strings.Contains(strings.Join(s, "|"), "Elasticsearch GET / respondeu") {
		t.Errorf("Redis sem senha e Elasticsearch aberto: %q", s)
	}
	var abertas []string
	for _, e := range por("porta_exposta") {
		abertas = append(abertas, regexp.MustCompile(`\d+`).ReplaceAllString(e, "N"))
	}
	sort.Strings(abertas)
	if !reflect.DeepEqual(abertas, []string{"Porta N aberta: MySQL/MariaDB", "Porta N aberta: Redis"}) {
		t.Errorf("Redis com senha e MySQL: só porta exposta: %q", abertas)
	}
	for _, a := range r {
		if strings.Contains(a.Evidencia, "PostgreSQL") {
			t.Error("porta fechada não aparece")
		}
	}
	for i := 1; i < len(r); i++ { // ordem numérica (Porta 9 antes de Porta 10)
		a, _ := strconv.Atoi(regexp.MustCompile(`\d+`).FindString(r[i-1].Evidencia))
		b, _ := strconv.Atoi(regexp.MustCompile(`\d+`).FindString(r[i].Evidencia))
		if a > b {
			t.Errorf("ordem: %q", r)
		}
	}
	if l := ConferirPortas(context.Background(), "127.0.0.1", nil); len(l) != 0 {
		t.Error("a própria máquina só com lista explícita")
	}
}

// ---------- Descoberta de nomes (crt.sh falso) ----------

func TestM2DescobrirNomes(t *testing.T) {
	resposta, status := "", 200
	var consulta string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consulta = r.URL.RawQuery
		w.WriteHeader(status)
		w.Write([]byte(resposta))
	}))
	defer srv.Close()
	t.Setenv("SONDA_CRTSH_URL", srv.URL+"/")
	resposta = `[
	 {"name_value":"*.exemplo.com.br\nwww.exemplo.com.br","not_before":"2024-01-02T00:00:00","not_after":"2024-04-01T00:00:00"},
	 {"name_value":"WWW.exemplo.com.br\nhomolog.exemplo.com.br","not_before":"2023-05-06T10:00:00","not_after":"2025-01-01T00:00:00"},
	 {"name_value":"outro.com.br\nmal_formado.exemplo.com.br\nantigo.exemplo.com.br","not_before":"2022-01-01T00:00:00","not_after":"2022-06-01T00:00:00"},
	 {"name_value":null}, 5
	]`
	dns := &m2DnsFalso{ip: map[string]string{"www.exemplo.com.br": "10.0.0.1", "exemplo.com.br": "10.0.0.2"},
		cname: map[string]string{"antigo.exemplo.com.br": "velho.azurewebsites.net", "velho.azurewebsites.net": "NX"}}
	l, err := DescobrirNomes(context.Background(), " *.Exemplo.com.br. ", dns)
	if err != nil {
		t.Fatal(err)
	}
	if consulta != "q=%25.exemplo.com.br&output=json" {
		t.Errorf("consulta: %s", consulta)
	}
	var nomes []string
	for _, x := range l {
		nomes = append(nomes, x.Nome)
	}
	if !reflect.DeepEqual(nomes, []string{"antigo.exemplo.com.br", "exemplo.com.br", "homolog.exemplo.com.br", "www.exemplo.com.br"}) {
		t.Fatalf("nomes: %q", nomes)
	}
	www := l[3]
	if www.Primeiro != "2023-05-06" || www.Ultimo != "2025-01-01" || www.IP != "10.0.0.1" || www.Atencao || www.Tomada != nil {
		t.Errorf("www: %+v", www)
	}
	if !l[2].Atencao || l[2].IP != "" || l[1].Atencao {
		t.Errorf("homolog chama atenção; o domínio não: %+v %+v", l[2], l[1])
	}
	if l[0].Tomada == nil || l[0].Tomada.Provedor != "Microsoft Azure" || !l[0].Atencao {
		t.Errorf("antigo: %+v", l[0])
	}
	if _, err := DescobrirNomes(context.Background(), "nada", dns); err == nil || err.Error() != "Domínio inválido. Use algo como empresa.com.br." {
		t.Errorf("domínio inválido: %v", err)
	}
	status = 503
	if _, err := DescobrirNomes(context.Background(), "exemplo.com.br", dns); err == nil || err.Error() != "O crt.sh respondeu HTTP 503. Tente de novo em alguns minutos." {
		t.Errorf("HTTP 503: %v", err)
	}
	status, resposta = 200, "<html>"
	if _, err := DescobrirNomes(context.Background(), "exemplo.com.br", dns); err == nil || err.Error() != "O crt.sh mandou uma resposta que não é JSON." {
		t.Errorf("não é JSON: %v", err)
	}
	resposta = ""
	if l, err := DescobrirNomes(context.Background(), "exemplo.com.br", dns); err != nil || len(l) != 0 {
		t.Errorf("resposta vazia: %v %v", l, err)
	}
	if !DominioOk("empresa.com.br") || !DominioOk("a.b") || DominioOk("a.") || DominioOk("Empresa.com") || DominioOk(strings.Repeat("a.", 127)+"br") || !NomeEsquecido("hml2.") || NomeEsquecido("portal.") {
		t.Error("DominioOk / NomeEsquecido")
	}
}

func TestM2Regras(t *testing.T) {
	r := regras.Rede()
	for _, s := range []string{"antigo", "cifraFraca", "semPfs"} {
		if x, ok := r.SondaTls(s); !ok || len(x.Cifras) == 0 {
			t.Errorf("sonda %s", s)
		}
	}
	if len(r.Portas.Lista) != 15 || len(r.Tomada.Provedores) != 13 || len(CaminhosApi()) != 8 || !r.Email.Rotulos["com"] || !r.Email.Rotulos["co"] {
		t.Error("rede.json incompleto")
	}
}
