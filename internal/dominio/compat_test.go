package dominio

import (
	"crypto/tls"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icekinggs/sonda/internal/banco"
)

// Compatibilidade com a versão em JavaScript: o dominio.json e o tls-sonda/ que ela grava abrem aqui,
// e o que o Go grava abre lá. Precisa do Node (senão, o teste é pulado).
const scriptCompat = `
const [,, urlDominio, urlBanco, modo] = process.argv;
const D = await import(urlDominio);
const B = await import(urlBanco);
if (modo === 'gerar') {
  await D.configurar({ nome: 'sonda.empresa.com.br', ip: '', ipAuto: true, dnsTipo: 'empresa', dnsServidor: '10.0.0.1', dnsPorta: 5353, dnsZona: 'empresa.com.br',
    tsigNome: 'chave-js', tsigSegredo: 'c2VncmVkby1kby1qcw==', tsigAlg: 'hmac-sha512', cfToken: 'token-js-1234567890abcdef', certTipo: 'proprio', email: 'ti@empresa.com.br', validacao: 'manual', teste: true });
  D.gerarCertificado('js');
  while (D.tarefa.rodando) await new Promise(r => setTimeout(r, 20));
  if (D.tarefa.erro) throw new Error(D.tarefa.erro);
} else {
  console.log(JSON.stringify({ tls: !!D.tlsAtual(), conf: D.conf, token: B.decifrar(D.conf.cfToken), tsig: B.decifrar(D.conf.dns.tsigSegredo), pendente: D.renovacaoManualPendente(), proprio: D.temCertificadoProprioAtivo() }));
}
`

func rodarNode(t *testing.T, dir, modo string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("sem Node: compatibilidade com a versão em JavaScript não testada")
	}
	raiz, _ := filepath.Abs("../../app")
	if _, err := os.Stat(filepath.Join(raiz, "dominio.js")); err != nil {
		t.Skip("sem app/dominio.js")
	}
	arq := func(n string) string {
		return (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(filepath.Join(raiz, n)), "/")}).String()
	}
	script := filepath.Join(t.TempDir(), "compat.mjs")
	os.WriteFile(script, []byte(scriptCompat), 0o600)
	cmd := exec.Command(node, script, arq("dominio.js"), arq("banco.js"), modo)
	cmd.Env = append(os.Environ(), "SONDA_DADOS="+dir)
	saida, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node %s: %v\n%s", modo, err, saida)
	}
	return string(saida)
}

func TestCompatibilidadeJS(t *testing.T) {
	dir := t.TempDir()
	rodarNode(t, dir, "gerar")
	cofre, err := banco.AbrirCofre(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := Abrir(Opcoes{Dir: dir, Cofre: cofre})
	c := m.Conf()
	if c.Nome != "sonda.empresa.com.br" || c.IPAuto == nil || !*c.IPAuto || c.DNS.Porta != 5353 || c.DNS.TsigAlg != "hmac-sha512" || !c.Cert.Teste || c.Cert.Validacao != "manual" {
		t.Fatalf("conf do JS: %+v %+v %+v", c, c.DNS, c.Cert)
	}
	if c.Certificado == nil || !c.Certificado.Ativo || c.Certificado.Tipo != "proprio" || !c.Certificado.Autoassinado || c.Certificado.Nomes[0] != "sonda.empresa.com.br" {
		t.Fatalf("certificado do JS: %+v", c.Certificado)
	}
	p, err := m.provedor("empresa")
	if err != nil {
		t.Fatal(err)
	}
	e := p.(*DNSEmpresa)
	if e.Tsig == nil || e.Tsig.Segredo != "c2VncmVkby1kby1qcw==" || e.Porta != 5353 || e.Zona != "empresa.com.br" {
		t.Fatalf("TSIG do JS: %+v", e)
	}
	if cf, err := m.provedor("cloudflare"); err != nil || cf.(*Cloudflare).Token != "token-js-1234567890abcdef" {
		t.Fatal("token da Cloudflare do JS", err)
	}
	cert, chave, ok := m.TLSAtual()
	if !ok {
		t.Fatal("tls-sonda do JS")
	}
	if _, err := tls.X509KeyPair(cert, chave); err != nil {
		t.Fatal("certificado do JS:", err)
	}
	if m.DiretorioAcme() == "" || !m.TemCertificadoProprioAtivo() {
		t.Fatal("estado")
	}

	// Go grava (novo token, certificado novo); o JS lê.
	conf := Configuracao{Nome: "sonda2.empresa.com.br", IP: "10.1.1.1", DNSTipo: "empresa", DNSServidor: "10.0.0.1", DNSPorta: 53, TsigNome: "chave-js",
		TsigAlg: "hmac-sha256", CfToken: "token-go-abcdef1234567890", CertTipo: "proprio", Validacao: "manual"}
	if err := m.Configurar(conf); err != nil {
		t.Fatal(err)
	}
	if err := m.GerarCertificado("go"); err != nil {
		t.Fatal(err)
	}
	esperarTarefa(t, m)
	if m.Estado().Tarefa.Erro != "" {
		t.Fatal(m.Estado().Tarefa.Erro)
	}
	var r struct {
		TLS      bool `json:"tls"`
		Conf     map[string]any
		Token    string
		Tsig     string
		Pendente bool
		Proprio  bool
	}
	saida := rodarNode(t, dir, "ler")
	if err := json.Unmarshal([]byte(saida), &r); err != nil {
		t.Fatalf("%v: %s", err, saida)
	}
	cc, _ := r.Conf["certificado"].(map[string]any)
	if !r.TLS || !r.Proprio || r.Pendente || r.Token != "token-go-abcdef1234567890" || r.Tsig != "c2VncmVkby1kby1qcw==" || r.Conf["nome"] != "sonda2.empresa.com.br" || cc["tipo"] != "proprio" {
		t.Fatalf("o JS lendo o que o Go gravou: %s", saida)
	}
}
