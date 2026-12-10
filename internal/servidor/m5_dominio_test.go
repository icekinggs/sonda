package servidor

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/dominio"
)

// Endereço e HTTPS com o módulo de domínio de verdade: salvar e aplicar, certificado próprio,
// reinício para subir em HTTPS e o certificado do domínio com prioridade sobre o do config.json.
func TestM5DominioHTTPS(t *testing.T) {
	antesD, antesA, antesM, antesAl := ganchoDominio, ganchoAtualizador, moduloDominio, alertaCertificado
	defer func() {
		ganchoDominio, ganchoAtualizador, moduloDominio, alertaCertificado = antesD, antesA, antesM, antesAl
	}()
	a := r2Novo(t)
	if cfg := a.s.PrepararHTTPS(nil); cfg != nil || a.s.HTTPS {
		t.Fatal("sem certificado nenhum: HTTP")
	}
	if ganchoDominio == nil || alertaCertificado == nil || alertaCertificado() != "" {
		t.Fatal("ganchos não ligados")
	}
	ganchoAtualizador = r2AtuFalso{}
	saiu := make(chan int, 1)
	a.s.Sair = func(c int) { saiu <- c }

	_, _, html := a.pedir("/endereco", nil)
	r2Contem(t, html, "Salvar e aplicar", "tela com o módulo")
	_, loc, _ := a.pedir("/endereco", map[string]string{"nome": "sonda.empresa.com.br", "ip": "outro", "ipOutro": "127.0.0.1", "dnsTipo": "manual", "certTipo": "proprio", "validacao": "manual"})
	if loc != "/endereco?ok=endereco" {
		t.Fatal("salvar e aplicar:", loc)
	}
	arq := filepath.Join(a.s.D.Dir, "tls-sonda", "cert.pem")
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(arq); err == nil && !moduloDominio.Estado().Tarefa.Rodando {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e := moduloDominio.Estado(); e.Tarefa.Erro != "" || e.Conf.Certificado == nil {
		t.Fatalf("certificado próprio: %+v", e.Tarefa)
	}
	select {
	case c := <-saiu:
		if c != Reiniciar {
			t.Fatal(c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rodando em HTTP com certificado novo: deveria reiniciar para subir em HTTPS")
	}
	_, _, html = a.pedir("/endereco", nil)
	r2Contem(t, html, "sonda.empresa.com.br", "tela mostra o nome")

	// Ao subir de novo: HTTPS com o certificado do domínio, mesmo com outro no config.json.
	pc, pk, _ := dominio.Autoassinado([]string{"config.empresa.com.br"}, 30)
	outro, err := tls.X509KeyPair([]byte(pc), []byte(pk))
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.s.PrepararHTTPS(&outro)
	if cfg == nil || !a.s.HTTPS || a.s.cookie != "__Host-sonda" {
		t.Fatal("deveria subir em HTTPS")
	}
	c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "sonda.empresa.com.br"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := x509.ParseCertificate(c.Certificate[0])
	if x.Subject.CommonName != "sonda.empresa.com.br" {
		t.Fatal("o certificado do domínio tem prioridade:", x.Subject.CommonName)
	}
	// Certificado novo: troca sem reiniciar.
	ganchoDominio.GerarCertificado("admin")
	for i := 0; i < 200 && moduloDominio.Estado().Tarefa.Rodando; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	c2, _ := cfg.GetCertificate(&tls.ClientHelloInfo{})
	if string(c2.Certificate[0]) == string(c.Certificate[0]) {
		t.Fatal("deveria trocar o certificado na hora")
	}
	select {
	case <-saiu:
		t.Fatal("já em HTTPS: não reinicia")
	case <-time.After(1800 * time.Millisecond):
	}
}
