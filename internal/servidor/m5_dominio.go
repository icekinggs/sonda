package servidor

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"time"

	"github.com/icekinggs/sonda/internal/dominio"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Endereço e HTTPS: liga o módulo de domínio (internal/dominio) às rotas e ao HTTPS ----------

// dominioAdaptador: o *dominio.Modulo no formato da interface Dominio das rotas.
type dominioAdaptador struct{ m *dominio.Modulo }

func (a dominioAdaptador) Estado() *telas.EstadoDominio { e := a.m.Estado(); return &e }

func (a dominioAdaptador) IPsDaMaquina() []telas.IPMaquina {
	out := []telas.IPMaquina{}
	for _, x := range dominio.IPsDaMaquina() {
		out = append(out, telas.IPMaquina{IP: x.IP, Rede: x.Rede})
	}
	return out
}

func (dominioAdaptador) NomeValido(n string) bool { return dominio.NomeValido(n) }
func (dominioAdaptador) SoInterno(n string) bool  { return dominio.SoInterno(n) }

func (a dominioAdaptador) Configurar(d DadosEndereco) error {
	return a.m.Configurar(dominio.Configuracao(d))
}

// AplicarTudo: se já houver uma tarefa rodando, não começa outra (a tela mostra a que está rodando).
func (a dominioAdaptador) AplicarTudo(quem string) { a.m.AplicarTudo(quem) }

func (a dominioAdaptador) Conferir(ctx context.Context) (*telas.ConferenciaDNS, error) {
	c := a.m.Conferir(ctx)
	return &c, nil
}

func (a dominioAdaptador) GerarCertificado(quem string) error  { return a.m.GerarCertificado(quem) }
func (a dominioAdaptador) ContinuarGratuito(quem string) error { return a.m.ContinuarGratuito(quem) }
func (a dominioAdaptador) CancelarManual() error               { a.m.CancelarManual(); return nil }

// moduloDominio: o módulo aberto pelo PrepararHTTPS (nil antes disso, como nos testes das rotas).
var moduloDominio *dominio.Modulo

func init() {
	// Renovação do gratuito e reapontar o DNS se o IP mudou: 1 minuto depois de subir e a cada 6 horas.
	rotinasExtras = append(rotinasExtras, func(ctx context.Context, s *Servidor) {
		m := moduloDominio
		if m == nil {
			return
		}
		espera := time.NewTimer(time.Minute)
		defer espera.Stop()
		select {
		case <-ctx.Done():
			return
		case <-espera.C:
			m.Rotina()
		}
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.Rotina()
			}
		}
	})
}

// PrepararHTTPS abre o módulo de domínio, liga as rotas de Endereço e HTTPS e devolve a configuração TLS
// do servidor (nil = HTTP). doConfig é o certificado do "https" do config.json (nil se não houver).
// O certificado próprio do domínio (dados/tls-sonda) tem prioridade e é trocado sem reiniciar quando
// um novo é instalado. Se a Sonda rodava em HTTP e ganhou certificado, reinicia para subir em HTTPS
// (quando há inicializador para subir de novo e nenhuma varredura rodando), como a versão em JavaScript.
func (s *Servidor) PrepararHTTPS(doConfig *tls.Certificate) *tls.Config {
	m := dominio.Abrir(dominio.Opcoes{Dir: s.D.Dir, Cofre: s.D.Cofre, Local: s.D.Local,
		Auditar: func(quem, acao, detalhe string) { s.D.Auditar(quem, acao, detalhe, "") }})
	moduloDominio = m
	ganchoDominio = dominioAdaptador{m}
	alertaCertificado = func() string {
		ate, ok := m.RenovacaoManualPendente()
		if !ok {
			return ""
		}
		return ate
	}

	var atual atomic.Pointer[tls.Certificate]
	if cert, chave, ok := m.TLSAtual(); ok {
		if c, err := tls.X509KeyPair(cert, chave); err == nil {
			atual.Store(&c)
		}
	}
	m.QuandoTrocarCertificado(func(cert, chave []byte) {
		c, err := tls.X509KeyPair(cert, chave)
		if err != nil {
			return
		}
		atual.Store(&c)
		if !s.HTTPS && ganchoAtualizador != nil && ganchoAtualizador.RodandoComInicializador() && s.r2Rodando() == 0 && s.Sair != nil {
			time.AfterFunc(1500*time.Millisecond, func() { s.Sair(Reiniciar) })
		}
	})
	if atual.Load() == nil && doConfig == nil {
		return nil
	}
	if !s.HTTPS { // só o certificado do domínio: sobe em HTTPS do mesmo jeito
		s.HTTPS = true
		s.cookie = "__Host-sonda"
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := atual.Load(); c != nil {
				return c, nil
			}
			return doConfig, nil
		},
	}
}
