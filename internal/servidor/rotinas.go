package servidor

import (
	"context"
	"net"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// TokenInstalacao: o código do primeiro acesso (vazio depois de instalar).
func (s *Servidor) TokenInstalacao() string {
	s.instalacao.Lock()
	defer s.instalacao.Unlock()
	return s.instalacao.token
}

// Rotinas em segundo plano. Cada recurso portado acrescenta as suas em rotinasExtras.
var rotinasExtras []func(ctx context.Context, s *Servidor)

func (s *Servidor) Rotinas(ctx context.Context) {
	go func() {
		atualizarIpsCloudflare(ctx)
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				atualizarIpsCloudflare(ctx)
			}
		}
	}()
	for _, r := range rotinasExtras {
		go r(ctx, s)
	}
}

// Ao desligar: o que estava rodando fica como interrompido (para não ficar "rodando" para sempre).
var aoDesligar []func(s *Servidor)

func (s *Servidor) Desligar() {
	for _, f := range aoDesligar {
		f(s)
	}
	s.sessoes.Gravar()
}

// FiltroCloudflare: com "só pela Cloudflare" ligado, corta na hora a conexão que não vem dela
// (a própria máquina sempre pode).
func FiltroCloudflare(ln net.Listener, d *banco.Dados) net.Listener {
	return &filtro{Listener: ln, d: d}
}

type filtro struct {
	net.Listener
	d *banco.Dados
}

func (f *filtro) Accept() (net.Conn, error) {
	for {
		c, err := f.Listener.Accept()
		if err != nil {
			return nil, err
		}
		f.d.Mu.RLock()
		so := f.d.Config.SoCloudflare
		f.d.Mu.RUnlock()
		if !so {
			return c, nil
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if ip := (&net.IPAddr{IP: net.ParseIP(host)}).IP; ip != nil {
			h := ip.String()
			if ip4 := ip.To4(); ip4 != nil {
				h = ip4.String()
			}
			if ipLocal(h) || daCloudflare(h) {
				return c, nil
			}
		}
		c.Close()
	}
}
