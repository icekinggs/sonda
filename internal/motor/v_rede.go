package motor

import (
	"context"
	"net"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// Onde o sistema fica: muda só os testes que dependem disso (e-mail do domínio, texto da porta aberta).
const (
	RedeInterna = "interna"
	RedeExterna = "externa"
)

// redeInterna: marcado no cadastro, ou descoberto (uma vez por varredura) pelos IPs do endereço.
func (v *varredura) redeInterna() bool {
	v.redeUma.Do(func() {
		switch v.op.Rede {
		case RedeInterna:
			v.interna = true
		case RedeExterna:
			v.interna = false
		default:
			v.interna = EnderecoInterno(v.ctx, v.inicio.Hostname())
		}
	})
	return v.interna
}

// EnderecoInterno: todos os IPs do nome são de rede interna (10.x, 172.16-31.x, 192.168.x, fc00::/7, local).
// Não resolveu = trata como internet (melhor testar a mais do que deixar de testar).
func EnderecoInterno(ctx context.Context, host string) bool {
	host = m2Host(host)
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ctx, fim := context.WithTimeout(ctx, time.Duration(max(regras.Rede().Email.DnsTempoMs, 1000))*time.Millisecond)
		defer fim()
		end, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return false
		}
		for _, e := range end {
			ips = append(ips, e.IP)
		}
	}
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			return false
		}
	}
	return true
}
