package servidor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// IP de quem acessa. Atrás do proxy da Cloudflare, a conexão vem dela e o IP real chega no cabeçalho
// CF-Connecting-IP. Só confia nesse cabeçalho se a conexão vier mesmo dos endereços da Cloudflare:
// de qualquer outro lugar ele poderia ser forjado para escapar do bloqueio de login.

type redesCF struct {
	mu     sync.RWMutex
	faixas []netip.Prefix
}

func novasRedes(listas ...[]string) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range listas {
		for _, c := range l {
			if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

func (r *redesCF) contem(ip netip.Addr) bool {
	ip = ip.Unmap()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.faixas {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *redesCF) trocar(f []netip.Prefix) {
	r.mu.Lock()
	r.faixas = f
	r.mu.Unlock()
}

var cloudflare = func() *redesCF {
	s := regras.ServicosExternos()
	return &redesCF{faixas: novasRedes(s.Cloudflare.IPv4, s.Cloudflare.IPv6)}
}()

// atualizarIpsCloudflare baixa a lista publicada pela Cloudflare. Se falhar, fica a lista atual.
func atualizarIpsCloudflare(ctx context.Context) {
	ctx, fim := context.WithTimeout(ctx, 20*time.Second)
	defer fim()
	req, _ := http.NewRequestWithContext(ctx, "GET", regras.Endereco("cloudflareIps"), nil)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	defer r.Body.Close()
	var j struct {
		Success bool `json:"success"`
		Result  struct {
			IPv4 []string `json:"ipv4_cidrs"`
			IPv6 []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if json.NewDecoder(r.Body).Decode(&j) == nil && j.Success && len(j.Result.IPv4) > 0 {
		cloudflare.trocar(novasRedes(j.Result.IPv4, j.Result.IPv6))
	}
}

// enderecoDireto: o IP da conexão (sem o prefixo ::ffff: de IPv4 em IPv6).
func enderecoDireto(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	return host
}

func daCloudflare(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && cloudflare.contem(a)
}

func ipDe(req *http.Request) string {
	direto := enderecoDireto(req)
	real := strings.TrimSpace(req.Header.Get("CF-Connecting-IP"))
	if _, err := netip.ParseAddr(real); err == nil && daCloudflare(direto) {
		return real
	}
	return direto
}

func ipLocal(ip string) bool { return ip == "127.0.0.1" || ip == "::1" }

// ---------- Limite de tentativas ----------
// 8 erros em 15 minutos bloqueiam (por IP e por usuário).

type Tentativas struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func novasTentativas() *Tentativas { return &Tentativas{m: map[string][]time.Time{}} }

func (t *Tentativas) Bloqueado(chaves ...string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	agora := time.Now()
	for _, k := range chaves {
		n := 0
		for _, x := range t.m[k] {
			if agora.Sub(x) < 15*time.Minute {
				n++
			}
		}
		if n >= 8 {
			return true
		}
	}
	return false
}

func (t *Tentativas) Errou(chaves ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, k := range chaves {
		l := append(t.m[k], time.Now())
		if len(l) > 20 {
			l = l[len(l)-20:]
		}
		t.m[k] = l
	}
}

func (t *Tentativas) Limpar(chave string) {
	t.mu.Lock()
	delete(t.m, chave)
	t.mu.Unlock()
}
