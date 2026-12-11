package servidor

// ---------- Diário da varredura: o que ela está fazendo agora ----------
//
// Só na memória e só enquanto a varredura roda: as últimas linhas (requisições e mudanças de etapa) para a
// tela de andamento. Nada vai para o disco. Valores de parâmetros com cara de segredo saem mascarados.

import (
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/telas"
)

const (
	diarioMax    = 300
	diarioMaxURL = 240
)

type diarioVarredura struct {
	mu     sync.Mutex
	linhas []telas.LinhaDiario // as mais antigas primeiro
	total  int                 // requisições desde o começo
	etapa  string
}

var diarios = struct {
	sync.Mutex
	m map[string]*diarioVarredura
}{m: map[string]*diarioVarredura{}}

func init() {
	telas.DiarioDe = func(id string) ([]telas.LinhaDiario, int) {
		diarios.Lock()
		d := diarios.m[id]
		diarios.Unlock()
		if d == nil {
			return nil, 0
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		return append([]telas.LinhaDiario(nil), d.linhas...), d.total
	}
}

func diarioNovo(id string) *diarioVarredura {
	d := &diarioVarredura{}
	diarios.Lock()
	diarios.m[id] = d
	diarios.Unlock()
	return d
}

func diarioFim(id string) {
	diarios.Lock()
	delete(diarios.m, id)
	diarios.Unlock()
}

func (d *diarioVarredura) anotar(l telas.LinhaDiario) {
	l.Em = time.Now()
	d.mu.Lock()
	d.linhas = append(d.linhas, l)
	if len(d.linhas) > diarioMax {
		d.linhas = append(d.linhas[:0], d.linhas[len(d.linhas)-diarioMax:]...)
	}
	d.mu.Unlock()
}

func (d *diarioVarredura) fase(f string) {
	nome := telas.NomeDaFase(f)
	d.mu.Lock()
	mudou := nome != d.etapa
	d.etapa = nome
	d.mu.Unlock()
	if mudou && nome != "" {
		d.anotar(telas.LinhaDiario{Fase: nome})
	}
}

func (d *diarioVarredura) pedido(metodo, endereco string, status int, duracao time.Duration) {
	d.mu.Lock()
	d.total++
	d.mu.Unlock()
	d.anotar(telas.LinhaDiario{Metodo: metodo, URL: diarioEndereco(endereco), Status: status, Ms: int(duracao.Milliseconds())})
}

var diarioSegredos = []string{"senha", "pass", "pwd", "token", "secret", "segredo", "chave", "key", "auth", "session", "sessao", "jwt", "code", "otp"}

// diarioEndereco: o endereço sem usuário e senha, com valores de parâmetros sensíveis trocados por ***.
func diarioEndereco(e string) string {
	u, err := url.Parse(e)
	if err != nil {
		return diarioCortar(e)
	}
	u.User = nil
	if u.RawQuery != "" {
		var partes []string
		for _, p := range strings.Split(u.RawQuery, "&") {
			nome, _, tem := strings.Cut(p, "=")
			n := strings.ToLower(nome)
			if dec, err := url.QueryUnescape(nome); err == nil {
				n = strings.ToLower(dec)
			}
			if tem {
				for _, s := range diarioSegredos {
					if strings.Contains(n, s) {
						p = nome + "=***"
						break
					}
				}
			}
			partes = append(partes, p)
		}
		u.RawQuery = strings.Join(partes, "&")
	}
	return diarioCortar(u.String())
}

func diarioCortar(s string) string {
	if r := []rune(s); len(r) > diarioMaxURL {
		return string(r[:diarioMaxURL]) + "…"
	}
	return s
}
