package motor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/icekinggs/sonda/internal/regras"
)

// CookieNavegador: cookie posto no navegador antes de visitar (formato do Network.setCookies).
type CookieNavegador struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}

// ChamadaNavegador: uma chamada de API (XHR/fetch) que o JavaScript da página fez.
type ChamadaNavegador struct {
	Metodo string
	URL    string
	Corpo  string // "" = sem corpo
	Tipo   string // Content-Type
}

// PaginaNavegador: a página como ficou depois do JavaScript rodar.
type PaginaNavegador struct {
	URL  string
	HTML string
}

type OpcoesNavegar struct {
	Paginas  []string
	Cookies  []CookieNavegador
	Inseguro bool
	// Dentro: o endereço é do sistema (as chamadas de fora são ignoradas). nil = tudo conta.
	Dentro func(*url.URL) bool
	// AoVisitar: antes de abrir cada página (para mostrar o andamento).
	AoVisitar func(url string)
}

type ResultadoNavegar struct {
	Ok       bool
	Detalhe  string
	Chamadas []ChamadaNavegador
	Links    []string
	HTMLs    []PaginaNavegador
}

func m3Plural(n int, um, varios string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, um)
	}
	return fmt.Sprintf("%d %s", n, varios)
}

// Navegar abre o navegador, visita as páginas e devolve os links, o HTML montado e as chamadas de API que o
// JavaScript fez. Cancelado o ctx, para de abrir páginas e devolve o que já viu.
func Navegar(ctx context.Context, op OpcoesNavegar) ResultadoNavegar {
	rn := regras.Navegador()
	var mu sync.Mutex
	chaves := map[string]bool{}
	var chamadas []ChamadaNavegador
	var links []string
	vistos := map[string]bool{}
	var htmls []PaginaNavegador

	nav, err := AbrirNavegador(ctx, op.Inseguro)
	if err != nil {
		return ResultadoNavegar{Detalhe: m3MensagemErro(err, "Não consegui usar o navegador: ")}
	}
	defer nav.Fechar()
	sessao := nav.Sessao()
	nav.AoEvento(func(ev EventoNavegador) {
		if ev.Sessao != sessao || ev.Metodo != "Network.requestWillBeSent" {
			return
		}
		var p struct {
			Type    string `json:"type"`
			Request struct {
				URL      string            `json:"url"`
				Method   string            `json:"method"`
				PostData string            `json:"postData"`
				Headers  map[string]string `json:"headers"`
			} `json:"request"`
		}
		if json.Unmarshal(ev.Params, &p) != nil || !slices.Contains(rn.TiposChamada, p.Type) {
			return
		}
		u, err := url.Parse(p.Request.URL)
		if err != nil || u.Scheme == "" || (op.Dentro != nil && !op.Dentro(u)) {
			return
		}
		tipo := ""
		for k, v := range p.Request.Headers {
			if strings.EqualFold(k, "Content-Type") {
				tipo = v
			}
		}
		k := p.Request.Method + " " + u.String()
		mu.Lock()
		defer mu.Unlock()
		if !chaves[k] && len(chamadas) < rn.MaxChamadas {
			chaves[k] = true
			chamadas = append(chamadas, ChamadaNavegador{Metodo: p.Request.Method, URL: u.String(), Corpo: p.Request.PostData, Tipo: tipo})
		}
	})
	terminar := func(abertas int) ResultadoNavegar {
		mu.Lock()
		defer mu.Unlock()
		sem := ""
		if nav.SemSandbox() {
			sem = " (sem a sandbox, que o servidor não permitiu)"
		}
		return ResultadoNavegar{Ok: true,
			Detalhe: fmt.Sprintf("%s no navegador%s; %s de API encontradas.",
				m3Plural(abertas, "página aberta", "páginas abertas"), sem, m3Plural(len(chamadas), "chamada", "chamadas")),
			Chamadas: slices.Clone(chamadas), Links: links, HTMLs: htmls}
	}

	// Nada de sair, apagar ou excluir enquanto navega.
	if _, err := nav.Comando(ctx, "Network.setBlockedURLs", map[string]any{"urls": rn.BloqueadasNavegando}); err != nil {
		return ResultadoNavegar{Detalhe: m3MensagemErro(err, "Não consegui usar o navegador: ")}
	}
	if len(op.Cookies) > 0 {
		if _, err := nav.Comando(ctx, "Network.setCookies", map[string]any{"cookies": op.Cookies}); err != nil {
			return ResultadoNavegar{Detalhe: m3MensagemErro(err, "Não consegui usar o navegador: ")}
		}
	}
	abertas := 0
	for _, pagina := range op.Paginas {
		if ctx.Err() != nil {
			break
		}
		if op.AoVisitar != nil {
			op.AoVisitar(pagina)
		}
		nav.EsperarCarga(ctx, func() error {
			_, err := nav.Comando(ctx, "Page.navigate", map[string]any{"url": pagina})
			return err
		}, m3Ms(rn.Tempos.CargaMs))
		abertas++
		if m3Dormir(ctx, m3Ms(rn.Tempos.DepoisDeAbrirMs)) != nil { // as chamadas de API que a tela faz logo depois de abrir
			break
		}
		var r struct {
			L []string `json:"l"`
			H string   `json:"h"`
			U string   `json:"u"`
		}
		if v := nav.AvaliarTexto(ctx, rn.ScriptPagina); v != "" && json.Unmarshal([]byte(v), &r) == nil {
			for _, l := range r.L {
				if !vistos[l] {
					vistos[l] = true
					links = append(links, l)
				}
			}
			htmls = append(htmls, PaginaNavegador{URL: r.U, HTML: r.H})
		}
	}
	return terminar(abertas)
}

// m3MensagemErro: a mensagem pronta (ErroNavegador) ou o prefixo com o erro técnico.
func m3MensagemErro(err error, prefixo string) string {
	if e, ok := err.(*ErroNavegador); ok {
		return e.Msg
	}
	return prefixo + err.Error()
}
