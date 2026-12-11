package servidor

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/icekinggs/sonda/internal/motor"
	"github.com/icekinggs/sonda/internal/telas"
)

// r2TelaBase: GET /atualizacoes/base, as falhas conhecidas que a varredura procura (filtro pela URL).
func (s *Servidor) r2TelaBase(w http.ResponseWriter, p *Pedido, c telas.Ctx) {
	q := p.Req.URL.Query()
	comps := motor.ComponentesDaBase()
	filtro := telas.FiltroBase{Busca: strings.TrimSpace(q.Get("busca")), Pagina: q.Get("pagina")}
	if utf8.RuneCountInString(filtro.Busca) > 80 {
		filtro.Busca = string([]rune(filtro.Busca)[:80])
	}
	for _, c := range comps {
		if c.Chave == q.Get("comp") {
			filtro.Comp = c.Chave
		}
	}
	if telas.SevValida(q.Get("sev")) {
		filtro.Sev = q.Get("sev")
	}
	if q.Get("exploradas") == "sim" {
		filtro.Exploradas = "sim"
	}
	o := telas.OpcoesBase{Componentes: comps, Filtro: filtro, Estado: telas.EstadoBase{Falhou: []string{}}}
	if b := ganchoBaseFalhas; b != nil {
		o.Estado = b.Estado()
	}
	s.D.Mu.RLock()
	o.Automatica = s.D.Preferencias.BaseFalhas == nil || !s.D.Preferencias.BaseFalhas.Desligada
	html := telas.TelaBase(&c, o)
	s.D.Mu.RUnlock()
	s.Responder(w, 200, html)
}
