package servidor

import (
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Ajudantes das rotas de avisos, chamados, integrações, backup, configurações e auditoria.

// r3Num: como Number(texto) do JavaScript ("" vira 0; inválido = NaN).
func r3Num(t string) float64 {
	t = strings.TrimFunc(t, unicode.IsSpace)
	if t == "" {
		return 0
	}
	if strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X") {
		if n, err := strconv.ParseUint(t[2:], 16, 64); err == nil {
			return float64(n)
		}
		return math.NaN()
	}
	switch t {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if strings.ContainsAny(t, "xXpPnN_") { // ParseFloat aceita formatos que o Number não aceita
		return math.NaN()
	}
	n, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return math.NaN()
	}
	return n
}

// r3Inteiro: o número é inteiro (Number.isInteger) e cabe em int.
func r3Inteiro(n float64) (int, bool) {
	if math.IsNaN(n) || math.IsInf(n, 0) || n != math.Trunc(n) || math.Abs(n) > 1e15 {
		return 0, false
	}
	return int(n), true
}

var reUUID = regexp.MustCompile(`^[0-9a-f-]{36}$`)

func r3UUIDOuVazio(x string) string {
	if reUUID.MatchString(x) {
		return x
	}
	return ""
}

var reHostBase = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,260}$`)

// r3BaseDe: o endereço da Sonda como quem acessa vê.
func (s *Servidor) r3BaseDe(req *http.Request) string {
	esquema := "http"
	if s.HTTPS {
		esquema = "https"
	}
	h := req.Host
	if !reHostBase.MatchString(h) {
		h = "localhost"
	}
	return esquema + "://" + h
}

// r3Local: o fuso da Sonda (não chamar segurando s.D.Mu).
func (s *Servidor) r3Local() *time.Location { return s.D.Local() }

func r3LerISO(iso string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return time.Time{}
	}
	return t
}

// r3DataHora: "09/12 14:30" (o dataHora do JavaScript).
func r3DataHora(iso string, loc *time.Location) string {
	return r3LerISO(iso).In(loc).Format("02/01 15:04")
}

// r3DataBR: "09/12/2026" (toLocaleDateString('pt-BR')).
func r3DataBR(t time.Time, loc *time.Location) string { return t.In(loc).Format("02/01/2006") }

// r3DataHoraBR: "09/12/2026, 14:30:05" (toLocaleString('pt-BR')).
func r3DataHoraBR(t time.Time, loc *time.Location) string {
	return t.In(loc).Format("02/01/2006, 15:04:05")
}

func r3Plural(n int, um, varios string) string {
	if n == 1 {
		return "1 " + um
	}
	return strconv.Itoa(n) + " " + varios
}

func r3Sistema(d *banco.Dados, id string) *banco.Sistema {
	for _, x := range d.Sistemas {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// r3ComInicializador: há quem suba a Sonda de novo quando ela sai com o código Reiniciar.
// Sem o atualizador portado, vale o main: ele preenche Sair e é quem reinicia.
func (s *Servidor) r3ComInicializador() bool {
	if ganchoAtualizador != nil {
		return ganchoAtualizador.RodandoComInicializador()
	}
	return s.Sair != nil
}

// r3Rodando: varreduras em andamento.
func (s *Servidor) r3Rodando() int { return varredurasRodando(s) }

// r3Tela responde uma tela montada com a trava de leitura segura.
func (s *Servidor) r3Tela(w http.ResponseWriter, status int, montar func() string, extra ...[2]string) {
	s.D.Mu.RLock()
	html := montar()
	s.D.Mu.RUnlock()
	s.Responder(w, status, html, extra...)
}

// r3Ctx: o contexto da tela com aviso/erro/formulário.
func r3Ctx(p *Pedido, aviso, erro string, form map[string]string) telas.Ctx {
	c := p.C
	if aviso != "" {
		c.Aviso = aviso
	}
	if erro != "" {
		c.Erro = erro
	}
	if form != nil {
		c.Form = form
	}
	return c
}
