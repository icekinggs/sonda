package telas

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Datas: reproduzem o toLocaleString('pt-BR') do Node no fuso da Sonda e o toISOString.

const dia = 24 * time.Hour

var (
	fusosMu sync.Mutex
	fusos   = map[string]*time.Location{}
)

// local: o fuso da Sonda (preferência do admin ou o padrão), sem travar D.Mu (quem chama já segura).
func local() *time.Location {
	nome := ""
	if D != nil {
		nome = D.Preferencias.Fuso
	}
	if nome == "" {
		nome = banco.FusoPadrao()
	}
	fusosMu.Lock()
	defer fusosMu.Unlock()
	if l, ok := fusos[nome]; ok {
		return l
	}
	l, err := time.LoadLocation(nome)
	if err != nil {
		l = time.UTC
	}
	fusos[nome] = l
	return l
}

// lerData: o new Date(texto) do JavaScript para os formatos que a Sonda grava.
// Sem fuso no texto: só data é UTC; data e hora é hora local (como no JavaScript).
func lerData(s string) (time.Time, bool) {
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04Z07:00"} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, true
	}
	for _, f := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(f, s, local()); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ms: milissegundos desde 1970 (o getTime do JavaScript); ok = false para data inválida.
func ms(s string) (float64, bool) {
	t, ok := lerData(s)
	if !ok {
		return 0, false
	}
	return float64(t.UnixMilli()), true
}

// isoJS: o toISOString do JavaScript (UTC, com milissegundos).
func isoJS(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func doisDig(n int) string { return fmt.Sprintf("%02d", n) }

// formatar no fuso da Sonda; "Invalid Date" como o JavaScript quando a data não é válida.
func formatar(iso string, f func(t time.Time) string) string {
	t, ok := lerData(iso)
	if !ok {
		return "Invalid Date"
	}
	return f(t.In(local()))
}

// dataCompleta: "09/12/2026 14:30" (vazio sem data).
func dataCompleta(iso string) string {
	if iso == "" {
		return ""
	}
	return formatar(iso, func(t time.Time) string {
		return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) + "/" + strconv.Itoa(t.Year()) + " " + doisDig(t.Hour()) + ":" + doisDig(t.Minute())
	})
}

// diaMes: "09/12".
func diaMes(iso string) string {
	return formatar(iso, func(t time.Time) string { return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) })
}

// hora: "14:30".
func hora(iso string) string {
	return formatar(iso, func(t time.Time) string { return doisDig(t.Hour()) + ":" + doisDig(t.Minute()) })
}

// diaHora: "09/12 14:30".
func diaHora(iso string) string {
	return formatar(iso, func(t time.Time) string {
		return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) + " " + doisDig(t.Hour()) + ":" + doisDig(t.Minute())
	})
}

// dataCurta: o toLocaleDateString('pt-BR'): "09/12/2026".
func dataCurta(iso string) string {
	return formatar(iso, func(t time.Time) string {
		return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) + "/" + strconv.Itoa(t.Year())
	})
}

// relativa: "há 5 min", "há 2 dias".
func relativa(iso string, agora time.Time) string {
	t, ok := ms(iso)
	if !ok {
		return "há NaN dias"
	}
	s := (float64(agora.UnixMilli()) - t) / 1000
	if s < 0 {
		s = 0
	}
	switch {
	case s < 60:
		return "há " + strconv.Itoa(int(arred(s))) + " s"
	case s < 3600:
		return "há " + strconv.Itoa(int(arred(s/60))) + " min"
	case s < 86400:
		return "há " + strconv.Itoa(int(arred(s/3600))) + " h"
	}
	return "há " + plural(int(arred(s/86400)), "dia", "dias")
}

// quando(iso, extra = ""): data relativa com a completa ao lado (o CSS escolhe qual mostrar).
func quando(agora time.Time, iso string, extra ...string) string {
	if iso == "" {
		return `<span class="texto-3">—</span>`
	}
	return `<time class="data` + ou(extra, 0, "") + `" datetime="` + Esc(iso) + `"><span class="data-relativa">` + relativa(iso, agora) + `</span><span class="data-completa">` + dataCompleta(iso) + `</span></time>`
}

// duracao: "menos de 1 min", "12 min", "1 h 5 min".
func duracao(a, b string) string {
	ta, _ := ms(a)
	tb, _ := ms(b)
	min := int(arred((tb - ta) / 60000))
	if min < 1 {
		return "menos de 1 min"
	}
	if min < 60 {
		return strconv.Itoa(min) + " min"
	}
	return strconv.Itoa(min/60) + " h " + strconv.Itoa(min%60) + " min"
}

// paraCampoData: data ISO → valor de <input type="datetime-local"> no fuso da Sonda.
func paraCampoData(iso string) string {
	if iso == "" {
		return ""
	}
	t, ok := lerData(iso)
	if !ok {
		return "NaN-NaN-NaNTNaN:NaN"
	}
	t = t.In(local())
	return fmt.Sprintf("%d-%02d-%02dT%02d:%02d", t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute())
}
