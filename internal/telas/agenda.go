package telas

import (
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Agenda e avisos ----------

// DiasSemana: domingo = 0, como o getDay do JavaScript.
var DiasSemana = []string{"domingo", "segunda", "terça", "quarta", "quinta", "sexta", "sábado"}

// horaMin: "HH:MM" → horas e minutos.
func horaMin(t string) (int, int) {
	p := strings.SplitN(t, ":", 2)
	h, _ := strconv.Atoi(p[0])
	m := 0
	if len(p) > 1 {
		m, _ = strconv.Atoi(p[1])
	}
	return h, m
}

func diaDe(a *banco.Agenda) int {
	if a.Dia == nil {
		return 0
	}
	return *a.Dia
}

// ProximaExecucao: próxima execução depois de "depois", na hora local da Sonda.
// Agenda: freq diaria | semanal (dia = dia da semana) | mensal (dia do mês), hora "HH:MM".
// Faz passo a passo o que o JavaScript faz com setDate/setMonth (dia 31 em mês curto avança, igual).
func ProximaExecucao(a *banco.Agenda, depois time.Time) time.Time {
	loc := local()
	h, m := horaMin(a.Hora)
	t := depois.In(loc)
	d := time.Date(t.Year(), t.Month(), t.Day(), h, m, 0, 0, loc)
	// com: troca ano/mês/dia mantendo a hora (como os setters do JavaScript, com estouro de data).
	com := func(x time.Time, ano int, mes time.Month, dia int) time.Time {
		return time.Date(ano, mes, dia, x.Hour(), x.Minute(), x.Second(), x.Nanosecond(), loc)
	}
	switch a.Freq {
	case "semanal":
		d = com(d, d.Year(), d.Month(), d.Day()+(diaDe(a)-int(d.Weekday())+7)%7)
		if !d.After(depois) {
			d = com(d, d.Year(), d.Month(), d.Day()+7)
		}
	case "mensal":
		d = com(d, d.Year(), d.Month(), diaDe(a))
		if !d.After(depois) {
			d = com(d, d.Year(), d.Month(), 1)
			d = com(d, d.Year(), d.Month()+1, d.Day())
			d = com(d, d.Year(), d.Month(), diaDe(a))
		}
	default:
		if !d.After(depois) {
			d = com(d, d.Year(), d.Month(), d.Day()+1)
		}
	}
	return d
}

func minutos(t string) int { h, m := horaMin(t); return h*60 + m }

// BloqueadoEm: o horário proibido do sistema ({ de, ate }, pode virar a meia-noite) inclui d?
func BloqueadoEm(s *banco.Sistema, d time.Time) bool {
	if s == nil || s.Bloqueio == nil {
		return false
	}
	t := d.In(local())
	m := t.Hour()*60 + t.Minute()
	de, ate := minutos(s.Bloqueio.De), minutos(s.Bloqueio.Ate)
	if de <= ate {
		return m >= de && m < ate
	}
	return m >= de || m < ate
}

// TextoBloqueio: "não testa das 08:00 às 18:00".
func TextoBloqueio(b *banco.Faixa) string { return "não testa das " + b.De + " às " + b.Ate }

// EmManutencao: a janela de manutenção ({ de, ate, motivo } em ISO) inclui d? Nada de varredura nem aviso nela.
// A agenda não muda: a varredura que caiu dentro da janela roda uma vez quando ela acaba.
func EmManutencao(s *banco.Sistema, d time.Time) bool {
	if s == nil || s.Manutencao == nil {
		return false
	}
	de, ok1 := ms(s.Manutencao.De)
	ate, ok2 := ms(s.Manutencao.Ate)
	t := float64(d.UnixMilli())
	return ok1 && ok2 && de <= t && t < ate
}

// ManutencaoFutura: há janela de manutenção marcada para depois de d.
func ManutencaoFutura(s *banco.Sistema, d time.Time) bool {
	if s == nil || s.Manutencao == nil {
		return false
	}
	de, ok := ms(s.Manutencao.De)
	return ok && de > float64(d.UnixMilli())
}

// FimManutencao: "09/12 18:00".
func FimManutencao(m *banco.Manutencao) string { return diaHora(m.Ate) }

// Impedimento: por que o sistema não pode ser testado em d (ou "" se pode).
func Impedimento(s *banco.Sistema, d time.Time) string {
	if EmManutencao(s, d) {
		motivo := ""
		if s.Manutencao.Motivo != "" {
			motivo = " (" + s.Manutencao.Motivo + ")"
		}
		return s.Nome + " está em manutenção até " + diaHora(s.Manutencao.Ate) + motivo + ". Nada é testado nesse período."
	}
	if BloqueadoEm(s, d) {
		return s.Nome + " não pode ser testado agora: o cadastro proíbe varreduras das " + s.Bloqueio.De + " às " + s.Bloqueio.Ate + "."
	}
	return ""
}

// ProximaDoSistema: próxima varredura agendada (nil sem agenda).
func ProximaDoSistema(s *banco.Sistema) *time.Time {
	if s.Agenda == nil {
		return nil
	}
	base := s.Agenda.Ultima
	if base == "" {
		base = s.Agenda.Desde
	}
	t, _ := lerData(base)
	p := ProximaExecucao(s.Agenda, t)
	return &p
}

// DescricaoAgenda: "todo dia, 03:00", "toda segunda, 03:00", "todo dia 5, 03:00".
func DescricaoAgenda(a *banco.Agenda) string {
	var s string
	switch a.Freq {
	case "diaria":
		s = "todo dia"
	case "semanal":
		d := diaDe(a)
		if d == 0 || d == 6 {
			s = "todo "
		} else {
			s = "toda "
		}
		if d >= 0 && d < len(DiasSemana) {
			s += DiasSemana[d]
		} else {
			s += "undefined"
		}
	default:
		if a.Dia == nil {
			s = "todo dia undefined"
		} else {
			s = "todo dia " + strconv.Itoa(*a.Dia)
		}
	}
	return s + ", " + a.Hora
}

func rotuloSev(sev string) string {
	if r, ok := Rotulo[sev]; ok {
		return r
	}
	return sev
}

// Nova: falha que apareceu nesta varredura e não estava na anterior.
type Nova struct {
	Sev     string // rótulo ("Alta")
	Titulo  string
	Paginas int // páginas diferentes onde aparece
	ID      string
	Info    banco.Info
	Itens   []banco.Achado
}

// anteriorDe: a concluída anterior do mesmo sistema (nil se não há).
func anteriorDe(v *banco.Varredura) *banco.Varredura {
	for _, x := range historicoAte(v) {
		if x.ID != v.ID {
			return x
		}
	}
	return nil
}

// NovasDaVarredura(v, minimo = 'baixa'): falhas novas em relação à concluída anterior do mesmo sistema
// (sem as desconsideradas), da gravidade mínima para cima.
func NovasDaVarredura(v *banco.Varredura, minimo ...string) []Nova {
	min := ou(minimo, 0, "baixa")
	antes := map[string]bool{}
	if ant := anteriorDe(v); ant != nil {
		for _, a := range ant.Achados {
			antes[a.ID] = true
		}
	}
	nMin, okMin := nivelSev[min]
	var r []Nova
	for _, g := range Agrupar(abertos(v)) {
		n, ok := nivelSev[g.Info.Sev]
		if antes[g.ID] || !ok || !okMin || n < nMin {
			continue
		}
		urls := map[string]bool{}
		for _, i := range g.Itens {
			urls[i.URL] = true
		}
		r = append(r, Nova{Sev: rotuloSev(g.Info.Sev), Titulo: g.Info.Titulo, Paginas: len(urls), ID: g.ID, Info: g.Info, Itens: g.Itens})
	}
	return r
}

func perfilOu(p string) string {
	if p == "" {
		return "padrao"
	}
	return p
}

// SumiramNaVarredura: falhas que estavam na concluída anterior do sistema e não apareceram nesta
// (só com o mesmo perfil, para comparar igual com igual).
func SumiramNaVarredura(v *banco.Varredura) []string {
	ant := anteriorDe(v)
	if ant == nil || perfilOu(ant.Perfil) != perfilOu(v.Perfil) {
		return []string{}
	}
	agora := map[string]bool{}
	for _, a := range v.Achados {
		agora[a.ID] = true
	}
	r := []string{}
	visto := map[string]bool{}
	for _, a := range ant.Achados {
		if !visto[a.ID] && !agora[a.ID] {
			r = append(r, a.ID)
		}
		visto[a.ID] = true
	}
	return r
}

// Atrasada: falha aberta que passou do prazo.
type Atrasada struct {
	Sev    string `json:"sev"` // rótulo ("Alta")
	Titulo string `json:"titulo"`
	Dias   int    `json:"dias"` // dias de atraso
}

// AtrasadasDoSistema: as atrasadas da varredura mais recente de um sistema.
type AtrasadasDoSistema struct {
	Sistema   string     `json:"sistema"`
	SistemaID string     `json:"sistemaId"`
	Varredura string     `json:"varredura"`
	Itens     []Atrasada `json:"itens"`
}

// ultimaConcluida: a concluída mais recente do sistema (nil se não há).
func ultimaConcluida(sid string) *banco.Varredura {
	var u *banco.Varredura
	for _, x := range todas() {
		if x.SistemaID == sid && x.Situacao == "concluída" && (u == nil || x.Inicio > u.Inicio) {
			u = x
		}
	}
	return u
}

// AtrasadasPorSistema: falhas atrasadas na varredura mais recente de cada sistema.
func AtrasadasPorSistema(sistemas []*banco.Sistema, agora time.Time) []AtrasadasDoSistema {
	r := []AtrasadasDoSistema{}
	for _, s := range sistemas {
		v := ultimaConcluida(s.ID)
		if v == nil {
			continue
		}
		hist := historicoAte(v)
		var itens []Atrasada
		for _, g := range Agrupar(abertos(v)) {
			if p := prazoDe(g.Info.Sev, abertaDesde(hist, v, g.ID), agora); p != nil && p.Dias < 0 {
				itens = append(itens, Atrasada{Sev: rotuloSev(g.Info.Sev), Titulo: g.Info.Titulo, Dias: -p.Dias})
			}
		}
		if len(itens) > 0 {
			r = append(r, AtrasadasDoSistema{Sistema: s.Nome, SistemaID: s.ID, Varredura: v.ID, Itens: itens})
		}
	}
	return r
}
