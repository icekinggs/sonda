package telas

import (
	"math"
	"sort"
	"time"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Evolução e relatório executivo ----------

const diaMs = float64(dia / time.Millisecond)

// venceEm: quando vence (ms) o prazo de uma falha aberta desde "desde"; ok = false para info (sem prazo).
func venceEm(sev, desde string) (float64, bool) {
	d := prazoDias(sev)
	if d == 0 {
		return 0, false
	}
	t, ok := ms(desde)
	if !ok {
		return 0, false
	}
	return t + float64(d)*diaMs, true
}

// Corrigida: falha que estava aberta na varredura anterior e sumiu nesta.
type Corrigida struct {
	Sev    string `json:"sev"`
	Titulo string `json:"titulo"`
	Desde  string `json:"desde"`
	Em     string `json:"em"`
	Dias   int    `json:"dias"` // dias que levou para corrigir
}

// Ponto: uma varredura concluída do sistema na evolução.
type Ponto struct {
	V          *banco.Varredura
	N          map[string]int // abertas por gravidade
	Corrigidas []Corrigida
	Novas      int
	Atrasadas  int // atrasadas naquele dia
}

// EvolucaoDoSistema: uma linha por varredura concluída do sistema (da mais antiga para a mais nova):
// abertas por gravidade, novas, corrigidas (sumiram da varredura) e atrasadas naquele dia.
func EvolucaoDoSistema(sid string, lista []*banco.Varredura) []Ponto {
	feitas := concluidas(lista, sid)
	r := make([]Ponto, 0, len(feitas))
	for i, v := range feitas {
		var ant *banco.Varredura
		if i > 0 {
			ant = feitas[i-1]
		}
		hist := historicoAte(v)
		fimOuInicio := v.Fim
		if fimOuInicio == "" {
			fimOuInicio = v.Inicio
		}
		quandoMs, okQuando := ms(fimOuInicio)
		grupos := Agrupar(abertos(v))
		idsAgora := map[string]bool{}
		for _, a := range v.Achados {
			idsAgora[a.ID] = true
		}
		p := Ponto{V: v, N: contagem(abertos(v)), Corrigidas: []Corrigida{}}
		if ant != nil {
			idsAnt := map[string]bool{}
			for _, a := range ant.Achados {
				idsAnt[a.ID] = true
			}
			histAnt := historicoAte(ant)
			for _, g := range Agrupar(abertos(ant)) {
				if idsAgora[g.ID] {
					continue
				}
				desde := abertaDesde(histAnt, ant, g.ID)
				a, _ := ms(v.Inicio)
				b, _ := ms(desde)
				dias := int(math.Max(0, arred((a-b)/diaMs)))
				p.Corrigidas = append(p.Corrigidas, Corrigida{Sev: g.Info.Sev, Titulo: g.Info.Titulo, Desde: desde, Em: v.Inicio, Dias: dias})
			}
			for _, g := range grupos {
				if !idsAnt[g.ID] {
					p.Novas++
				}
			}
		}
		for _, g := range grupos {
			if t, ok := venceEm(g.Info.Sev, abertaDesde(hist, v, g.ID)); ok && t != 0 && okQuando && t < quandoMs {
				p.Atrasadas++
			}
		}
		r = append(r, p)
	}
	return r
}

// media: Math.round da média (nil para lista vazia).
func media(l []int) *int {
	if len(l) == 0 {
		return nil
	}
	t := 0
	for _, x := range l {
		t += x
	}
	m := int(arred(float64(t) / float64(len(l))))
	return &m
}

// noPrazo: corrigida dentro do prazo da gravidade (sem prazo definido, conta como no prazo).
func noPrazo(x Corrigida) bool {
	d := prazoDias(x.Sev)
	return d == 0 || x.Dias <= d
}

// Tempo: tempo de correção de um grupo de falhas corrigidas.
type Tempo struct {
	N       int             `json:"n"`
	Media   *int            `json:"media"`
	Mediana *int            `json:"mediana"`
	Maior   *int            `json:"maior"`
	NoPrazo int             `json:"noPrazo"`
	PorSev  map[string]*int `json:"porSev"` // média por gravidade (crítica, alta, média, baixa)
}

func tempoCorrecao(l []Corrigida) Tempo {
	dias := make([]int, len(l))
	for i, x := range l {
		dias[i] = x.Dias
	}
	sort.Ints(dias)
	t := Tempo{N: len(l), Media: media(dias), PorSev: map[string]*int{}}
	if len(dias) > 0 {
		md, mx := dias[(len(dias)-1)/2], dias[len(dias)-1]
		t.Mediana, t.Maior = &md, &mx
	}
	for _, x := range l {
		if noPrazo(x) {
			t.NoPrazo++
		}
	}
	for _, k := range sev4 {
		var d []int
		for _, x := range l {
			if x.Sev == k {
				d = append(d, x.Dias)
			}
		}
		t.PorSev[k] = media(d)
	}
	return t
}

// ItemExecutivo: um sistema no resumo executivo. SemDados = nenhuma varredura concluída (o resto fica vazio).
type ItemExecutivo struct {
	S            *banco.Sistema
	SemDados     bool
	Ult          *banco.Varredura
	N            map[string]int
	NBase        map[string]int // nil = sem varredura antes do período
	Varreduras   int
	Novas        int
	Corrigidas   []Corrigida
	T            Tempo
	Atrasadas    int
	DiasSemTeste int
}

// GrupoResponsavel: sistemas de um mesmo responsável, com o tempo de correção juntos.
type GrupoResponsavel struct {
	Nome       string // "" = sem responsável
	Sistemas   []string
	Corrigidas []Corrigida
	Atrasadas  int
	T          Tempo
}

var ordemPtBR = collate.New(language.BrazilianPortuguese)

// CorrecaoPorResponsavel agrupa os sistemas por responsável (nome ou 1º e-mail); quem não tem fica por último.
func CorrecaoPorResponsavel(com []*ItemExecutivo) []GrupoResponsavel {
	var grupos []*GrupoResponsavel
	pos := map[string]int{}
	for _, x := range com {
		nome := ""
		if r := x.S.Responsavel; r != nil {
			nome = r.Nome
			if nome == "" && len(r.Emails) > 0 {
				nome = r.Emails[0]
			}
		}
		j, ok := pos[nome]
		if !ok {
			j = len(grupos)
			pos[nome] = j
			grupos = append(grupos, &GrupoResponsavel{Nome: nome, Sistemas: []string{}, Corrigidas: []Corrigida{}})
		}
		g := grupos[j]
		g.Sistemas = append(g.Sistemas, x.S.Nome)
		g.Corrigidas = append(g.Corrigidas, x.Corrigidas...)
		g.Atrasadas += x.Atrasadas
	}
	r := make([]GrupoResponsavel, len(grupos))
	for i, g := range grupos {
		g.T = tempoCorrecao(g.Corrigidas)
		r[i] = *g
	}
	mediaOu := func(m *int) int {
		if m == nil {
			return -1
		}
		return *m
	}
	sort.SliceStable(r, func(i, j int) bool {
		a, b := r[i], r[j]
		if (a.Nome == "") != (b.Nome == "") {
			return a.Nome != ""
		}
		if ma, mb := mediaOu(a.T.Media), mediaOu(b.T.Media); ma != mb {
			return ma > mb
		}
		if a.Atrasadas != b.Atrasadas {
			return a.Atrasadas > b.Atrasadas
		}
		return ordemPtBR.CompareString(a.Nome, b.Nome) < 0
	})
	return r
}

// Resumo: o resumo executivo de todos os sistemas nos últimos Dias.
type Resumo struct {
	Dias         int
	Inicio       string // ISO do começo do período
	Itens        []*ItemExecutivo
	Com          []*ItemExecutivo // só os que têm dados
	N            map[string]int
	NBase        map[string]int // nil = nenhum sistema tinha varredura antes do período
	Varreduras   int
	Novas        int
	Corrigidas   int
	TempoMedio   *int
	T            Tempo
	Responsaveis []GrupoResponsavel
	Atrasadas    int
	Pontos       []AtrasadasDoSistema
}

// ResumoExecutivo: situação atual de cada sistema, a do começo do período e o que mudou nos últimos "dias" (o padrão do JavaScript é 30).
func ResumoExecutivo(sistemas []*banco.Sistema, lista []*banco.Varredura, dias int, agora time.Time) Resumo {
	agoraMs := float64(agora.UnixMilli())
	inicio := isoJS(time.UnixMilli(int64(agoraMs - float64(dias)*diaMs)))
	r := Resumo{Dias: dias, Inicio: inicio, Itens: []*ItemExecutivo{}, Com: []*ItemExecutivo{}}
	for _, s := range sistemas {
		pontos := EvolucaoDoSistema(s.ID, lista)
		if len(pontos) == 0 {
			r.Itens = append(r.Itens, &ItemExecutivo{S: s, SemDados: true})
			continue
		}
		ult := pontos[len(pontos)-1]
		var base *Ponto
		x := &ItemExecutivo{S: s, Ult: ult.V, N: ult.N, Corrigidas: []Corrigida{}}
		for i := range pontos {
			p := &pontos[i]
			if p.V.Inicio <= inicio {
				base = p
				continue
			}
			x.Varreduras++
			x.Novas += p.Novas
			for _, c := range p.Corrigidas {
				if _, ok := minusc[c.Sev]; ok {
					x.Corrigidas = append(x.Corrigidas, c)
				}
			}
		}
		if base != nil {
			x.NBase = base.N
		}
		x.T = tempoCorrecao(x.Corrigidas)
		x.Atrasadas = foraDoPrazo(ult.V, agora)
		fimOuInicio := ult.V.Fim
		if fimOuInicio == "" {
			fimOuInicio = ult.V.Inicio
		}
		t, _ := ms(fimOuInicio)
		x.DiasSemTeste = int(math.Floor((agoraMs - t) / diaMs))
		r.Itens = append(r.Itens, x)
		r.Com = append(r.Com, x)
	}
	somar := func(campo func(*ItemExecutivo) map[string]int) map[string]int {
		n := map[string]int{}
		for _, k := range sev4 {
			n[k] = 0
			for _, x := range r.Com {
				n[k] += campo(x)[k]
			}
		}
		return n
	}
	r.N = somar(func(x *ItemExecutivo) map[string]int { return x.N })
	for _, x := range r.Com {
		if x.NBase != nil {
			r.NBase = somar(func(x *ItemExecutivo) map[string]int { return x.NBase })
			break
		}
	}
	corrigidas := []Corrigida{}
	for _, x := range r.Com {
		r.Varreduras += x.Varreduras
		r.Novas += x.Novas
		r.Atrasadas += x.Atrasadas
		corrigidas = append(corrigidas, x.Corrigidas...)
	}
	r.Corrigidas = len(corrigidas)
	d := make([]int, len(corrigidas))
	for i, c := range corrigidas {
		d[i] = c.Dias
	}
	r.TempoMedio = media(d)
	r.T = tempoCorrecao(corrigidas)
	r.Responsaveis = CorrecaoPorResponsavel(r.Com)
	r.Pontos = AtrasadasPorSistema(sistemas, agora)
	return r
}

// TextoResumo: título e linhas do resumo, para os avisos do mês.
type TextoResumo struct {
	Titulo string   `json:"titulo"`
	Linhas []string `json:"linhas"`
}

// TextoExecutivo: texto curto do resumo executivo.
// Com nome, é o resumo de um sistema só (para o responsável).
func TextoExecutivo(r Resumo, nome ...string) TextoResumo {
	total := soma4(r.N)
	n := ou(nome, 0, "")
	var t TextoResumo
	if n != "" {
		t.Titulo = n + ": resumo dos últimos " + itoa(r.Dias) + " dias, " + plural(total, "falha aberta", "falhas abertas")
	} else {
		t.Titulo = "Resumo dos últimos " + itoa(r.Dias) + " dias: " + plural(total, "falha aberta", "falhas abertas") + " em " + plural(len(r.Com), "sistema", "sistemas")
	}
	l := plural(r.Corrigidas, "falha corrigida", "falhas corrigidas")
	if r.TempoMedio != nil {
		l += " (em média " + plural(*r.TempoMedio, "dia", "dias") + " para corrigir)"
	}
	l += ", " + plural(r.Novas, "nova", "novas") + ", " + plural(r.Atrasadas, "atrasada", "atrasadas") + "."
	t.Linhas = []string{l}
	for _, x := range r.Com {
		s := "• " + x.S.Nome + ": " + resumoContagem(x.N)
		if x.NBase != nil {
			s += " (eram " + itoa(soma4(x.NBase)) + ")"
		}
		if x.Atrasadas > 0 {
			s += ", " + plural(x.Atrasadas, "atrasada", "atrasadas")
		}
		t.Linhas = append(t.Linhas, s)
	}
	return t
}
