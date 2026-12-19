package telas

import (
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Contas de falhas ----------

// Grupo: um tipo de falha da varredura, com todas as ocorrências (um "Falta CSP" em 23 páginas é uma falha).
type Grupo struct {
	ID    string
	Info  banco.Info
	Itens []banco.Achado
}

// Agrupar conta tipos de falha, como o relatório mostra; da mais grave para a menos grave.
func Agrupar(achados []banco.Achado) []Grupo {
	var grupos []Grupo
	pos := map[string]int{}
	for i := range achados {
		a := &achados[i]
		j, ok := pos[a.ID]
		if !ok {
			j = len(grupos)
			pos[a.ID] = j
			grupos = append(grupos, Grupo{ID: a.ID, Info: infoDe(a)})
		}
		grupos[j].Itens = append(grupos[j].Itens, *a)
	}
	sort.SliceStable(grupos, func(a, b int) bool { return nivelSev[grupos[a].Info.Sev] > nivelSev[grupos[b].Info.Sev] })
	return grupos
}

// contagem: tipos de falha por gravidade (todas as gravidades das regras, com zero).
func contagem(achados []banco.Achado) map[string]int {
	n := map[string]int{}
	for _, s := range regras.Atual().Gravidades {
		n[s] = 0
	}
	for _, g := range Agrupar(achados) {
		n[g.Info.Sev]++
	}
	return n
}

// ---------- Gestão de falhas ----------
// O tratamento vale por sistema e por tipo de falha. Falso positivo e risco aceito saem das contas.

// Estados: nome de cada estado do tratamento de uma falha.
var Estados = map[string]string{"aberta": "Aberta", "em_correcao": "Em correção", "risco_aceito": "Risco aceito", "falso_positivo": "Falso positivo"}

// OrdemEstados: a ordem em que os estados aparecem (o objeto do JavaScript tem ordem).
var OrdemEstados = []string{"aberta", "em_correcao", "risco_aceito", "falso_positivo"}

var seloEstadoClasse = map[string]string{"em_correcao": "selo--marca", "risco_aceito": "selo--contorno", "falso_positivo": "selo--contorno"}

func tratamentoDe(sid, fid string) *banco.Tratamento {
	if D == nil {
		return nil
	}
	return D.Tratamentos[sid][fid]
}

func desconsiderada(sid, fid string) bool {
	t := tratamentoDe(sid, fid)
	return t != nil && (t.Estado == "risco_aceito" || t.Estado == "falso_positivo")
}

// descartadaIA: a revisão pela IA julgou alarme falso (com o filtro ligado) e ninguém mandou manter.
func descartadaIA(v *banco.Varredura, fid string) bool {
	if v == nil || v.IA == nil {
		return false
	}
	o := v.IA.Triagem[fid]
	return o != nil && o.Descartada && o.MantidaPor == ""
}

// foraDasContas: desconsiderada pela equipe ou descartada pela IA.
func foraDasContas(v *banco.Varredura, fid string) bool {
	return desconsiderada(v.SistemaID, fid) || descartadaIA(v, fid)
}

// abertos: achados da varredura sem os desconsiderados (risco aceito, falso positivo, descartados pela IA).
func abertos(v *banco.Varredura) []banco.Achado {
	var l []banco.Achado
	for _, a := range v.Achados {
		if !foraDasContas(v, a.ID) {
			l = append(l, a)
		}
	}
	return l
}

func seloEstado(t *banco.Tratamento) string {
	if t == nil {
		return ""
	}
	return `<span class="selo ` + indef(seloEstadoClasse, t.Estado) + `">` + indef(Estados, t.Estado) + `</span>`
}

var reAncora = regexp.MustCompile(`[^a-z0-9_-]+`)

func ancora(id string) string { return "f-" + reAncora.ReplaceAllString(strings.ToLower(id), "-") }

// todas: as varreduras da Sonda, em ordem estável (no JavaScript, a ordem de leitura dos arquivos).
func todas() []*banco.Varredura {
	if D == nil {
		return nil
	}
	l := make([]*banco.Varredura, 0, len(D.Varreduras))
	for _, v := range D.Varreduras {
		l = append(l, v)
	}
	sort.Slice(l, func(a, b int) bool { return l[a].ID < l[b].ID })
	return l
}

// historicoAte: concluídas do sistema até a varredura v, da mais nova para a mais antiga.
func historicoAte(v *banco.Varredura) []*banco.Varredura {
	var l []*banco.Varredura
	for _, x := range todas() {
		if x.SistemaID == v.SistemaID && x.Situacao == "concluída" && x.Inicio <= v.Inicio {
			l = append(l, x)
		}
	}
	sort.SliceStable(l, func(a, b int) bool { return l[a].Inicio > l[b].Inicio })
	return l
}

func temAchado(v *banco.Varredura, fid string) bool {
	for _, a := range v.Achados {
		if a.ID == fid {
			return true
		}
	}
	return false
}

// abertaDesde: desde quando a falha aparece sem parar (volta nas concluídas enquanto ela continua lá).
func abertaDesde(hist []*banco.Varredura, v *banco.Varredura, fid string) string {
	desde := v.Inicio
	for _, x := range hist {
		if temAchado(x, fid) {
			desde = x.Inicio
		} else if x.ID != v.ID {
			break
		}
	}
	return desde
}

// Prazo para corrigir: Dias < 0 = atrasada.
type Prazo struct {
	Vence string `json:"vence"`
	Dias  int    `json:"dias"`
}

func prazoDias(sev string) int {
	if D == nil {
		return 0
	}
	return D.Preferencias.Prazos[sev]
}

// prazoDe: nil para gravidade sem prazo (info).
func prazoDe(sev, desde string, agora time.Time) *Prazo {
	dias := prazoDias(sev)
	if dias == 0 {
		return nil
	}
	d, _ := ms(desde)
	vence := d + float64(dias)*float64(dia/time.Millisecond)
	return &Prazo{Vence: isoJS(time.UnixMilli(int64(vence))), Dias: int(math.Ceil((vence - float64(agora.UnixMilli())) / float64(dia/time.Millisecond)))}
}

// foraDoPrazo: quantos tipos de falha abertos da varredura passaram do prazo.
func foraDoPrazo(v *banco.Varredura, agora time.Time) int {
	hist := historicoAte(v)
	n := 0
	for _, g := range Agrupar(abertos(v)) {
		if p := prazoDe(g.Info.Sev, abertaDesde(hist, v, g.ID), agora); p != nil && p.Dias < 0 {
			n++
		}
	}
	return n
}

// Nota de A a F pela última varredura concluída.
type Nota struct {
	Letra  string `json:"letra"`
	Motivo string `json:"motivo"`
}

var letras = []string{"A", "B", "C", "D", "E", "F"}
var baseNota = map[string]int{"crítica": 5, "alta": 3, "média": 2, "baixa": 1}

// NotaDe: a pior falha aberta define a letra; falha fora do prazo derruba uma letra.
// A nada aberto · B só baixas · C alguma média · D alguma alta · F alguma crítica · E = D com falha atrasada.
func NotaDe(v *banco.Varredura, agora time.Time) *Nota {
	if v == nil {
		return nil
	}
	n := contagem(abertos(v))
	pior := ""
	for _, k := range sev4 {
		if n[k] > 0 {
			pior = k
			break
		}
	}
	atrasadas := foraDoPrazo(v, agora)
	i := baseNota[pior]
	if atrasadas > 0 && pior != "crítica" {
		i++
	}
	if i > 5 {
		i = 5
	}
	motivo := "Nenhuma falha aberta"
	if pior != "" {
		motivo = "Pior falha aberta: " + minusc[pior][0]
	}
	if atrasadas > 0 {
		motivo += "; " + plural(atrasadas, "falha fora do prazo", "falhas fora do prazo")
	}
	return &Nota{Letra: letras[i], Motivo: motivo}
}

// SeloNota(nt, grande = false)
func SeloNota(nt *Nota, grande ...bool) string {
	if nt == nil {
		return ""
	}
	g := ""
	if len(grande) > 0 && grande[0] {
		g = " nota--grande"
	}
	return `<span class="nota nota--` + strings.ToLower(nt.Letra) + g + `" title="Nota ` + nt.Letra + `: ` + Esc(nt.Motivo) + `"><span class="visualmente-oculto">Nota </span>` + nt.Letra + `</span>`
}

func textoPrazo(p *Prazo) string {
	switch {
	case p.Dias < 0:
		return "atrasada há " + plural(-p.Dias, "dia", "dias")
	case p.Dias == 0:
		return "vence hoje"
	}
	return "faltam " + plural(p.Dias, "dia", "dias")
}

func soma4(n map[string]int) int {
	t := 0
	for _, k := range sev4 {
		t += n[k]
	}
	return t
}

// piorSev: a gravidade mais alta com alguma falha ("" se nenhuma).
func piorSev(n map[string]int) string {
	for _, k := range regras.Atual().Gravidades {
		if n[k] > 0 {
			return k
		}
	}
	return ""
}

// resumoContagem: "2 altas · 1 média" ou "nenhuma falha".
func resumoContagem(n map[string]int) string {
	var p []string
	for _, k := range sev4 {
		if n[k] != 0 {
			f := minusc[k][0]
			if n[k] > 1 {
				f = minusc[k][1]
			}
			p = append(p, strconv.Itoa(n[k])+" "+f)
		}
	}
	if len(p) == 0 {
		return "nenhuma falha"
	}
	return strings.Join(p, " · ")
}

// celulasContagem(n, vazio = false): as colunas de contagem de uma linha de tabela.
func celulasContagem(n map[string]int, vazio ...bool) string {
	vz := len(vazio) > 0 && vazio[0]
	var b strings.Builder
	for _, k := range sev4 {
		b.WriteString(`<td class="num coluna-g-movel">`)
		if vz {
			b.WriteString(`<span class="contagem-vazia">—</span>`)
		} else {
			c := "zero"
			if n[k] != 0 {
				c = cl[k]
			}
			b.WriteString(`<span class="contagem-g contagem-g--` + c + `">` + strconv.Itoa(n[k]) + `</span>`)
		}
		b.WriteString(`</td>`)
	}
	r := "—"
	if !vz {
		r = resumoContagem(n)
	}
	return b.String() + `<td class="coluna-g-resumo" data-rotulo="Falhas">` + r + `</td>`
}

var thContagem = func() string {
	curtos := map[string]string{"crítica": "Crít.", "alta": "Alta", "média": "Méd.", "baixa": "Baixa"}
	s := ""
	for _, k := range sev4 {
		s += `<th scope="col" class="num"><span class="marcador-g marcador-g--` + cl[k] + `"></span>` + curtos[k] + `</th>`
	}
	return s
}()

// concluidas: varreduras concluídas do sistema, da mais antiga para a mais nova.
func concluidas(lista []*banco.Varredura, sid string) []*banco.Varredura {
	var l []*banco.Varredura
	for _, v := range lista {
		if v.SistemaID == sid && v.Situacao == "concluída" {
			l = append(l, v)
		}
	}
	sort.SliceStable(l, func(a, b int) bool { return l[a].Inicio < l[b].Inicio })
	return l
}

// fase: "Testando parâmetros (14 de 52)" → nome, detalhe, feito, total (Feito/Total = -1 sem números).
type fase struct {
	Nome, Detalhe string
	Feito, Total  int
}

var (
	reFase       = regexp.MustCompile(`^(.*?)\s*\((.*)\)$`)
	reSeInstalad = regexp.MustCompile(` \(se instalado\)$`)
	reFeito      = regexp.MustCompile(`^(\d+) de (\d+)$`)
	reLocal      = regexp.MustCompile(`^([A-Z]+) (\S+)\s+·\s+parâmetro "(.*)"$`)
)

func lerFase(f string) fase {
	m := reFase.FindStringSubmatch(f)
	nome, d := f, ""
	if m != nil {
		nome, d = m[1], m[2]
	}
	r := fase{Nome: reSeInstalad.ReplaceAllString(nome, ""), Detalhe: d, Feito: -1, Total: -1}
	if d == "se instalado" {
		r.Detalhe = ""
	}
	if n := reFeito.FindStringSubmatch(d); n != nil {
		r.Feito, _ = strconv.Atoi(n[1])
		r.Total, _ = strconv.Atoi(n[2])
	}
	return r
}

// local de um achado: "GET https://x/busca  ·  parâmetro "q"" → método, url, parâmetro.
type localAchado struct{ Metodo, URL, Param string }

func lerLocal(url string) localAchado {
	if m := reLocal.FindStringSubmatch(url); m != nil {
		return localAchado{m[1], m[2], m[3]}
	}
	return localAchado{URL: url}
}

var situacoes = map[string][2]string{
	"rodando": {"Rodando", ""}, "concluída": {"Concluída", "ok"}, "cancelada": {"Cancelada", "proibido"},
	"falhou": {"Falhou", "x"}, "interrompida": {"Interrompida", "pausa"},
}
var clSit = map[string]string{"rodando": "rodando", "concluída": "concluida", "cancelada": "cancelada", "falhou": "falhou", "interrompida": "interrompida"}

// selo(sit, texto = nome da situação, extra = "")
func selo(sit string, opc ...string) string {
	texto := ou(opc, 0, situacoes[sit][0])
	sinal := `<span class="pulso" aria-hidden="true"></span>`
	if sit != "rodando" {
		sinal = ic(situacoes[sit][1])
	}
	return `<span class="situacao situacao--` + indef(clSit, sit) + ou(opc, 1, "") + `">` + sinal + texto + `</span>`
}

func detalheSituacao(v *banco.Varredura) string {
	switch v.Situacao {
	case "rodando":
		f := lerFase(v.Fase)
		if f.Detalhe != "" {
			return f.Nome + " · " + f.Detalhe
		}
		return f.Nome
	case "concluída":
		if v.Fim != "" {
			return duracao(v.Inicio, v.Fim)
		}
		return ""
	case "cancelada":
		if v.Fim != "" {
			return "às " + hora(v.Fim)
		}
		return ""
	case "falhou":
		if strings.TrimSpace(string(v.Paginas)) == "0" {
			return "Nenhuma página respondeu"
		}
		return fatia16(v.Erro, 60)
	}
	return "Sonda reiniciou"
}

func comSituacao(v *banco.Varredura) string {
	return `<span>` + selo(v.Situacao) + `<span class="situacao-detalhe">` + Esc(detalheSituacao(v)) + `</span></span>`
}

// loginOk: entrou no sistema e a sessão não caiu.
func loginOk(v *banco.Varredura) bool {
	if !v.Logado {
		return false
	}
	var s *struct {
		Ok bool `json:"ok"`
	}
	if len(v.Sessao) == 0 || json.Unmarshal(v.Sessao, &s) != nil || s == nil {
		return true
	}
	return s.Ok
}

var seloLogado = `<span class="selo selo--marca">` + ic("logado") + `logado</span>`
