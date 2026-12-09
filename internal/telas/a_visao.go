package telas

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- 04 Visão geral ----------

// aBarra: uma barra do gráfico de falhas abertas (uma semana ou uma varredura).
type aBarra struct {
	Rotulo string
	N      map[string]int
	Tem    bool
}

func aGraficoSemanas(semanas []aBarra) string {
	maior := math.Inf(-1)
	for _, s := range semanas {
		maior = math.Max(maior, float64(soma4(s.N)))
	}
	topo := math.Max(10, math.Ceil(maior/10)*10)
	y := func(v float64) string { return aFixo(196-v/topo*174, 1) }
	larg := 598 / float64(len(semanas))
	var b strings.Builder
	b.WriteString(`<line class="base" x1="34" x2="632" y1="196" y2="196"/><text class="eixo" x="26" y="200" text-anchor="end">0</text>`)
	for _, g := range []float64{topo / 2, topo} {
		yg, _ := strconv.ParseFloat(y(g), 64)
		b.WriteString(`<line class="grade" x1="34" x2="632" y1="` + y(g) + `" y2="` + y(g) + `"/><text class="eixo" x="26" y="` + aNum(yg+4) + `" text-anchor="end">` + aNum(g) + `</text>`)
	}
	for i, s := range semanas {
		cx := aFixo(34+larg*(float64(i)+0.5), 1)
		cxn, _ := strconv.ParseFloat(cx, 64)
		x := aFixo(cxn-23, 1)
		t := soma4(s.N)
		base := 196.0
		segs := ""
		for _, k := range sev4 {
			h := float64(s.N[k]) / topo * 174
			if h == 0 {
				continue
			}
			alt := h - 2
			if base == 196 {
				alt = h
			}
			segs += `<rect class="m-` + cl[k] + `" x="` + x + `" y="` + aFixo(base-h, 1) + `" width="46" height="` + aFixo(alt, 1) + `"/>`
			base -= h
		}
		b.WriteString(`<g class="segmento"><title>` + s.Rotulo + `: ` + itoa(t) + ` falhas abertas — ` + resumoContagem(s.N) + `</title>` + segs + `</g>`)
		if s.Tem {
			b.WriteString(`<text class="rotulo-valor" x="` + cx + `" y="` + aFixo(base-7, 1) + `" text-anchor="middle">` + itoa(t) + `</text>`)
		}
		atual := ""
		if i == len(semanas)-1 {
			atual = " atual"
		}
		b.WriteString(`<text class="eixo` + atual + `" x="` + cx + `" y="214" text-anchor="middle">` + s.Rotulo + `</text>`)
	}
	return `<svg class="grafico" viewBox="0 0 640 232" role="img" aria-labelledby="graf-evolucao">` + b.String() + `</svg>`
}

func aMinigrafico(nome string, totais []int) string {
	mx := 1
	for _, t := range totais {
		mx = max(mx, t)
	}
	n := len(totais)
	pts := make([][2]string, n)
	txt := make([]string, n)
	for i, t := range totais {
		x := 84.0
		if n != 1 {
			x = 4 + float64(i)*80/float64(n-1)
		}
		pts[i] = [2]string{aFixo(x, 1), aFixo(20-float64(t)/float64(mx)*14, 1)}
		txt[i] = itoa(t)
	}
	rot := Esc(nome) + `: falhas por varredura, ` + strings.Join(txt, ", ")
	linha := ""
	if n > 1 {
		p := make([]string, n)
		for i, x := range pts {
			p[i] = x[0] + "," + x[1]
		}
		linha = `<polyline class="linha-tendencia" points="` + strings.Join(p, " ") + `"/>`
	}
	circ := ""
	for _, p := range pts[:n-1] {
		circ += `<circle class="ponto" cx="` + p[0] + `" cy="` + p[1] + `" r="1.6"/>`
	}
	ult := pts[n-1]
	return `<svg class="minigrafico grafico" viewBox="0 0 88 24" role="img" aria-label="` + rot + `"><title>` + rot + `</title>` + linha + circ + `<circle class="ponto-final" cx="` + ult[0] + `" cy="` + ult[1] + `" r="3"/></svg>`
}

func aTendencia(agora, antes map[string]int) string {
	d := soma4(agora) - soma4(antes)
	switch {
	case d < 0:
		return `<span class="tendencia tendencia--melhor">` + ic("desce") + itoa(-d) + ` a menos</span>`
	case d > 0:
		return `<span class="tendencia tendencia--pior">` + ic("sobe") + itoa(d) + ` a mais</span>`
	}
	return `<span class="tendencia tendencia--igual">` + ic("traco") + `igual</span>`
}

// OpVisaoGeral: os dados da visão geral.
type OpVisaoGeral struct {
	Sistemas []*banco.Sistema
	Lista    []*banco.Varredura // todas as varreduras (a ordem conta para as que estão rodando)
	Nomes    map[string]string  // id de quem iniciou → nome
}

type aLinhaSistema struct {
	s              *banco.Sistema
	feitas         []*banco.Varredura
	ult, ant       *banco.Varredura
	n, nAnt        map[string]int
	atrasadas      int
	ultimaQualquer *banco.Varredura
	rodando        bool
}

func aFimOuInicio(v *banco.Varredura) string {
	if v.Fim != "" {
		return v.Fim
	}
	return v.Inicio
}

var aLegenda = func() string {
	s := ""
	for _, k := range sev4 {
		s += `<span class="legenda-item"><svg class="legenda-amostra" viewBox="0 0 8 8" aria-hidden="true"><rect class="m-` + cl[k] + `" width="8" height="8" rx="2"/></svg>` + Rotulo[k] + `</span>`
	}
	return s
}()

// TelaVisaoGeral: situação de cada sistema pela última varredura concluída.
func TelaVisaoGeral(c Ctx, o OpVisaoGeral) string {
	agora := c.Agora
	agoraMs := float64(agora.UnixMilli())
	admin := c.U.Papel == "admin"
	lista := o.Lista
	linhas := make([]*aLinhaSistema, 0, len(o.Sistemas))
	for _, s := range o.Sistemas {
		l := &aLinhaSistema{s: s, feitas: concluidas(lista, s.ID)}
		if k := len(l.feitas); k > 0 {
			l.ult = l.feitas[k-1]
			if k > 1 {
				l.ant = l.feitas[k-2]
			}
		}
		var doSis []*banco.Varredura
		for _, v := range lista {
			if v.SistemaID == s.ID {
				doSis = append(doSis, v)
				if v.Situacao == "rodando" {
					l.rodando = true
				}
			}
		}
		sort.SliceStable(doSis, func(a, b int) bool { return doSis[a].Inicio > doSis[b].Inicio })
		if len(doSis) > 0 {
			l.ultimaQualquer = doSis[0]
		}
		if l.ult != nil {
			l.n = contagem(abertos(l.ult))
			l.atrasadas = foraDoPrazo(l.ult, agora)
		}
		if l.ant != nil {
			l.nAnt = contagem(abertos(l.ant))
		}
		linhas = append(linhas, l)
	}
	var comDados []*aLinhaSistema
	for _, l := range linhas {
		if l.n != nil {
			comDados = append(comDados, l)
		}
	}
	var rodando []*banco.Varredura
	for _, v := range lista {
		if v.Situacao == "rodando" {
			rodando = append(rodando, v)
		}
	}
	novaVarredura := `<a class="botao botao--primario" href="/varreduras">` + ic("play") + `Nova varredura</a>`
	opcoesSis := ""
	for _, s := range o.Sistemas {
		opcoesSis += `<option value="` + s.ID + `">` + Esc(s.Nome) + `</option>`
	}
	opcoesGrav := ""
	for _, k := range sev4 {
		sel, txt := "", " ou mais grave"
		if k == "baixa" {
			sel, txt = " selected", " (todas)"
		}
		opcoesGrav += `<option value="` + k + `"` + sel + `>` + Rotulo[k] + txt + `</option>`
	}
	exportar := `<details class="confirmar menu-acoes exportar-falhas"><summary class="botao botao--secundario">Planilha de falhas` + ic("baixo", "icone--14") + `</summary>
<div class="confirmar-caixa menu-acoes-caixa"><form class="formulario formulario--compacto" method="get" action="/falhas.csv">
  <div class="campo"><label class="campo-rotulo" for="exp-sistema">Sistema</label><span class="selecao"><select class="entrada" id="exp-sistema" name="sistema"><option value="">Todos</option>` + opcoesSis + `</select>` + ic("baixo") + `</span></div>
  <div class="campo"><label class="campo-rotulo" for="exp-grav">Gravidade</label><span class="selecao"><select class="entrada" id="exp-grav" name="gravidade">` + opcoesGrav + `</select>` + ic("baixo") + `</span></div>
  <label class="caixa-selecao"><input type="checkbox" name="situacao" value="todas"><span class="caixa-selecao-texto">Incluir falso positivo e risco aceito</span></label>
  <button class="botao botao--primario botao--bloco" type="submit">` + ic("baixar") + `Baixar planilha</button>
  <p class="minimo texto-3">Abre no Excel. Uma linha por tipo de falha, da última varredura de cada sistema.</p>
</form></div></details>`
	topo := cabecalho("Visão geral", opCabecalho{Sub: "Situação de cada sistema pela última varredura concluída.", Acoes: exportar + `<a class="botao botao--secundario" href="/executivo">` + ic("imprimir") + `Relatório executivo</a>` + novaVarredura})
	if len(comDados) == 0 {
		titulo, texto, acoes := "Nenhum sistema cadastrado", "Peça a um administrador para cadastrar os sistemas da empresa.", ""
		if admin {
			texto = "A Sonda só testa endereços cadastrados. Cadastre os sistemas da empresa para começar."
			acoes = `<a class="botao botao--primario" href="/sistemas/novo">` + ic("mais") + `Cadastrar sistema</a>`
		}
		if len(o.Sistemas) > 0 {
			titulo, texto, acoes = "Nenhuma varredura concluída ainda", "A visão geral mostra a situação de cada sistema pela última varredura concluída. Rode a primeira para ver os números aqui.", novaVarredura
		}
		bloco := ""
		if len(rodando) > 0 {
			bloco = aBlocoRodando(rodando, o.Nomes, agora)
		}
		return Layout("Visão geral", topo+avisos(&c)+`<div class="vazio"><span class="vazio-icone">`+ic("painel")+`</span>
<h2 class="vazio-titulo">`+titulo+`</h2>
<p class="vazio-texto">`+texto+`</p>
<div class="acoes">`+acoes+`</div></div>
`+bloco, &c, "visao", "")
	}
	// Totais: soma da última concluída de cada sistema
	total := map[string]int{}
	maxSev := 1
	for _, k := range sev4 {
		for _, l := range comDados {
			total[k] += l.n[k]
		}
		maxSev = max(maxSev, total[k])
	}
	// Semanas: o que estava aberto no fim de cada uma das últimas 6 semanas
	abertoEm := func(data string) (map[string]int, bool) {
		n := map[string]int{}
		for _, k := range sev4 {
			n[k] = 0
		}
		tem := false
		for _, l := range linhas {
			var v *banco.Varredura
			for _, x := range l.feitas {
				if aFimOuInicio(x) <= data {
					v = x
				}
			}
			if v != nil {
				tem = true
				m := contagem(abertos(v))
				for _, k := range sev4 {
					n[k] += m[k]
				}
			}
		}
		return n, tem
	}
	semanas := make([]aBarra, 0, 6)
	for _, i := range []int{5, 4, 3, 2, 1, 0} {
		d := isoJS(time.UnixMilli(int64(agoraMs - float64(i)*7*864e5)))
		rot := "hoje"
		if i != 0 {
			rot = diaMes(d)
		}
		n, tem := abertoEm(d)
		semanas = append(semanas, aBarra{rot, n, tem})
	}
	antes := semanas[4]
	dTotal := soma4(total) - soma4(antes.N)
	atrasadas := 0
	for _, l := range comDados {
		atrasadas += l.atrasadas
	}
	var tb strings.Builder
	tb.WriteString(`<table class="tabela tabela--densa"><thead><tr><th scope="col">Semana</th>`)
	for _, k := range sev4 {
		tb.WriteString(`<th scope="col" class="num">` + Rotulo[k] + `</th>`)
	}
	tb.WriteString(`<th scope="col" class="num">Total</th></tr></thead><tbody>`)
	for _, s := range semanas {
		tb.WriteString(`<tr><th scope="row">` + s.Rotulo + `</th>`)
		for _, k := range sev4 {
			tb.WriteString(`<td class="num">` + itoa(s.N[k]) + `</td>`)
		}
		tb.WriteString(`<td class="num forte">` + itoa(soma4(s.N)) + `</td></tr>`)
	}
	tb.WriteString(`</tbody></table>`)

	peso := func(l *aLinhaSistema) int64 {
		if l.n == nil {
			return -1
		}
		var t int64
		for i, k := range sev4 {
			t += int64(l.n[k]) * int64(math.Pow(1000, float64(3-i)))
		}
		return t
	}
	ordenadas := append([]*aLinhaSistema(nil), linhas...)
	sort.SliceStable(ordenadas, func(a, b int) bool { return peso(ordenadas[a]) > peso(ordenadas[b]) })
	linhaSistema := func(l *aLinhaSistema) string {
		s, ult, ant, n, nAnt := l.s, l.ult, l.ant, l.n, l.nAnt
		dias := 0.0
		if ult != nil {
			t, _ := ms(aFimOuInicio(ult))
			dias = (agoraMs - t) / 864e5
		}
		falhouDepois := l.ultimaQualquer != nil && l.ultimaQualquer.Situacao == "falhou" && (ult == nil || l.ultimaQualquer.Inicio > ult.Inicio)
		criticas := ""
		if n != nil && nAnt != nil && n["crítica"] != nAnt["crítica"] {
			pior := ""
			if n["crítica"] > nAnt["crítica"] {
				pior = " tendencia-sub--pior"
			}
			criticas = `<span class="tendencia-sub` + pior + `">críticas: ` + itoa(nAnt["crítica"]) + ` → ` + itoa(n["crítica"]) + `</span>`
		}
		nome := `<span class="nome">` + Esc(s.Nome) + `</span>`
		if ult != nil {
			nome = `<a href="/varreduras/` + ult.ID + `">` + Esc(s.Nome) + `</a>`
		}
		logado := ""
		if ult != nil && loginOk(ult) {
			logado = seloLogado
		}
		rod := ""
		if l.rodando {
			rod = selo("rodando", "Rodando agora", " minimo")
		}
		quandoUlt := `<span class="texto-3">nenhuma ainda</span>`
		if ult != nil {
			quandoUlt = quando(agora, aFimOuInicio(ult))
		}
		if dias > 30 {
			quandoUlt += `<span class="atraso">` + ic("aviso") + `Sem teste há ` + itoa(int(math.Floor(dias))) + ` dias</span>`
		}
		if l.atrasadas != 0 {
			quandoUlt += `<span class="atraso atraso--erro">` + ic("relogio") + plural(l.atrasadas, "falha fora do prazo", "falhas fora do prazo") + `</span>`
		}
		if falhouDepois {
			quandoUlt += `<span class="minimo texto-3">Última tentativa falhou em ` + diaMes(l.ultimaQualquer.Inicio) + ` · <a href="/varreduras/` + l.ultimaQualquer.ID + `">ver motivo</a></span>`
		}
		tend := ""
		if n != nil {
			if ant != nil {
				tend = aTendencia(n, nAnt) + `<span class="tendencia-sub">que em ` + diaMes(ant.Inicio) + `</span>` + criticas
			} else {
				tend = `<span class="tendencia tendencia--igual">` + ic("traco") + `Primeira varredura</span>`
			}
		}
		mini := ""
		if n != nil {
			f := l.feitas
			if len(f) > 5 {
				f = f[len(f)-5:]
			}
			tot := make([]int, len(f))
			for i, v := range f {
				tot[i] = soma4(contagem(abertos(v)))
			}
			mini = `<a class="link-evolucao" href="/evolucao/` + s.ID + `" title="Ver a evolução de ` + Esc(s.Nome) + `">` + aMinigrafico(s.Nome, tot) + `<span class="visualmente-oculto">Ver a evolução</span></a>`
		}
		nCel := n
		if nCel == nil {
			nCel = map[string]int{}
		}
		return `<tr>
  <td class="celula-topo"><div class="celula-principal"><div class="celula-linha">` + SeloNota(NotaDe(ult, agora)) + nome + logado + `</div><span class="endereco">` + Esc(semProtocolo(s.URL)) + `</span>` + rod + `</div></td>
  <td data-rotulo="Última concluída"><div class="celula-principal">` + quandoUlt + `</div></td>
  ` + celulasContagem(nCel, n == nil) + `
  <td data-rotulo="Tendência"><div class="celula-principal">` + tend + `</div></td>
  <td data-rotulo="Últimas varreduras">` + mini + `</td>
</tr>`
	}
	// Críticas e altas: da última concluída de cada sistema e das que estão rodando
	type recente struct {
		v  *banco.Varredura
		g  Grupo
		em string
	}
	var recentes []recente
	fontes := append([]*banco.Varredura(nil), rodando...)
	for _, l := range comDados {
		fontes = append(fontes, l.ult)
	}
	for _, v := range fontes {
		for _, g := range Agrupar(abertos(v)) {
			if g.Info.Sev == "crítica" || g.Info.Sev == "alta" {
				em := aFimOuInicio(v)
				if v.Situacao == "rodando" {
					em = isoJS(agora)
				}
				recentes = append(recentes, recente{v, g, em})
			}
		}
	}
	sort.SliceStable(recentes, func(a, b int) bool {
		na, nb := nivelSev[recentes[a].g.Info.Sev], nivelSev[recentes[b].g.Info.Sev]
		if na != nb {
			return na > nb
		}
		return recentes[a].em > recentes[b].em
	})
	itemRecente := func(r recente) string {
		l := lerLocal(r.g.Itens[0].URL)
		caminho := l.URL
		if p, ok := aCaminhoURL(l.URL); ok {
			caminho = p
		}
		lado := relativa(r.em, agora)
		if r.v.Situacao == "rodando" {
			lado = selo("rodando", "ao vivo", " minimo")
		}
		param, mais := "", ""
		if l.Param != "" {
			param = ` · "` + Esc(l.Param) + `"`
		}
		if len(r.g.Itens) > 1 {
			mais = ` e mais ` + itoa(len(r.g.Itens)-1)
		}
		return `<li><a class="linha-item" href="/varreduras/` + r.v.ID + `">` + gravidade(r.g.Info.Sev) + `<span class="linha-item-titulo">` + Esc(r.g.Info.Titulo) + `</span><span class="linha-item-lado">` + lado + `</span><span class="linha-item-sub">` + Esc(r.v.Sistema) + ` · <span class="mono">` + Esc(caminho) + param + mais + `</span></span></a></li>`
	}

	var tend string
	switch {
	case !antes.Tem:
		tend = `<span class="pequeno texto-3">Primeira semana com varreduras.</span>`
	case dTotal < 0:
		tend = `<span class="tendencia tendencia--melhor">` + ic("desce") + itoa(-dTotal) + ` a menos</span>`
	case dTotal > 0:
		tend = `<span class="tendencia tendencia--pior">` + ic("sobe") + itoa(dTotal) + ` a mais</span>`
	default:
		tend = `<span class="tendencia tendencia--igual">` + ic("traco") + `igual</span>`
	}
	if antes.Tem {
		tend += ` <span class="pequeno texto-3">que em ` + antes.Rotulo + `</span>`
	}
	grav := ""
	for _, k := range sev4 {
		grav += `<li>` + gravidade(k) + `<svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true" focusable="false"><rect class="m-vazio" x="0" y="0" width="100" height="8" rx="1"/><rect class="m-` + cl[k] + `" x="0" y="0" width="` + aFixo(float64(total[k])/float64(maxSev)*100, 1) + `" height="8" rx="1"/></svg><span class="valor">` + itoa(total[k]) + `</span></li>`
	}
	atr := ""
	if atrasadas != 0 {
		atr = `<p class="atraso atraso--erro">` + ic("relogio") + plural(atrasadas, "falha passou do prazo de correção", "falhas passaram do prazo de correção") + `</p>`
	}
	gerenciar := ""
	if admin {
		gerenciar = `<a class="secao-link" href="/sistemas">Gerenciar sistemas</a>`
	}
	corpoTabela := ""
	for _, l := range ordenadas {
		corpoTabela += linhaSistema(l)
	}
	listaRecentes := `<p class="pequeno texto-3">Nenhuma falha crítica ou alta nas últimas varreduras.</p>`
	if len(recentes) > 0 {
		listaRecentes = `<ul class="lista-linhas">`
		for _, r := range recentes[:min(6, len(recentes))] {
			listaRecentes += itemRecente(r)
		}
		listaRecentes += `</ul>`
	}
	return Layout("Visão geral", topo+avisos(&c)+`
<section class="resumo-geral" aria-labelledby="t-abertas">
  <div class="total-aberto">
    <h2 class="secao-titulo" id="t-abertas">Falhas abertas</h2>
    <p class="total-aberto-numero">`+itoa(soma4(total))+`<small>em `+plural(len(comDados), "sistema", "sistemas")+`</small></p>
    <p>`+tend+`</p>
    <ul class="lista-gravidades" aria-label="Falhas abertas por gravidade">`+grav+`</ul>
    `+atr+`
    <p class="minimo texto-3">Soma da última varredura concluída de cada sistema, contando cada tipo de falha uma vez. Falhas do tipo info, falsos positivos e riscos aceitos não entram na conta.</p>
  </div>
  <figure class="grafico-bloco">
    <div class="grafico-cabecalho"><h2 class="grafico-titulo" id="graf-evolucao">Falhas abertas por semana</h2><div class="legenda" aria-hidden="true">`+aLegenda+`</div></div>
    `+aGraficoSemanas(semanas)+`
    <details class="ver-tabela"><summary>`+ic("direita", "icone--14")+`Ver em tabela</summary><div class="tabela-envoltorio">`+tb.String()+`</div></details>
  </figure>
</section>
<section class="secao" aria-labelledby="t-sistemas">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-sistemas">Sistemas <span class="contagem">ordenados por risco</span></h2>`+gerenciar+`</div>
  <div class="tabela-envoltorio"><table class="tabela tabela--lista tabela-sistemas">
    <thead><tr><th scope="col">Sistema</th><th scope="col">Última varredura concluída</th>`+thContagem+`<th scope="col">Em relação à anterior</th><th scope="col">Últimas 5</th></tr></thead>
    <tbody>`+corpoTabela+`</tbody>
  </table></div>
</section>
<div class="grade-2 secao">
  <section aria-labelledby="t-recentes">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-recentes">Críticas e altas mais recentes</h2></div>
    `+listaRecentes+`
  </section>
  `+aBlocoRodando(rodando, o.Nomes, agora)+`
</div>`, &c, "visao", "")
}

// ---------- Evolução de um sistema ----------

// TelaEvolucao: como as falhas abertas de um sistema mudaram de uma varredura concluída para a outra.
func TelaEvolucao(c Ctx, s *banco.Sistema, lista []*banco.Varredura) string {
	agora := c.Agora
	pontos := EvolucaoDoSistema(s.ID, lista)
	topo := cabecalho(`Evolução: `+Esc(s.Nome), opCabecalho{Sobre: migalha("/", "Visão geral", "Evolução"), Sub: "Como as falhas abertas mudaram de uma varredura concluída para a outra.", Acoes: `<a class="botao botao--secundario" href="/executivo">` + ic("imprimir") + `Relatório executivo</a>`})
	if len(pontos) == 0 {
		return Layout("Evolução", topo+`<div class="vazio"><span class="vazio-icone">`+ic("painel")+`</span><h2 class="vazio-titulo">Nenhuma varredura concluída ainda</h2><p class="vazio-texto">A evolução aparece depois da primeira varredura concluída deste sistema.</p><div class="acoes"><a class="botao botao--primario" href="/varreduras?sistema=`+aEncodeURIComponent(s.ID)+`">`+ic("play")+`Nova varredura</a></div></div>`, &c, "visao", "")
	}
	ult, prim := pontos[len(pontos)-1], pontos[0]
	var corrigidas []Corrigida
	for _, p := range pontos {
		for _, x := range p.Corrigidas {
			if _, ok := minusc[x.Sev]; ok {
				corrigidas = append(corrigidas, x)
			}
		}
	}
	for i, j := 0, len(corrigidas)-1; i < j; i, j = i+1, j-1 {
		corrigidas[i], corrigidas[j] = corrigidas[j], corrigidas[i]
	}
	dias := make([]int, len(corrigidas))
	for i, x := range corrigidas {
		dias[i] = x.Dias
	}
	tempo := media(dias)
	recentes := pontos
	if len(recentes) > 12 {
		recentes = recentes[len(recentes)-12:]
	}
	barras := make([]aBarra, len(recentes))
	for i, p := range recentes {
		rot := "última"
		if i != len(recentes)-1 {
			rot = diaMes(p.V.Inicio)
		}
		barras[i] = aBarra{rot, p.N, true}
	}
	d := soma4(ult.N) - soma4(prim.N)
	kpi := func(rotulo, valor, sub string) string {
		s := ""
		if sub != "" {
			s = `<span class="kpi-sub">` + sub + `</span>`
		}
		return `<div class="kpi"><dt>` + rotulo + `</dt><dd><span class="kpi-valor">` + valor + `</span>` + s + `</dd></div>`
	}
	traco := `<span class="texto-3">—</span>`
	var linhas strings.Builder
	for i := len(pontos) - 1; i >= 0; i-- {
		p := pontos[i]
		linhas.WriteString(`<tr><th scope="row"><a href="/varreduras/` + p.V.ID + `">` + dataCompleta(p.V.Inicio) + `</a></th>`)
		for _, k := range sev4 {
			linhas.WriteString(`<td class="num">` + itoa(p.N[k]) + `</td>`)
		}
		novas, corr := itoa(p.Novas), itoa(len(p.Corrigidas))
		if p.V == prim.V {
			novas, corr = traco, traco
		}
		erro := ""
		if p.Atrasadas != 0 {
			erro = " texto-erro"
		}
		linhas.WriteString(`<td class="num forte">` + itoa(soma4(p.N)) + `</td><td class="num">` + novas + `</td><td class="num">` + corr + `</td><td class="num` + erro + `">` + itoa(p.Atrasadas) + `</td></tr>`)
	}
	nt := NotaDe(ult.V, agora)
	desde, desdeSub := "—", "só uma varredura até agora"
	if len(pontos) > 1 {
		switch {
		case d < 0:
			desde = itoa(-d) + " a menos"
		case d > 0:
			desde = itoa(d) + " a mais"
		default:
			desde = "igual"
		}
		desdeSub = `eram ` + itoa(soma4(prim.N)) + ` em ` + diaMes(prim.V.Inicio)
	}
	corrSub := "nenhuma ainda"
	if tempo != nil {
		corrSub = `em média ` + plural(*tempo, "dia", "dias") + ` para corrigir`
	}
	ultimas := ""
	if len(recentes) < len(pontos) {
		ultimas = " (últimas 12)"
	}
	secCorr := ""
	if len(corrigidas) > 0 {
		li := ""
		for _, x := range corrigidas[:min(20, len(corrigidas))] {
			li += `<li><div class="linha-item">` + gravidade(x.Sev) + `<span class="linha-item-titulo">` + Esc(x.Titulo) + `</span><span class="linha-item-lado">` + diaMes(x.Em) + `</span><span class="linha-item-sub">aberta em ` + diaMes(x.Desde) + `, corrigida em ` + plural(x.Dias, "dia", "dias") + `</span></div></li>`
		}
		secCorr = `<section class="secao" aria-labelledby="t-corrigidas">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-corrigidas">Corrigidas <span class="contagem">` + itoa(len(corrigidas)) + `</span></h2></div>
  <ul class="lista-linhas">` + li + `</ul>
</section>`
	}
	ths := ""
	for _, k := range sev4 {
		ths += `<th scope="col" class="num">` + Rotulo[k] + `</th>`
	}
	return Layout("Evolução", topo+`
<dl class="kpis">
  `+kpi("Nota", SeloNota(nt, true), Esc(nt.Motivo))+`
  `+kpi("Abertas agora", itoa(soma4(ult.N)), resumoContagem(ult.N))+`
  `+kpi("Desde a primeira varredura", desde, desdeSub)+`
  `+kpi("Corrigidas", itoa(len(corrigidas)), corrSub)+`
  `+kpi("Fora do prazo", itoa(foraDoPrazo(ult.V, agora)), "na última varredura")+`
</dl>
<figure class="grafico-bloco secao">
  <div class="grafico-cabecalho"><h2 class="grafico-titulo" id="graf-evolucao">Falhas abertas por varredura`+ultimas+`</h2><div class="legenda" aria-hidden="true">`+aLegenda+`</div></div>
  `+aGraficoSemanas(barras)+`
</figure>
<section class="secao" aria-labelledby="t-historico">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-historico">Varredura por varredura</h2></div>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa"><thead><tr><th scope="col">Varredura</th>`+ths+`<th scope="col" class="num">Abertas</th><th scope="col" class="num">Novas</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Fora do prazo</th></tr></thead><tbody>`+linhas.String()+`</tbody></table></div>
  <p class="minimo texto-3">Cada tipo de falha conta uma vez. Corrigida é a falha que estava na varredura anterior e não apareceu mais. Falso positivo, risco aceito e info não entram na conta.</p>
</section>
`+secCorr, &c, "visao", "")
}

func aBarraFase(v *banco.Varredura) string {
	f := lerFase(v.Fase)
	if f.Total > 0 {
		return `<div class="progresso mt-2" role="progressbar" aria-label="` + Esc(f.Nome) + `" aria-valuemin="0" aria-valuemax="` + itoa(f.Total) + `" aria-valuenow="` + itoa(f.Feito) + `"><span class="progresso-barra ` + w5(float64(f.Feito)/float64(f.Total)*100) + `"></span></div>`
	}
	return `<div class="progresso progresso--indeterminado mt-2" role="progressbar" aria-label="` + Esc(f.Nome) + `"><span class="progresso-barra"></span></div>`
}

func aBlocoRodando(rodando []*banco.Varredura, nomes map[string]string, agora time.Time) string {
	maxSim := 0
	if D != nil {
		maxSim = D.Config.MaxSimultaneas
	}
	lista := `<p class="pequeno texto-3">Nenhuma varredura rodando.</p>`
	if len(rodando) > 0 {
		lista = `<ul class="lista-linhas">`
		for _, v := range rodando {
			quem := nomes[v.UsuarioID]
			if quem == "" {
				quem = "—"
			}
			lista += `<li><a class="linha-item" href="/varreduras/` + v.ID + `"><span class="pulso" aria-hidden="true"></span><span class="linha-item-titulo">` + Esc(v.Sistema) + `</span><span class="linha-item-lado">` + relativa(v.Inicio, agora) + `</span><span class="linha-item-sub">` + Esc(detalheSituacao(v)) + ` · por ` + Esc(quem) + aBarraFase(v) + `</span></a></li>`
		}
		lista += `</ul>`
	}
	return `<section aria-labelledby="t-rodando">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-rodando">Rodando agora <span class="contagem">` + itoa(len(rodando)) + ` de ` + itoa(maxSim) + `</span></h2><a class="secao-link" href="/varreduras">Ver varreduras</a></div>
    ` + lista + `
  </section>`
}
