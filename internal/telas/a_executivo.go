package telas

import (
	"math"
	"sort"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Relatório executivo (para imprimir ou salvar em PDF) ----------

// Periodos: os períodos do relatório executivo, em dias.
var Periodos = []int{30, 90, 365}

// aOwaspDe: grupos de falha abertos (sem info) da varredura, por categoria do OWASP; e os que podem expor dados pessoais.
func aOwaspDe(v *banco.Varredura) (porCat map[string][]Grupo, dados []Grupo) {
	porCat = map[string][]Grupo{}
	r := regras.Atual()
	for _, g := range Agrupar(abertos(v)) {
		if g.Info.Sev == "info" {
			continue
		}
		nm := r.NormasDe(g.ID, aTags(g.Info.Tags))
		if nm == nil {
			continue
		}
		porCat[nm.Owasp] = append(porCat[nm.Owasp], g)
		if nm.Dados {
			dados = append(dados, g)
		}
	}
	return porCat, dados
}

// aPiorDe: a gravidade mais alta entre os grupos.
func aPiorDe(fal []Grupo) string {
	pior, n := "", -1
	for _, g := range fal {
		if x, ok := nivelSev[g.Info.Sev]; ok && x > n {
			pior, n = g.Info.Sev, x
		}
	}
	return pior
}

// TelaExecutivo: o relatório executivo do resumo r (c.Agora é a data do relatório).
func TelaExecutivo(c Ctx, r Resumo) string {
	agora := isoJS(c.Agora)
	prazos := map[string]int{}
	if D != nil {
		prazos = D.Preferencias.Prazos
	}
	total := soma4(r.N)
	antes := 0
	if r.NBase != nil {
		antes = soma4(r.NBase)
	}
	rotuloPeriodo := func(d int) string {
		if d == 365 {
			return "12 meses"
		}
		return itoa(d) + " dias"
	}
	doc := `<div class="folha-cabecalho"><span class="marca">` + marca + `<span class="marca-nome">sonda</span></span><span>Relatório executivo · ` + dataCurta(agora) + `</span></div>`
	variacao := func(x *ItemExecutivo) string {
		if x.NBase == nil {
			return `<span class="doc-fraco">sem dado antes</span>`
		}
		d := soma4(x.N) - soma4(x.NBase)
		switch {
		case d < 0:
			return itoa(-d) + " a menos"
		case d > 0:
			return `<strong>` + itoa(d) + ` a mais</strong>`
		}
		return "igual"
	}
	diasOu := func(m *int) string {
		if m == nil {
			return `<span class="doc-fraco">—</span>`
		}
		return plural(*m, "dia", "dias")
	}
	forte := func(n int) string {
		if n != 0 {
			return `<strong>` + itoa(n) + `</strong>`
		}
		return "0"
	}
	ordenados := append([]*ItemExecutivo(nil), r.Com...)
	sort.SliceStable(ordenados, func(i, j int) bool {
		a, b := ordenados[i], ordenados[j]
		var t float64
		for k, s := range sev4 {
			t += float64(b.N[s]-a.N[s]) * math.Pow(1000, float64(3-k))
		}
		return t < 0
	})
	var tb strings.Builder
	tb.WriteString(`<table class="doc-tabela"><thead><tr><th scope="col">Sistema</th><th scope="col" class="num">Nota</th>`)
	for _, k := range sev4 {
		tb.WriteString(`<th scope="col" class="num">` + Rotulo[k] + `</th>`)
	}
	tb.WriteString(`<th scope="col" class="num">Em relação ao início</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Tempo médio</th><th scope="col" class="num">Fora do prazo</th><th scope="col" class="num">Última varredura</th></tr></thead>
<tbody>`)
	for _, x := range ordenados {
		tb.WriteString(`<tr><th scope="row">` + Esc(x.S.Nome) + `</th><td class="num">` + SeloNota(NotaDe(x.Ult, c.Agora)) + `</td>`)
		for _, k := range sev4 {
			v := `<span class="doc-fraco">0</span>`
			if x.N[k] != 0 {
				v = itoa(x.N[k])
			}
			tb.WriteString(`<td class="num">` + v + `</td>`)
		}
		antiga := ""
		if x.DiasSemTeste > 30 {
			antiga = ` <span class="doc-fraco">(antiga)</span>`
		}
		tb.WriteString(`<td class="num">` + variacao(x) + `</td><td class="num">` + itoa(len(x.Corrigidas)) + `</td><td class="num">` + diasOu(x.T.Media) + `</td><td class="num">` + forte(x.Atrasadas) + `</td><td class="num">` + dataCurta(x.Ult.Inicio) + antiga + `</td></tr>`)
	}
	tb.WriteString(`</tbody></table>`)
	semDados := 0
	for _, x := range r.Itens {
		if x.SemDados {
			semDados++
		}
	}
	type atencaoItem struct {
		Atrasada
		sistema string
	}
	var atencao []atencaoItem
	for _, p := range r.Pontos {
		for _, i := range p.Itens {
			atencao = append(atencao, atencaoItem{i, p.Sistema})
		}
	}
	sort.SliceStable(atencao, func(a, b int) bool { return atencao[a].Dias > atencao[b].Dias })

	periodos := make([]string, len(Periodos))
	for i, d := range Periodos {
		if d == r.Dias {
			periodos[i] = `<strong>` + rotuloPeriodo(d) + `</strong>`
		} else {
			periodos[i] = `<a href="/executivo?dias=` + itoa(d) + `">` + rotuloPeriodo(d) + `</a>`
		}
	}
	emp := ""
	if empresa() != "" {
		emp = ` · ` + Esc(empresa())
	}
	notas := ""
	if len(r.Com) > 0 {
		cont := map[string]int{}
		for _, x := range r.Com {
			cont[NotaDe(x.Ult, c.Agora).Letra]++
		}
		var p []string
		for _, l := range letras {
			if cont[l] != 0 {
				p = append(p, itoa(cont[l])+" "+l)
			}
		}
		notas = `<div><dt>Notas</dt><dd>` + strings.Join(p, " · ") + `</dd></div>`
	}
	semVarr := ""
	if semDados > 0 {
		semVarr = ` <span class="doc-fraco">(+` + itoa(semDados) + ` sem varredura)</span>`
	}
	tempoMedio := "—"
	if r.TempoMedio != nil {
		tempoMedio = plural(*r.TempoMedio, "dia", "dias")
	}
	if r.T.N != 0 {
		tempoMedio += ` <span class="doc-fraco">(` + itoa(int(arred(float64(r.T.NoPrazo)/float64(r.T.N)*100))) + `% no prazo)</span>`
	}

	miolo := `<p class="doc-nota">Nenhum sistema tem varredura concluída ainda.</p>`
	if len(r.Com) > 0 {
		var m strings.Builder
		m.WriteString(`
<h2 class="doc-secao-titulo">Falhas abertas hoje</h2>
<div class="doc-contagens doc-contagens--4">`)
		for _, k := range sev4 {
			m.WriteString(`<div class="doc-contagem doc-contagem--` + cl[k] + `"><span class="doc-contagem-rotulo">` + nivel(k) + pluralSev[k] + `</span><span class="doc-contagem-num">` + itoa(r.N[k]) + `</span></div>`)
		}
		ca := r.N["crítica"] + r.N["alta"]
		ok := " doc-risco--ok"
		if ca != 0 {
			ok = ""
		}
		m.WriteString(`</div>
<p class="doc-risco` + ok + `"><strong>` + plural(total, "falha aberta", "falhas abertas") + `</strong>`)
		if r.NBase != nil {
			cmp := "o mesmo número que"
			if antes > total {
				cmp = itoa(antes-total) + " a menos que"
			} else if antes < total {
				cmp = itoa(total-antes) + " a mais que"
			}
			m.WriteString(`, ` + cmp + ` no começo do período (` + itoa(antes) + `)`)
		}
		m.WriteString(`. `)
		if ca != 0 {
			s := ""
			if ca > 1 {
				s = "m"
			}
			s2 := ""
			if ca > 1 {
				s2 = "s"
			}
			m.WriteString(plural(ca, "é crítica ou alta", "são críticas ou altas") + ` e deve` + s + ` ser corrigida` + s2 + ` primeiro.`)
		} else {
			m.WriteString(`Nenhuma crítica ou alta.`)
		}
		m.WriteString(` No período: ` + plural(r.Novas, "falha nova", "falhas novas") + `, ` + plural(r.Corrigidas, "corrigida", "corrigidas") + `, ` + plural(r.Atrasadas, "fora do prazo", "fora do prazo") + ` hoje.</p>
<h2 class="doc-secao-titulo">Por sistema</h2>
` + tb.String() + `
`)
		if r.T.N != 0 {
			m.WriteString(`<h2 class="doc-secao-titulo">Tempo de correção</h2>
<table class="doc-tabela"><thead><tr><th scope="col">Gravidade</th><th scope="col" class="num">Prazo</th><th scope="col" class="num">Tempo médio</th></tr></thead>
<tbody>`)
			for _, k := range sev4 {
				ps := r.T.PorSev[k]
				if ps == nil {
					continue
				}
				prazo := "—"
				if prazos[k] != 0 {
					prazo = plural(prazos[k], "dia", "dias")
				}
				lim := math.Inf(1)
				if p, ok := prazos[k]; ok {
					lim = float64(p)
				}
				tm := plural(*ps, "dia", "dias")
				if float64(*ps) > lim {
					tm = `<strong>` + tm + `</strong>`
				}
				m.WriteString(`<tr><th scope="row">` + gravidade(k) + `</th><td class="num">` + prazo + `</td><td class="num">` + tm + `</td></tr>`)
			}
			m.WriteString(`</tbody></table>
<h3 class="doc-subtitulo">Por responsável</h3>
<table class="doc-tabela"><thead><tr><th scope="col">Responsável</th><th scope="col" class="num">Corrigidas</th><th scope="col" class="num">Tempo médio</th><th scope="col" class="num">Mais lenta</th><th scope="col" class="num">No prazo</th><th scope="col" class="num">Fora do prazo hoje</th></tr></thead>
<tbody>`)
			for _, g := range r.Responsaveis {
				nome := `<span class="doc-fraco">Sem responsável</span>`
				if g.Nome != "" {
					nome = Esc(g.Nome)
				}
				sis := make([]string, len(g.Sistemas))
				for i, s := range g.Sistemas {
					sis[i] = Esc(s)
				}
				noPrazo := `<span class="doc-fraco">—</span>`
				if g.T.N != 0 {
					p := int(arred(float64(g.T.NoPrazo) / float64(g.T.N) * 100))
					noPrazo = itoa(p) + "%"
					if p < 80 {
						noPrazo = `<strong>` + noPrazo + `</strong>`
					}
				}
				m.WriteString(`<tr><th scope="row">` + nome + `<span class="doc-fraco doc-sistemas">` + strings.Join(sis, ", ") + `</span></th><td class="num">` + itoa(g.T.N) + `</td><td class="num">` + diasOu(g.T.Media) + `</td><td class="num">` + diasOu(g.T.Maior) + `</td><td class="num">` + noPrazo + `</td><td class="num">` + forte(g.Atrasadas) + `</td></tr>`)
			}
			m.WriteString(`</tbody></table>`)
		}
		m.WriteString(`
<h2 class="doc-secao-titulo">OWASP Top 10 em todos os sistemas</h2>
`)
		// OWASP: as categorias vêm das regras, na ordem do arquivo.
		type mapa struct {
			x      *ItemExecutivo
			porCat map[string][]Grupo
			dados  []Grupo
		}
		mapas := make([]mapa, len(r.Com))
		for i, x := range r.Com {
			p, d := aOwaspDe(x.Ult)
			mapas[i] = mapa{x, p, d}
		}
		rg := regras.Atual()
		var linhas strings.Builder
		for _, k := range rg.OrdemOwasp {
			o := rg.Owasp[k]
			var afetados []string
			var fal []Grupo
			for _, mp := range mapas {
				if f := mp.porCat[k]; len(f) > 0 {
					afetados = append(afetados, Esc(mp.x.S.Nome))
					fal = append(fal, f...)
				}
			}
			n := `<span class="doc-fraco">0</span>`
			quais := `<span class="doc-fraco">nada encontrado</span>`
			if o.Alcance == "fora" {
				quais = `<span class="doc-fraco">fora do alcance da varredura</span>`
			}
			if len(afetados) > 0 {
				n = `<strong>` + itoa(len(afetados)) + `</strong>`
				quais = gravidade(aPiorDe(fal)) + ` ` + strings.Join(afetados, ", ")
			}
			linhas.WriteString(`<tr><th scope="row"><span class="doc-codigo">` + k + `</span> ` + Esc(o.Nome) + `</th><td class="num">` + n + `</td><td>` + quais + `</td></tr>`)
		}
		var comDados []string
		for _, mp := range mapas {
			if len(mp.dados) > 0 {
				comDados = append(comDados, Esc(mp.x.S.Nome)+` (`+itoa(len(mp.dados))+`)`)
			}
		}
		lgpd := `nenhum sistema com falha aberta que exponha dados pessoais.`
		if len(comDados) > 0 {
			lgpd = plural(len(comDados), "sistema tem", "sistemas têm") + ` falha aberta que pode expor dados pessoais (art. 46): ` + strings.Join(comDados, ", ") + `.`
		}
		m.WriteString(`<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Categoria</th><th scope="col" class="num">Sistemas</th><th scope="col">Quais (pior gravidade)</th></tr></thead><tbody>` + linhas.String() + `</tbody></table>
<p class="doc-nota"><strong>LGPD:</strong> ` + lgpd + ` O mapa de cada varredura, com PCI DSS, fica no relatório dela.</p>
`)
		if len(atencao) > 0 {
			m.WriteString(`<h2 class="doc-secao-titulo">Pontos de atenção: fora do prazo de correção</h2>
<ol class="doc-top5">`)
			for _, i := range atencao[:min(10, len(atencao))] {
				m.WriteString(`<li>` + gravidade(strings.ToLower(i.Sev)) + `<p><strong>` + Esc(i.Titulo) + `</strong> em ` + Esc(i.sistema) + `: atrasada há ` + plural(i.Dias, "dia", "dias") + `.</p></li>`)
			}
			m.WriteString(`</ol>`)
			if len(atencao) > 10 {
				m.WriteString(`<p class="doc-nota">E mais ` + itoa(len(atencao)-10) + `.</p>`)
			}
		}
		m.WriteString("\n")
		var velhos []string
		for _, x := range r.Com {
			if x.DiasSemTeste > 30 {
				velhos = append(velhos, Esc(x.S.Nome))
			}
		}
		if len(velhos) > 0 {
			m.WriteString(`<p class="doc-nota"><strong>Sem teste há mais de 30 dias:</strong> ` + strings.Join(velhos, ", ") + `. Os números desses sistemas podem estar desatualizados.</p>`)
		}
		miolo = m.String()
	}
	prazosTxt := make([]string, len(sev4))
	for i, k := range sev4 {
		prazosTxt[i] = minusc[k][1] + " " + plural(prazos[k], "dia", "dias")
	}
	return cabecaHTML("Relatório executivo", "") + `
<body>
<div class="documento">
  <div class="documento-barra"><a class="botao botao--fantasma botao--pequeno" href="/">` + ic("esquerda") + `Voltar</a><span class="periodos">Período: ` + strings.Join(periodos, " · ") + `</span><span>Ctrl+P (ou ⌘P) e “Salvar como PDF”.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>` + doc + `</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Relatório executivo de segurança` + emp + `</p>
<h1 class="doc-titulo">Situação dos sistemas</h1>
<p class="doc-endereco">Últimos ` + rotuloPeriodo(r.Dias) + ` · ` + dataCurta(r.Inicio) + ` a ` + dataCurta(agora) + `</p>
<dl class="doc-meta">
  ` + notas + `
  <div><dt>Sistemas acompanhados</dt><dd>` + itoa(len(r.Com)) + semVarr + `</dd></div>
  <div><dt>Varreduras no período</dt><dd>` + itoa(r.Varreduras) + `</dd></div>
  <div><dt>Falhas corrigidas</dt><dd>` + itoa(r.Corrigidas) + `</dd></div>
  <div><dt>Tempo médio de correção</dt><dd>` + tempoMedio + `</dd></div>
</dl>
` + miolo + `
<h2 class="doc-secao-titulo">Como ler</h2>
<p class="doc-nota">Números da última varredura concluída de cada sistema, contando cada tipo de falha uma vez. Corrigida é a falha que estava numa varredura e não apareceu mais na seguinte; o tempo de correção vai da primeira vez que ela apareceu até a varredura em que sumiu. Falso positivo, risco aceito e informativas não entram na conta. Nota: A sem falha aberta, B só baixas, C alguma média, D alguma alta, F alguma crítica; falha fora do prazo derruba uma letra (D vira E). Prazos de correção: ` + strings.Join(prazosTxt, ", ") + `.</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Relatório executivo de segurança</span><span></span></div>
</section>
</div>
</body>
</html>`
}
