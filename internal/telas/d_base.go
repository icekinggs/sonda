package telas

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- 12b Base de falhas conhecidas (CVEs e fim de suporte) ----------

// FiltroBase: o filtro da tela da base (vem da URL; o servidor já descartou o que não é válido).
type FiltroBase struct {
	Busca, Comp, Sev, Exploradas, Pagina string
}

// OpcoesBase: o que a tela da base recebe.
type OpcoesBase struct {
	Estado      EstadoBase
	Automatica  bool
	Componentes []regras.Componente // os que a varredura usa agora (embutidos + base baixada)
	Filtro      FiltroBase
}

const basePorPagina = 100

var (
	reCveID  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	reGhsaID = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)
	reAnoID  = regexp.MustCompile(`-(\d{4})-`)
)

type baseLinha struct {
	comp *regras.Componente
	f    regras.FalhaConhecida
}

// SevValida: a gravidade é uma das conhecidas (para o servidor limpar o filtro).
func SevValida(s string) bool { _, ok := Rotulo[s]; return ok }

// baseFaixa: "a partir da 1.2 e antes da 3.5".
func baseFaixa(fx regras.FaixaVersao) string {
	var p []string
	if fx.De != "" {
		if strings.Contains(fx.Marcas, "x") {
			p = append(p, "depois da "+fx.De)
		} else {
			p = append(p, "a partir da "+fx.De)
		}
	}
	if fx.Ate != "" {
		if strings.Contains(fx.Marcas, "i") {
			p = append(p, "até a "+fx.Ate)
		} else {
			p = append(p, "antes da "+fx.Ate)
		}
	}
	if len(p) == 0 {
		return "todas as versões"
	}
	return strings.Join(p, " e ")
}

func baseVersoes(f regras.FalhaConhecida) string {
	if len(f.Faixas) == 0 {
		return `<span class="texto-3">não informado</span>`
	}
	var p []string
	for i, fx := range f.Faixas {
		if i == 3 {
			p = append(p, "e mais "+plural(len(f.Faixas)-3, "faixa", "faixas"))
			break
		}
		p = append(p, Esc(baseFaixa(fx)))
	}
	return strings.Join(p, `<br>`)
}

// baseLinkID: o CVE na NVD, o GHSA no GitHub; outro formato fica só como texto.
func baseLinkID(id string) string {
	href := ""
	switch {
	case reCveID.MatchString(id):
		href = "https://nvd.nist.gov/vuln/detail/" + id
	case reGhsaID.MatchString(id):
		href = "https://github.com/advisories/" + id
	}
	if href == "" {
		return `<span class="mono">` + Esc(id) + `</span>`
	}
	return `<a class="mono" href="` + Esc(href) + `" target="_blank" rel="noopener noreferrer">` + Esc(id) + `</a>`
}

// baseData: "2027-12-31" -> "31/12/2027".
func baseData(d string) string {
	if len(d) == 10 && d[4] == '-' && d[7] == '-' {
		return d[8:] + "/" + d[5:7] + "/" + d[:4]
	}
	return d
}

func baseAno(id string) int {
	if m := reAnoID.FindStringSubmatch(id); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// baseRamoMaior: "8.10" vem antes de "8.9".
func baseRamoMaior(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// TelaBase: as falhas conhecidas que a Sonda procura nos sistemas, com filtro, e o fim de suporte de cada componente.
func TelaBase(c *Ctx, o OpcoesBase) string {
	filtro := o.Filtro
	hoje := c.Agora.UTC().Format("2006-01-02")

	var todas []baseLinha
	nomeDe := map[string]string{}
	for i := range o.Componentes {
		comp := &o.Componentes[i]
		nomeDe[comp.Chave] = comp.Nome
		for _, f := range comp.Falhas {
			todas = append(todas, baseLinha{comp, f})
		}
	}
	criticas, exploradas := 0, 0
	for _, l := range todas {
		if l.f.Sev == "crítica" {
			criticas++
		}
		if l.f.Explorada {
			exploradas++
		}
	}

	busca := strings.ToLower(strings.TrimSpace(filtro.Busca))
	var mostradas []baseLinha
	for _, l := range todas {
		if filtro.Comp != "" && l.comp.Chave != filtro.Comp {
			continue
		}
		if filtro.Sev != "" && l.f.Sev != filtro.Sev {
			continue
		}
		if filtro.Exploradas != "" && !l.f.Explorada {
			continue
		}
		if busca != "" && !strings.Contains(strings.ToLower(l.f.ID), busca) && !strings.Contains(strings.ToLower(l.f.Resumo), busca) && !strings.Contains(strings.ToLower(l.comp.Nome), busca) {
			continue
		}
		mostradas = append(mostradas, l)
	}
	// Mais grave primeiro; entre iguais, as exploradas na prática e as mais novas.
	sort.SliceStable(mostradas, func(i, j int) bool {
		a, b := mostradas[i], mostradas[j]
		if nivelSev[a.f.Sev] != nivelSev[b.f.Sev] {
			return nivelSev[a.f.Sev] > nivelSev[b.f.Sev]
		}
		if a.f.Explorada != b.f.Explorada {
			return a.f.Explorada
		}
		return baseAno(a.f.ID) > baseAno(b.f.ID)
	})
	temFiltro := filtro.Busca != "" || filtro.Comp != "" || filtro.Sev != "" || filtro.Exploradas != ""

	consulta := func(q map[string]string) string {
		vals := [][2]string{{"busca", filtro.Busca}, {"comp", filtro.Comp}, {"sev", filtro.Sev}, {"exploradas", filtro.Exploradas}, {"pagina", filtro.Pagina}}
		var p []string
		for _, kv := range vals {
			v := kv[1]
			if x, ok := q[kv[0]]; ok {
				v = x
			}
			if v != "" {
				p = append(p, admCodificar(kv[0])+"="+admCodificar(v))
			}
		}
		if len(p) == 0 {
			return "/atualizacoes/base"
		}
		return "/atualizacoes/base?" + strings.Join(p, "&")
	}
	kpi := func(rotulo string, valor int, sub, href string, alertar bool) string {
		cls := ""
		if valor != 0 && alertar {
			cls = " kpi-valor--alerta"
		}
		return `<div class="kpi"><dt>` + rotulo + `</dt><dd><a class="kpi-valor kpi-link` + cls + `" href="` + Esc(href) + `">` + dMilhar(valor) + `</a><span class="kpi-sub">` + sub + `</span></dd></div>`
	}

	// Filtro (GET, funciona sem JavaScript).
	opcoes := func(lista [][2]string, atual string) string {
		var b strings.Builder
		for _, op := range lista {
			b.WriteString(`<option value="` + Esc(op[0]) + `"` + dSelected(atual == op[0]) + `>` + Esc(op[1]) + `</option>`)
		}
		return b.String()
	}
	comps := [][2]string{{"", "Todos"}}
	for _, comp := range o.Componentes {
		comps = append(comps, [2]string{comp.Chave, comp.Nome + " (" + strconv.Itoa(len(comp.Falhas)) + ")"})
	}
	sevs := [][2]string{{"", "Todas"}}
	for _, s := range []string{"crítica", "alta", "média", "baixa"} {
		sevs = append(sevs, [2]string{s, Rotulo[s]})
	}
	expl := [][2]string{{"", "Todas"}, {"sim", "Só as exploradas na prática"}}
	sel := func(id, nome, rotulo, ops string) string {
		return `<div class="campo"><label class="campo-rotulo" for="` + id + `">` + rotulo + `</label><span class="selecao"><select class="entrada" id="` + id + `" name="` + nome + `">` + ops + `</select>` + ic("baixo") + `</span></div>`
	}
	limpar := ""
	if temFiltro {
		limpar = `<a class="botao botao--fantasma" href="/atualizacoes/base">Limpar</a>`
	}
	formulario := `<form class="filtros-auditoria" method="get" action="/atualizacoes/base" role="search" aria-label="Filtrar falhas conhecidas">
  <div class="campo filtros-auditoria-busca"><label class="campo-rotulo" for="base-busca">Procurar</label><input class="entrada" type="search" id="base-busca" name="busca" value="` + Esc(filtro.Busca) + `" maxlength="80" placeholder="CVE-2021-44228, XSS, Apache"></div>
  ` + sel("base-comp", "comp", "Componente", opcoes(comps, filtro.Comp)) + `
  ` + sel("base-sev", "sev", "Gravidade", opcoes(sevs, filtro.Sev)) + `
  ` + sel("base-expl", "exploradas", "Exploração", opcoes(expl, filtro.Exploradas)) + `
  <div class="filtros-auditoria-botoes"><button class="botao botao--secundario" type="submit">Filtrar</button>` + limpar + `</div>
</form>`

	// Tabela, 100 por página.
	paginas := int(math.Max(1, math.Ceil(float64(len(mostradas))/basePorPagina)))
	pagina, _ := strconv.Atoi(filtro.Pagina)
	pagina = min(max(1, pagina), paginas)
	inicio := (pagina - 1) * basePorPagina
	trecho := mostradas[min(inicio, len(mostradas)):min(inicio+basePorPagina, len(mostradas))]
	var linhas strings.Builder
	for _, l := range trecho {
		selo := ""
		if l.f.Explorada {
			selo = ` <span class="selo selo--erro" title="Está na lista de falhas exploradas da CISA (KEV)">Explorada</span>`
		}
		resumo := `<span class="texto-3">—</span>`
		if l.f.Resumo != "" {
			resumo = Esc(l.f.Resumo)
		}
		linhas.WriteString(`<tr><td class="sem-quebra">` + baseLinkID(l.f.ID) + selo + `</td><td class="sem-quebra"><a class="aud-link" href="` + Esc(consulta(map[string]string{"comp": l.comp.Chave, "pagina": ""})) + `" title="Ver só ` + Esc(l.comp.Nome) + `">` + Esc(l.comp.Nome) + `</a></td><td class="sem-quebra">` + gravidade(l.f.Sev) + `</td><td class="sem-quebra">` + baseVersoes(l.f) + `</td><td class="quebra">` + resumo + `</td></tr>`)
	}
	conta := plural(len(mostradas), "falha", "falhas")
	if len(mostradas) > basePorPagina {
		conta = "Falhas " + strconv.Itoa(inicio+1) + " a " + strconv.Itoa(inicio+len(trecho)) + " de " + dMilhar(len(mostradas))
	}
	if temFiltro {
		conta += " com esses filtros"
	}
	botoes := ""
	if pagina > 1 {
		ant := ""
		if pagina-1 > 1 {
			ant = strconv.Itoa(pagina - 1)
		}
		botoes += `<a class="botao botao--secundario botao--pequeno" href="` + Esc(consulta(map[string]string{"pagina": ant})) + `">` + ic("esquerda") + `Anteriores</a>`
	}
	if pagina < paginas {
		botoes += `<a class="botao botao--secundario botao--pequeno" href="` + Esc(consulta(map[string]string{"pagina": strconv.Itoa(pagina + 1)})) + `">Próximas` + ic("direita") + `</a>`
	}
	var tabela string
	if len(trecho) > 0 {
		tabela = `<div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Falhas conhecidas (role para o lado no celular)">
<table class="tabela tabela--densa tabela--rolagem">
  <caption class="visualmente-oculto">Falhas conhecidas, da mais grave para a menos grave</caption>
  <thead><tr><th scope="col">Falha</th><th scope="col">Componente</th><th scope="col">Gravidade</th><th scope="col">Versões afetadas</th><th scope="col">O que é</th></tr></thead>
  <tbody>` + linhas.String() + `</tbody>
</table></div>
<nav class="paginacao" aria-label="Páginas das falhas"><span>` + conta + `</span><span class="acoes">` + botoes + `</span></nav>`
	} else {
		msg := "Nenhuma falha na base ainda."
		lf := ""
		if temFiltro {
			msg = "Nenhuma falha com esses filtros."
			lf = `<a class="botao botao--secundario botao--pequeno" href="/atualizacoes/base">Limpar filtros</a>`
		}
		tabela = `<div class="vazio-auditoria"><p>` + msg + `</p>` + lf + `</div>`
	}

	// Fim de suporte: quais ramos de cada componente ainda recebem correção.
	var suporte strings.Builder
	for _, comp := range o.Componentes {
		if len(comp.Ciclos) == 0 || filtro.Comp != "" && comp.Chave != filtro.Comp {
			continue
		}
		ciclos := append(regras.Ciclos(nil), comp.Ciclos...)
		sort.SliceStable(ciclos, func(i, j int) bool { return baseRamoMaior(ciclos[i].Ramo, ciclos[j].Ramo) }) // os mais novos primeiro
		var com, sem []string
		for _, ci := range ciclos {
			switch {
			case ci.SemData:
				sem = append(sem, Esc(ci.Ramo))
			case ci.Ate < hoje:
				sem = append(sem, Esc(ci.Ramo)+` <span class="texto-3">(até `+baseData(ci.Ate)+`)</span>`)
			default:
				com = append(com, Esc(ci.Ramo)+` <span class="texto-3">(até `+baseData(ci.Ate)+`)</span>`)
			}
		}
		if len(sem) > 4 {
			sem = append(sem[:4], "e mais "+strconv.Itoa(len(sem)-4))
		}
		comTxt := `<span class="texto-3">nenhum</span>`
		if len(com) > 0 {
			comTxt = strings.Join(com, ", ")
		}
		semTxt := `<span class="texto-3">nenhum</span>`
		if len(sem) > 0 {
			semTxt = strings.Join(sem, ", ")
		}
		suporte.WriteString(`<tr><td class="sem-quebra medio">` + Esc(comp.Nome) + `</td><td class="quebra">` + comTxt + `</td><td class="quebra">` + semTxt + `</td></tr>`)
	}
	secaoSuporte := ""
	if suporte.Len() > 0 {
		secaoSuporte = `<section class="secao base-suporte" aria-labelledby="t-suporte">
  <h2 class="secao-titulo" id="t-suporte">Fim de suporte</h2>
  <p class="pequeno texto-2">Versão sem suporte não recebe mais correção de segurança. A varredura avisa quando encontra uma delas.</p>
  <div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Fim de suporte (role para o lado no celular)">
  <table class="tabela tabela--densa tabela--rolagem">
    <thead><tr><th scope="col">Componente</th><th scope="col">Versões com suporte</th><th scope="col">Versões sem suporte</th></tr></thead>
    <tbody>` + suporte.String() + `</tbody>
  </table></div>
</section>`
	}

	b := o.Estado
	origem := "Lista que vem com a versão. Baixe a base completa para ver as falhas publicadas depois dela."
	if b.GeradaEm != "" {
		origem = `Base baixada <time datetime="` + Esc(b.GeradaEm) + `" title="` + Esc(dataCompleta(b.GeradaEm)) + `">` + relativa(b.GeradaEm, c.Agora) + `</time> do OSV, da NVD (com a lista de exploradas da CISA) e do endoflife.date.`
		if !o.Automatica {
			origem += " A atualização automática está desligada."
		}
	}
	if b.Rodando {
		origem += " Baixando agora; recarregue em um minuto."
	}
	acoesTopo := ""
	if !b.Rodando {
		acoesTopo = `<form method="post" action="/atualizacoes/base">` + campoCsrf(c) + `<input type="hidden" name="voltar" value="base"><button class="botao botao--secundario" type="submit">` + ic("atualizar") + `Atualizar agora</button></form>`
	}
	erro := ""
	if b.Erro != "" {
		erro = alerta("aviso", `A última atualização falhou: `+Esc(b.Erro)+`. A Sonda segue com a base que já tinha.`)
	}
	corpo := cabecalho("Base de falhas conhecidas", opCabecalho{
		Sobre: migalha("/atualizacoes", "Atualizações", "Base de falhas"),
		Sub:   "As CVEs que a Sonda procura nos sistemas, pela versão de cada componente encontrado (jQuery, PHP, Apache, nginx e outros).",
		Acoes: acoesTopo,
	}) + avisos(c) + erro + `
<p class="pequeno texto-2">` + origem + `</p>
<dl class="kpis">
  ` + kpi("CVEs na base", len(todas), "de "+plural(len(o.Componentes), "componente", "componentes"), "/atualizacoes/base", false) + `
  ` + kpi("Críticas", criticas, "gravidade crítica", consulta(map[string]string{"busca": "", "comp": "", "sev": "crítica", "exploradas": "", "pagina": ""}), true) + `
  ` + kpi("Exploradas na prática", exploradas, "na lista da CISA (KEV)", consulta(map[string]string{"busca": "", "comp": "", "sev": "", "exploradas": "sim", "pagina": ""}), true) + `
</dl>
` + formulario + `
` + tabela + `
` + secaoSuporte + `
<p class="minimo texto-3">Só o nome do componente sai do servidor para consultar as fontes, nunca dados dos sistemas.</p>`
	return Layout("Base de falhas", corpo, c, "atualizacoes", "")
}
