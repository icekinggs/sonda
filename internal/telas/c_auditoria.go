package telas

import (
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- 11 Auditoria ----------

// admPeriodo: um período do filtro da auditoria.
type admPeriodo struct {
	Chave, Titulo string
	Dias          int
}

var admPeriodosAud = []admPeriodo{{"24h", "Últimas 24 horas", 1}, {"7d", "Últimos 7 dias", 7}, {"30d", "Últimos 30 dias", 30}, {"90d", "Últimos 90 dias", 90}}

const (
	admDiaMs        = 86400000
	admAudPorPagina = 100
)

func admPeriodoDe(k string) *admPeriodo {
	for i := range admPeriodosAud {
		if admPeriodosAud[i].Chave == k {
			return &admPeriodosAud[i]
		}
	}
	return nil
}

func admGrupoDe(k string) *grupoAuditoria {
	for i := range gruposAuditoria {
		if gruposAuditoria[i].Chave == k {
			return &gruposAuditoria[i]
		}
	}
	return nil
}

// admAcoesDe: as ações do filtro "acao" (nil = todas).
func admAcoesDe(acao string) []string {
	if acao == "risco" {
		return risco
	}
	if g := admGrupoDe(acao); g != nil {
		return g.Acoes
	}
	return nil
}

func admContem(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// FiltroAuditoria: o filtro da tela de auditoria (vem da URL, já limpo pelo servidor).
type FiltroAuditoria struct {
	Busca, Pessoa, Acao, Periodo, Pagina string
}

func admNomePor(usuarios []*banco.Usuario) map[string]string {
	m := map[string]string{}
	for _, u := range usuarios {
		m[u.Login] = u.Nome
	}
	return m
}

// FiltrarAuditoria: o mesmo filtro na tela e na planilha baixada.
func FiltrarAuditoria(registros []banco.Registro, filtro FiltroAuditoria, usuarios []*banco.Usuario, agora time.Time) []banco.Registro {
	nomePor := admNomePor(usuarios)
	var desde float64
	if p := admPeriodoDe(filtro.Periodo); p != nil {
		desde = float64(agora.UnixMilli()) - float64(p.Dias)*admDiaMs
	}
	acoesF := admAcoesDe(filtro.Acao)
	busca := strings.ToLower(strings.TrimSpace(filtro.Busca))
	out := []banco.Registro{}
	for _, r := range registros {
		if filtro.Pessoa != "" && r.Usuario != filtro.Pessoa {
			continue
		}
		if acoesF != nil && !admContem(acoesF, r.Acao) {
			continue
		}
		if desde != 0 {
			t, ok := ms(r.Em)
			if !ok || t < desde {
				continue
			}
		}
		if busca != "" {
			achou := false
			for _, t := range []string{r.Detalhe, r.Usuario, nomePor[r.Usuario], r.IP, acoes[r.Acao]} {
				if strings.Contains(strings.ToLower(t), busca) {
					achou = true
					break
				}
			}
			if !achou {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// ResumoFiltroAuditoria: texto curto do filtro, para a própria auditoria registrar o que foi baixado.
func ResumoFiltroAuditoria(filtro FiltroAuditoria, usuarios []*banco.Usuario) string {
	var partes []string
	if filtro.Busca != "" {
		partes = append(partes, `procura "`+filtro.Busca+`"`)
	}
	if filtro.Pessoa != "" {
		nome := ""
		for _, u := range usuarios {
			if u.Login == filtro.Pessoa {
				nome = u.Nome
				break
			}
		}
		partes = append(partes, "pessoa "+admOu(nome, filtro.Pessoa))
	}
	if admAcoesDe(filtro.Acao) != nil {
		if filtro.Acao == "risco" {
			partes = append(partes, "eventos de risco")
		} else {
			partes = append(partes, strings.ToLower(admGrupoDe(filtro.Acao).Titulo))
		}
	}
	if p := admPeriodoDe(filtro.Periodo); p != nil {
		partes = append(partes, strings.ToLower(p.Titulo))
	}
	return strings.Join(partes, ", ")
}

// AuditoriaCsv: a planilha da auditoria (";" e BOM para o Excel em português; nada vira fórmula).
func AuditoriaCsv(registros []banco.Registro, usuarios []*banco.Usuario) string {
	nomePor := admNomePor(usuarios)
	linhas := [][]string{{"Data e hora", "Login", "Nome", "Ação", "Detalhe", "IP", "Evento de risco"}}
	for _, r := range registros {
		sim := "não"
		if admContem(risco, r.Acao) {
			sim = "sim"
		}
		linhas = append(linhas, []string{admDataHoraSeg(r.Em), r.Usuario, nomePor[r.Usuario], admOu(acoes[r.Acao], r.Acao), r.Detalhe, r.IP, sim})
	}
	return admCsv(linhas)
}

// OpcoesAuditoria: o resto do que a tela de auditoria recebe. Integridade nil = não conferida.
type OpcoesAuditoria struct {
	Filtro      FiltroAuditoria
	Usuarios    []*banco.Usuario
	Integridade *banco.Conferencia
}

// TelaAuditoria: tudo o que foi feito na Sonda, com filtro, 100 registros por página e o selo da corrente.
func TelaAuditoria(c *Ctx, registros []banco.Registro, o OpcoesAuditoria) string {
	agora := c.Agora
	agoraMs := float64(agora.UnixMilli())
	filtro := o.Filtro
	nomePor := admNomePor(o.Usuarios)
	mostrados := FiltrarAuditoria(registros, filtro, o.Usuarios, agora)
	temFiltro := filtro.Busca != "" || filtro.Pessoa != "" || admAcoesDe(filtro.Acao) != nil || admPeriodoDe(filtro.Periodo) != nil
	// consulta: a URL com o filtro, trocando o que vier em q (chaves: busca, pessoa, acao, periodo, pagina).
	consulta := func(q map[string]string) string {
		vals := [][2]string{{"busca", filtro.Busca}, {"pessoa", filtro.Pessoa}, {"acao", filtro.Acao}, {"periodo", filtro.Periodo}, {"pagina", filtro.Pagina}}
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
			return ""
		}
		return "?" + strings.Join(p, "&")
	}
	link := func(q map[string]string) string {
		if _, ok := q["pagina"]; !ok {
			q["pagina"] = ""
		}
		return "/auditoria" + consulta(q)
	}

	// Números do topo: sempre sobre tudo, sem filtro, para o alerta não sumir.
	recente := func(r banco.Registro, dias int) bool {
		t, ok := ms(r.Em)
		return ok && agoraMs-t < float64(dias)*admDiaMs
	}
	var recusados []banco.Registro
	ipsRecusa := map[string]bool{}
	riscos7 := 0
	for _, r := range registros {
		if recente(r, 1) && r.Acao == "login_falhou" {
			recusados = append(recusados, r)
			ipsRecusa[r.IP] = true
		}
		if recente(r, 7) && admContem(risco, r.Acao) {
			riscos7++
		}
	}
	// IP novo: a pessoa entrou nos últimos 7 dias de um IP de onde nunca tinha entrado (a primeira entrada de cada um não conta).
	ipsDe := map[string]map[string]bool{}
	var novos []banco.Registro
	for i := len(registros) - 1; i >= 0; i-- {
		r := registros[i]
		if r.Acao != "login" {
			continue
		}
		ips := ipsDe[r.Usuario]
		if ips == nil {
			ips = map[string]bool{}
			ipsDe[r.Usuario] = ips
		}
		if len(ips) > 0 && !ips[r.IP] && recente(r, 7) {
			novos = append(novos, r)
		}
		ips[r.IP] = true
	}
	kpi := func(rotulo string, valor int, sub, href string, alertar bool) string {
		cls := ""
		if valor != 0 && alertar {
			cls = " kpi-valor--alerta"
		}
		return `<div class="kpi"><dt>` + rotulo + `</dt><dd><a class="kpi-valor kpi-link` + cls + `" href="` + Esc(href) + `">` + strconv.Itoa(valor) + `</a><span class="kpi-sub">` + sub + `</span></dd></div>`
	}
	var quem []string
	for i := len(novos) - 1; i >= 0 && i >= len(novos)-2; i-- {
		r := novos[i]
		quem = append(quem, Esc(admOu(nomePor[r.Usuario], r.Usuario))+` de <span class="mono">`+Esc(r.IP)+`</span>`)
	}
	quemNovo := strings.Join(quem, "; ")

	// Formulário de filtro (GET, funciona sem JavaScript).
	sel := func(id, nome, rotulo string, opcoes [][2]string, atual string) string {
		var b strings.Builder
		for _, op := range opcoes {
			s := ""
			if atual == op[0] {
				s = " selected"
			}
			b.WriteString(`<option value="` + Esc(op[0]) + `"` + s + `>` + Esc(op[1]) + `</option>`)
		}
		return `<div class="campo"><label class="campo-rotulo" for="` + id + `">` + rotulo + `</label><span class="selecao"><select class="entrada" id="` + id + `" name="` + nome + `">` + b.String() + `</select>` + ic("baixo") + `</span></div>`
	}
	pessoas := [][2]string{{"", "Todas"}}
	for _, u := range o.Usuarios {
		pessoas = append(pessoas, [2]string{u.Login, u.Nome})
	}
	if filtro.Pessoa != "" && nomePor[filtro.Pessoa] == "" {
		pessoas = append(pessoas, [2]string{filtro.Pessoa, filtro.Pessoa + " (não é usuário)"})
	}
	acoesOp := [][2]string{{"", "Todas"}}
	for _, g := range gruposAuditoria {
		acoesOp = append(acoesOp, [2]string{g.Chave, g.Titulo})
	}
	acoesOp = append(acoesOp, [2]string{"risco", "Só eventos de risco"})
	periodos := [][2]string{{"", "Tudo"}}
	for _, p := range admPeriodosAud {
		periodos = append(periodos, [2]string{p.Chave, p.Titulo})
	}
	limpar := ""
	if temFiltro {
		limpar = `<a class="botao botao--fantasma" href="/auditoria">Limpar</a>`
	}
	formulario := `<form class="filtros-auditoria" method="get" action="/auditoria" role="search" aria-label="Filtrar auditoria">
  <div class="campo filtros-auditoria-busca"><label class="campo-rotulo" for="aud-busca">Procurar</label><input class="entrada" type="search" id="aud-busca" name="busca" value="` + Esc(filtro.Busca) + `" maxlength="80" placeholder="Nome, IP, sistema, endereço"></div>
  ` + sel("aud-pessoa", "pessoa", "Pessoa", pessoas, filtro.Pessoa) + `
  ` + sel("aud-acao", "acao", "Ação", acoesOp, filtro.Acao) + `
  ` + sel("aud-periodo", "periodo", "Período", periodos, filtro.Periodo) + `
  <div class="filtros-auditoria-botoes"><button class="botao botao--secundario" type="submit">Filtrar</button>` + limpar + `</div>
</form>`

	// Tabela separada por dia, 100 registros por página.
	paginas := int(math.Max(1, math.Ceil(float64(len(mostrados))/admAudPorPagina)))
	pagina, _ := strconv.Atoi(filtro.Pagina)
	if pagina == 0 {
		pagina = 1
	}
	pagina = min(max(1, pagina), paginas)
	inicio := (pagina - 1) * admAudPorPagina
	trecho := mostrados[min(inicio, len(mostrados)):min(inicio+admAudPorPagina, len(mostrados))]
	hoje, ontem := dataCurta(isoJS(agora)), dataCurta(isoJS(agora.Add(-dia)))
	porDia := map[string]int{}
	for _, r := range mostrados {
		porDia[dataCurta(r.Em)]++
	}
	nomeDia := func(iso string) string {
		d := dataCurta(iso)
		if d == hoje {
			return "Hoje, " + d
		}
		if d == ontem {
			return "Ontem, " + d
		}
		s := []rune(admDiaSemana(iso))
		return strings.ToUpper(string(s[0])) + string(s[1:]) + ", " + d
	}
	diaAtual := ""
	var linhas strings.Builder
	for _, r := range trecho {
		d := dataCurta(r.Em)
		if d != diaAtual {
			diaAtual = d
			linhas.WriteString(`<tr class="linha-dia"><th colspan="5" scope="colgroup">` + nomeDia(r.Em) + ` <span class="contagem">· ` + plural(porDia[d], "registro", "registros") + `</span></th></tr>`)
		}
		ehRisco := admContem(risco, r.Acao)
		quem := nomePor[r.Usuario]
		quemHtml := `<span class="texto-3">sem usuário</span>`
		if r.Usuario != "" {
			cls := ""
			if quem == "" {
				cls = " texto-3"
			}
			quemHtml = `<a class="aud-link` + cls + `" href="` + Esc(link(map[string]string{"pessoa": r.Usuario})) + `" title="Ver só ` + Esc(admOu(quem, r.Usuario)) + `">` + Esc(admOu(quem, r.Usuario)) + `</a>`
		}
		oque := `<span class="medio">` + Esc(admOu(acoes[r.Acao], r.Acao)) + `</span>`
		if ehRisco {
			oque = `<span class="situacao situacao--falhou">` + ic("aviso") + ` ` + Esc(acoes[r.Acao]) + `</span>`
		}
		ipHtml := `<span class="texto-3">—</span>`
		if r.IP != "" {
			ipHtml = `<a class="aud-link mono" href="` + Esc(link(map[string]string{"busca": r.IP})) + `" title="Ver tudo deste IP">` + Esc(r.IP) + `</a>`
		}
		detalhe := `<span class="texto-3">—</span>`
		if r.Detalhe != "" {
			detalhe = Esc(r.Detalhe)
		}
		cls := ""
		if ehRisco {
			cls = ` class="linha-risco"`
		}
		linhas.WriteString(`<tr` + cls + `><td class="sem-quebra"><time datetime="` + Esc(r.Em) + `" title="` + Esc(dataCompleta(r.Em)) + `">` + admHoraSeg(r.Em) + `</time></td><td class="sem-quebra">` + quemHtml + `</td><td class="sem-quebra">` + oque + `</td><td class="quebra">` + detalhe + `</td><td class="sem-quebra">` + ipHtml + `</td></tr>`)
	}
	contaTxt := plural(len(mostrados), "registro", "registros")
	if len(mostrados) > admAudPorPagina {
		contaTxt = "Registros " + strconv.Itoa(inicio+1) + " a " + strconv.Itoa(inicio+len(trecho)) + " de " + strconv.Itoa(len(mostrados))
	}
	if temFiltro {
		contaTxt += " com esses filtros"
	}
	botoes := ""
	if pagina > 1 {
		ant := ""
		if pagina-1 > 1 {
			ant = strconv.Itoa(pagina - 1)
		}
		botoes += `<a class="botao botao--secundario botao--pequeno" href="` + Esc("/auditoria"+consulta(map[string]string{"pagina": ant})) + `">` + ic("esquerda") + `Mais recentes</a>`
	}
	if pagina < paginas {
		botoes += `<a class="botao botao--secundario botao--pequeno" href="` + Esc("/auditoria"+consulta(map[string]string{"pagina": strconv.Itoa(pagina + 1)})) + `">Mais antigos` + ic("direita") + `</a>`
	}
	navegar := `<nav class="paginacao" aria-label="Páginas da auditoria"><span>` + contaTxt + `</span><span class="acoes">` + botoes + `</span></nav>`
	baixar := ""
	if len(mostrados) > 0 {
		baixar = `<a class="botao botao--secundario" href="` + Esc("/auditoria/exportar"+consulta(map[string]string{"pagina": ""})) + `">` + ic("baixar") + `Baixar planilha</a>`
	}

	// Corrente da auditoria: confere se algum registro foi mudado, inserido ou apagado direto no arquivo.
	seloIg := ""
	if ig := o.Integridade; ig != nil {
		if !ig.OK {
			em := ""
			if ig.Em != "" {
				em = ` Registro de ` + Esc(dataCompleta(ig.Em)) + `.`
			}
			seloIg = alerta("erro", `<strong>A auditoria foi mexida fora da Sonda.</strong> `+Esc(ig.Problema)+em+` Os registros a partir daí não são confiáveis. Compare com um backup anterior e veja quem tem acesso à pasta de dados do servidor.`)
		} else if ig.Total != 0 {
			antigos := ""
			if ig.Antigos != 0 {
				antigos = ` Os ` + admMilhar(int64(ig.Antigos)) + ` anteriores são de versões sem essa proteção.`
			}
			seloIg = `<p class="integridade-auditoria">` + ic("escudo") + `<span><strong>Registros conferidos:</strong> os ` + admMilhar(ig.Total) + ` registros desde ` + Esc(diaMes(ig.Desde)) + ` estão encadeados e nenhum foi alterado, inserido ou apagado.` + antigos + ` Selo atual: <span class="mono" title="Anote para comparar depois">nº ` + strconv.FormatInt(ig.UltimoN, 10) + ` · ` + Esc(fatia16(ig.UltimoH, 12)) + `</span></span></p>`
		}
	}

	subRecusa := "nas últimas 24 horas"
	if len(recusados) > 0 {
		subRecusa = "nas últimas 24 horas, de " + plural(len(ipsRecusa), "IP", "IPs")
	}
	subNovo := "ninguém entrou de um IP diferente do costume nos últimos 7 dias"
	if len(novos) > 0 {
		subNovo = quemNovo
	}
	var tabela string
	if len(trecho) > 0 {
		tabela = `<div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Registros de auditoria (role para o lado no celular)">
<table class="tabela tabela--densa tabela--rolagem tabela-auditoria">
  <caption class="visualmente-oculto">Registros de auditoria, do mais recente para o mais antigo, separados por dia</caption>
  <thead><tr><th scope="col">Hora</th><th scope="col">Quem</th><th scope="col">O quê</th><th scope="col">Detalhe</th><th scope="col">IP</th></tr></thead>
  <tbody>` + linhas.String() + `</tbody>
</table></div>
` + navegar
	} else {
		msg := "Nenhum registro ainda."
		if len(registros) > 0 {
			msg = "Nenhum registro com esses filtros."
		}
		lf := ""
		if temFiltro {
			lf = `<a class="botao botao--secundario botao--pequeno" href="/auditoria">Limpar filtros</a>`
		}
		tabela = `<div class="vazio-auditoria"><p>` + msg + `</p>` + lf + `</div>`
	}
	corpo := cabecalho("Auditoria", opCabecalho{Sub: "Tudo o que foi feito na Sonda, por quem e de onde. Os registros não podem ser apagados pela tela.", Acoes: baixar}) + avisos(c) + `
` + seloIg + `
<dl class="kpis">
  ` + kpi("Logins recusados", len(recusados), subRecusa, link(map[string]string{"busca": "Login recusado", "periodo": "24h", "acao": "", "pessoa": ""}), true) + `
  ` + kpi("Eventos de risco", riscos7, "nos últimos 7 dias", link(map[string]string{"acao": "risco", "periodo": "7d", "busca": "", "pessoa": ""}), true) + `
  ` + kpi("Entradas de IP novo", len(novos), subNovo, link(map[string]string{"acao": "acessos", "periodo": "7d", "busca": "", "pessoa": ""}), false) + `
</dl>
` + formulario + `
` + tabela + `
<p class="minimo texto-3">Clique em uma pessoa ou em um IP para ver só os registros dela. O arquivo completo fica em <span class="mono">auditoria.jsonl</span>, na pasta de dados.</p>`
	return Layout("Auditoria", corpo, c, "auditoria", "")
}
