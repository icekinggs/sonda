package telas

// 07 Relatório · 08 Impressão (porte do trecho de app/paginas.js): relatório da varredura, falhas com
// tratamento, chamado e teste de novo, CVEs e CWEs, e a versão para imprimir (também pelo link compartilhado).

import (
	"encoding/json"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Leitura dos campos opcionais da varredura ----------

// bNumero: o número gravado (paginas, parametros); ok = false se ausente ou null.
func bNumero(raw json.RawMessage) (float64, bool) {
	var f *float64
	if len(raw) == 0 || json.Unmarshal(raw, &f) != nil || f == nil {
		return 0, false
	}
	return *f, true
}

// bNumTexto: o String(número) do JavaScript.
func bNumTexto(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// bInfoLogin: { ok, detalhe } de sessao, sessao2, api e navegador; nil se ausente.
type bInfoLogin struct {
	Ok      bool   `json:"ok"`
	Detalhe string `json:"detalhe"`
}

func bLerInfo(raw json.RawMessage) *bInfoLogin {
	var x *bInfoLogin
	if len(raw) == 0 || json.Unmarshal(raw, &x) != nil {
		return nil
	}
	return x
}

// bReteste: resultado do "testar de novo só esta falha" (v.retestes[idDaFalha]).
type bReteste struct {
	Em       string `json:"em"`
	Por      string `json:"por"`
	Nome     string `json:"nome"`
	Erro     string `json:"erro"`
	Continua bool   `json:"continua"`
	Locais   int    `json:"locais"`
}

func bLerReteste(v *banco.Varredura, fid string) *bReteste {
	raw, ok := v.Retestes[fid]
	if !ok {
		return nil
	}
	var r *bReteste
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	return r
}

// bEncodeURI: o encodeURIComponent do JavaScript.
func bEncodeURI(s string) string {
	const livres = "-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(livres, c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)|0x100, 16)[1:]))
		}
	}
	return b.String()
}

// bToFixed1: o x.toFixed(1) do JavaScript (empate arredonda para cima, pelo valor binário exato).
func bToFixed1(x float64) string {
	r, _ := new(big.Float).SetPrec(0).SetFloat64(x).Rat(nil)
	neg := r.Sign() < 0
	if neg {
		r.Neg(r)
	}
	r.Mul(r, big.NewRat(10, 1))
	r.Add(r, big.NewRat(1, 2))
	n := new(big.Int).Quo(r.Num(), r.Denom()) // floor(x*10 + 0.5)
	s := n.String()
	if len(s) < 2 {
		s = "0" + s
	}
	s = s[:len(s)-1] + "." + s[len(s)-1:]
	if neg && n.Sign() != 0 {
		s = "-" + s
	}
	return s
}

// ---------- Locais, teste de novo, chamado e tratamento ----------

func bLocalHTML(a *banco.Achado, rotuloEvidencia bool) string {
	if a.Apagado {
		return `<p class="minimo texto-3">Endereço e evidência apagados pelo prazo de guarda.</p>`
	}
	l := lerLocal(a.URL)
	s := `<div class="local-alvo">`
	if l.Metodo != "" {
		s += `<span class="metodo">` + Esc(l.Metodo) + `</span>`
	}
	s += `<span>` + Esc(l.URL) + `</span>`
	if l.Param != "" {
		s += `<span class="parametro">parâmetro <code>"` + Esc(l.Param) + `"</code></span>`
	}
	s += `</div>`
	if a.Evidencia != "" {
		s += `<pre class="evidencia">`
		if rotuloEvidencia {
			s += "<span class=\"evidencia-rotulo\">Evidência</span>\n"
		}
		s += Esc(a.Evidencia) + `</pre>`
	}
	return s
}

const bMostrar = 3

// bGestao: tudo da gestão de falhas de um grupo (o "x" do JavaScript).
type bGestao struct {
	C        *Ctx
	V        *banco.Varredura
	Trat     *banco.Tratamento
	Aberta   bool
	Nova     bool
	Desde    string
	Prazo    *Prazo
	Retestar bool
	Reteste  *bReteste
}

// Testar de novo só esta falha, depois de corrigir.
func bRetesteHTML(g *Grupo, x *bGestao) string {
	r := x.Reteste
	resultado := ""
	switch {
	case r == nil:
	case r.Erro != "":
		resultado = `<p class="reteste reteste--erro">` + ic("alerta", "icone--14") + `Teste de novo em ` + dataCompleta(r.Em) + ` não terminou: ` + Esc(r.Erro) + `</p>`
	case r.Continua:
		resultado = `<p class="reteste reteste--continua">` + ic("aviso", "icone--14") + `Testada de novo em ` + dataCompleta(r.Em) + ` por ` + Esc(r.Nome) + `: <strong>continua</strong> (` + plural(r.Locais, "local", "locais") + `).</p>`
	default:
		resultado = `<p class="reteste reteste--ok">` + ic("ok", "icone--14") + `Testada de novo em ` + dataCompleta(r.Em) + ` por ` + Esc(r.Nome) + `: <strong>não apareceu mais</strong>. A próxima varredura completa confirma.</p>`
	}
	botao := ""
	if x.Retestar && x.Aberta {
		botao = `<form class="nao-imprimir" method="post" action="/varreduras/` + x.V.ID + `/retestar">` + campoCsrf(x.C) + `<input type="hidden" name="falha" value="` + Esc(g.ID) + `"><button class="botao botao--secundario botao--pequeno" type="submit">` + ic("atualizar") + `Testar de novo só esta falha</button></form>`
	}
	if resultado != "" || botao != "" {
		return `<div class="reteste-bloco">` + resultado + botao + `</div>`
	}
	return ""
}

// NomesChamado: nome de cada sistema de chamados (Jira, GLPI ou Azure DevOps).
var NomesChamado = map[string]string{"jira": "Jira", "glpi": "GLPI", "azure": "Azure DevOps"}

// bTipoChamado: o sistema de chamados configurado ("" = nenhum).
func bTipoChamado() string {
	if D == nil || D.Preferencias.Chamados == nil {
		return ""
	}
	return D.Preferencias.Chamados.Tipo
}

// Chamado no Jira, GLPI ou Azure DevOps: o link do que já foi aberto, ou o botão para abrir.
func bChamadoHTML(g *Grupo, x *bGestao) string {
	if x.Trat != nil && x.Trat.Chamado != nil {
		ch := x.Trat.Chamado
		chave := Esc(ch.Chave)
		if ch.URL != "" {
			chave = `<a href="` + Esc(ch.URL) + `" target="_blank" rel="noopener noreferrer">` + Esc(ch.Chave) + `</a>`
		}
		nome := NomesChamado[ch.Tipo]
		if nome == "" {
			nome = "sistema de chamados"
		}
		return `<p class="chamado-aberto">` + ic("chamado", "icone--14") + `Chamado ` + chave + ` no ` + nome + `</p>`
	}
	tipo := bTipoChamado()
	if tipo == "" || !x.Retestar || !x.Aberta {
		return ""
	}
	return `<form class="chamado-form nao-imprimir" method="post" action="/varreduras/` + x.V.ID + `/chamado">` + campoCsrf(x.C) + `<input type="hidden" name="falha" value="` + Esc(g.ID) + `"><button class="botao botao--secundario botao--pequeno" type="submit">` + ic("chamado") + `Abrir chamado no ` + indef(NomesChamado, tipo) + `</button><span class="campo-dica">Leva o risco, a correção e os locais. A falha fica Em correção, com o número do chamado.</span></form>`
}

func bTratamentoHTML(g *Grupo, x *bGestao) string {
	c, v, trat := x.C, x.V, x.Trat
	admin := c.U != nil && c.U.Papel == "admin"
	atual := "aberta"
	if trat != nil && trat.Estado != "" {
		atual = trat.Estado
	}
	opcoes := ""
	for _, k := range OrdemEstados {
		if k != "risco_aceito" || admin || atual == k {
			sel := ""
			if k == atual {
				sel = " selected"
			}
			opcoes += `<option value="` + k + `"` + sel + `>` + Estados[k] + `</option>`
		}
	}
	linhaPrazo := ""
	if x.Desde != "" {
		venc := ""
		if x.Aberta && x.Prazo != nil && x.Prazo.Dias < 0 {
			venc = " prazo--vencido"
		}
		pz := ""
		if x.Prazo != nil && x.Aberta {
			pz = ` · prazo para corrigir: ` + dataCurta(x.Prazo.Vence) + ` (` + textoPrazo(x.Prazo) + `)`
		}
		linhaPrazo = `<p class="prazo` + venc + `">Encontrada pela primeira vez em ` + diaMes(x.Desde) + pz + `</p>`
	}
	id := ancora(g.ID)
	atualHTML, nota := "", ""
	if trat != nil {
		quem := trat.Nome
		if quem == "" {
			quem = trat.Por
		}
		n := ""
		if trat.Nota != "" {
			n = ` · <span class="tratamento-nota">` + Esc(trat.Nota) + `</span>`
		}
		atualHTML = `<p class="tratamento-atual">` + seloEstado(trat) + ` por ` + Esc(quem) + ` em ` + dataCompleta(trat.Em) + n + `</p>`
		nota = Esc(trat.Nota)
	}
	soAdmin := ""
	if !admin {
		soAdmin = "; risco aceito só um administrador marca"
	}
	return `<div class="falha-secao falha-tratamento"><h4 class="falha-secao-titulo">Tratamento</h4>` + linhaPrazo + `
  ` + atualHTML + `
  ` + bChamadoHTML(g, x) + `
  <form class="tratamento-form nao-imprimir" method="post" action="/varreduras/` + v.ID + `/tratar">` + campoCsrf(c) + `<input type="hidden" name="falha" value="` + Esc(g.ID) + `">
    <span class="selecao"><select class="entrada" id="` + id + `-estado" name="estado" aria-label="Situação de ` + Esc(g.Info.Titulo) + `">` + opcoes + `</select>` + ic("baixo") + `</span>
    <input class="entrada" name="nota" type="text" maxlength="300" placeholder="Motivo ou número do chamado" aria-label="Observação sobre ` + Esc(g.Info.Titulo) + `" value="` + nota + `">
    <button class="botao botao--secundario botao--pequeno" type="submit">Salvar</button>
  </form>
  <p class="campo-dica nao-imprimir">Vale para este sistema nas próximas varreduras também. Falso positivo e risco aceito pedem o motivo e saem da contagem` + soAdmin + `.</p>` + bRetesteHTML(g, x) + `</div>`
}

// ---------- Normas (OWASP, PCI DSS, LGPD) ----------

// bTags: o [].concat(info.tags || []) do JavaScript.
func bTags(t any) []string {
	switch x := t.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	case []any:
		l := make([]string, 0, len(x))
		for _, e := range x {
			l = append(l, bTextoJS(e))
		}
		return l
	case []string:
		return x
	case bool:
		if !x {
			return nil
		}
	}
	return []string{bTextoJS(t)}
}

// bTextoJS: o String(valor) do JavaScript para o que vem do JSON.
func bTextoJS(x any) string {
	switch v := x.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return bNumTexto(v)
	case int:
		return strconv.Itoa(v)
	case bool:
		return strconv.FormatBool(v)
	case json.Number:
		return v.String()
	}
	b, _ := json.Marshal(x)
	return string(b)
}

func bNormasGrupo(g *Grupo) *regras.Norma {
	return regras.Atual().NormasDe(g.ID, bTags(g.Info.Tags))
}

func bTextoNormas(nm *regras.Norma) []string {
	if nm == nil {
		return nil
	}
	t := []string{"OWASP " + nm.Owasp + " · " + regras.Atual().Owasp[nm.Owasp].Nome, "PCI DSS " + strings.Join(nm.PCI, ", ")}
	if nm.Dados {
		t = append(t, "LGPD art. 46")
	}
	return t
}

func bNormasHTML(g *Grupo) string {
	t := bTextoNormas(bNormasGrupo(g))
	if len(t) == 0 {
		return `<p class="texto-3 pequeno">Sem classificação.</p>`
	}
	s := `<ul class="normas">`
	for _, x := range t {
		s += `<li>` + Esc(x) + `</li>`
	}
	return s + `</ul>`
}

// ---------- CVE e CWE ----------

// Endereços das páginas de referência: servicos.json (links).
func bLinkNvd(id string) string {
	return regras.Preencher(regras.ServicosExternos().Links.CVE, "id", bEncodeURI(id))
}
func bLinkCwe(n int) string {
	return regras.Preencher(regras.ServicosExternos().Links.CWE, "numero", strconv.Itoa(n))
}

const bExterno = `target="_blank" rel="noopener noreferrer"`

// bCVE: um CVE com a falha onde apareceu (Falha e Ancora só na tabela da varredura).
type bCVE struct {
	ID, Sev, Resumo string
	CVSS            any
	Falha, Ancora   string
}

func bRefsGrupo(g *Grupo) ([]bCVE, []int) {
	var info []regras.CVE
	for _, x := range g.Info.CVEs {
		info = append(info, regras.CVE{ID: x.ID, Sev: x.Sev, Resumo: x.Resumo, CVSS: x.CVSS})
	}
	ev := make([]string, len(g.Itens))
	for i, a := range g.Itens {
		ev[i] = a.Evidencia
	}
	cves, cwes := regras.Atual().ReferenciasDe(g.ID, info, g.Info.CWEs, ev)
	l := make([]bCVE, len(cves))
	for i, x := range cves {
		l[i] = bCVE{ID: x.ID, Sev: x.Sev, Resumo: x.Resumo, CVSS: x.CVSS}
	}
	return l, cwes
}

var bOrdemSev = map[string]float64{"crítica": 4, "alta": 3, "média": 2, "baixa": 1, "info": 0}

// bNumJS: o Number(valor || 0) do JavaScript (NaN se não for número).
func bNumJS(x any) float64 {
	switch v := x.(type) {
	case nil:
		return 0
	case float64:
		return v
	case int:
		return float64(v)
	case bool:
		if v {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return math.NaN()
		}
		return f
	}
	return math.NaN()
}

// bVerdade: o valor é "verdadeiro" no JavaScript (cvss pode vir número ou texto).
func bVerdade(x any) bool {
	switch v := x.(type) {
	case nil:
		return false
	case float64:
		return v != 0 && !math.IsNaN(v)
	case int:
		return v != 0
	case string:
		return v != ""
	case bool:
		return v
	}
	return true
}

// bPorGravidade: o comparador porGravidade do JavaScript (negativo = a vem antes).
func bPorGravidade(a, b bCVE) float64 {
	sa, ok := bOrdemSev[a.Sev]
	if !ok {
		sa = -1
	}
	sb, ok := bOrdemSev[b.Sev]
	if !ok {
		sb = -1
	}
	if d := sb - sa; d != 0 {
		return d
	}
	if d := bNumJS(b.CVSS) - bNumJS(a.CVSS); d != 0 && !math.IsNaN(d) {
		return d
	}
	return float64(strings.Compare(b.ID, a.ID))
}

func bOrdenarCVEs(l []bCVE) []bCVE {
	l = append([]bCVE(nil), l...)
	sort.SliceStable(l, func(i, j int) bool { return bPorGravidade(l[i], l[j]) < 0 })
	return l
}

func bEhGravidade(sev string) bool {
	for _, s := range regras.Atual().Gravidades {
		if s == sev {
			return true
		}
	}
	return false
}

func bNomeCWE(n int) string { return regras.Atual().CWENomes[strconv.Itoa(n)] }

func bReferenciasHTML(g *Grupo) string {
	cves, cwes := bRefsGrupo(g)
	if len(cves) == 0 && len(cwes) == 0 {
		return ""
	}
	lista := ""
	if len(cves) > 0 {
		lista = `<ul class="cves">`
		for _, x := range bOrdenarCVEs(cves) {
			lista += `<li class="cve"><a class="cve-id" href="` + bLinkNvd(x.ID) + `" ` + bExterno + ` title="Abrir ` + Esc(x.ID) + ` na base oficial (NVD)">` + Esc(x.ID) + `</a>`
			if x.Sev != "" && bEhGravidade(x.Sev) {
				lista += gravidade(x.Sev)
			}
			if bVerdade(x.CVSS) {
				lista += `<span class="cve-cvss" title="Nota CVSS">CVSS ` + Esc(bTextoJS(x.CVSS)) + `</span>`
			}
			if x.Resumo != "" {
				lista += `<span class="cve-resumo">` + Esc(x.Resumo) + `</span>`
			}
			lista += `</li>`
		}
		lista += `</ul>`
	}
	tipos := ""
	if len(cwes) > 0 {
		var p []string
		for _, n := range cwes {
			nome := ""
			if bNomeCWE(n) != "" {
				nome = ` · ` + Esc(bNomeCWE(n))
			}
			p = append(p, `<a href="`+bLinkCwe(n)+`" `+bExterno+`><span class="mono">CWE-`+strconv.Itoa(n)+`</span>`+nome+`</a>`)
		}
		tipos = `<p class="cwes">Tipo de falha: ` + strings.Join(p, ", ") + `</p>`
	}
	cont := ""
	if len(cves) > 0 {
		cont = ` <span class="contagem">` + plural(len(cves), "CVE", "CVEs") + `</span>`
	}
	return `<div class="falha-secao"><h4 class="falha-secao-titulo">Referências` + cont + `</h4>` + lista + tipos + `</div>`
}

// Todos os CVEs da varredura, um por linha, como a lista "por CVE" do Nessus.
func bCVEsDaVarredura(grupos []Grupo) []bCVE {
	var l []bCVE
	vistos := map[string]bool{}
	for i := range grupos {
		g := &grupos[i]
		cves, _ := bRefsGrupo(g)
		for _, x := range cves {
			if vistos[x.ID] {
				continue
			}
			vistos[x.ID] = true
			if x.Sev == "" {
				x.Sev = g.Info.Sev
			}
			x.Falha, x.Ancora = g.Info.Titulo, ancora(g.ID)
			l = append(l, x)
		}
	}
	return bOrdenarCVEs(l)
}

// bCertezaGrupo: a certeza mais forte entre os locais da falha ("" = relatório anterior à 2.1).
func bCertezaGrupo(g *Grupo) string {
	melhor := ""
	for _, a := range g.Itens {
		if a.Certeza != "" && (melhor == "" || regras.ForcaCerteza(a.Certeza) < regras.ForcaCerteza(melhor)) {
			melhor = a.Certeza
		}
	}
	return melhor
}

// bSeloCerteza: o selo com o nível de certeza da falha (vazio em relatório antigo).
func bSeloCerteza(g *Grupo) string {
	n := bCertezaGrupo(g)
	if n == "" {
		return ""
	}
	c, ok := regras.Atual().Certezas[n]
	if !ok {
		return ""
	}
	classe := "selo selo-certeza"
	switch n {
	case regras.CertezaConfirmada:
		classe += " selo--marca"
	case regras.CertezaIndicio:
		classe += " selo--contorno"
	}
	return `<span class="` + classe + `" title="` + Esc(c.Explica) + `">` + Esc(c.Nome) + `</span>`
}

// bTemCerteza: algum grupo tem nível de certeza (varredura feita a partir da 2.1).
func bTemCerteza(grupos []Grupo) bool {
	for i := range grupos {
		if bCertezaGrupo(&grupos[i]) != "" {
			return true
		}
	}
	return false
}

// bResumoIAImpressao: o resumo para a diretoria escrito pela IA, se houver (versão para imprimir).
func bResumoIAImpressao(v *banco.Varredura) string {
	if v.IA == nil {
		return ""
	}
	analises := ""
	for _, d := range AnalisesIA() {
		if t := v.IA.Analises[d.ID]; t != nil {
			analises += `<h2 class="doc-secao-titulo">` + Esc(d.Titulo) + `</h2><div class="doc-ia">` + TextoIAHTML(t.Texto) + `</div><p class="doc-nota">Análise escrita com inteligência artificial (` + Esc(nomeModeloIA(t.Modelo)) + `) em ` + dataCompleta(t.Em) + `.</p>
`
		}
	}
	if v.IA.Resumo == nil {
		return analises
	}
	r := v.IA.Resumo
	return analises + `<h2 class="doc-secao-titulo">Para a diretoria</h2><div class="doc-ia">` + TextoIAHTML(r.Texto) + `</div><p class="doc-nota">Texto escrito com inteligência artificial (` + Esc(nomeModeloIA(r.Modelo)) + `) em ` + dataCompleta(r.Em) + `, a partir das falhas acima.</p>
`
}

// bAvisoFirewall: destaque quando o firewall barrou testes (falhas podem ter ficado escondidas).
func bAvisoFirewall(v *banco.Varredura) string {
	p := v.Precisao
	if p == nil || p.Bloqueados == 0 {
		return ""
	}
	quem := "Um firewall"
	if p.Firewall != "" {
		quem = "O firewall (" + Esc(p.Firewall) + ")"
	}
	return alerta("aviso", `<strong>`+quem+` barrou `+plural(p.Bloqueados, "teste de ataque", "testes de ataque")+`.</strong> Falhas podem ter ficado escondidas. Para uma varredura completa, libere o IP do servidor da Sonda no firewall durante o teste.`)
}

// bFiltros: a barra de filtros da lista de falhas (por link: funciona sem JavaScript e dá para mandar o endereço).
func bFiltros(v *banco.Varredura, f FiltroRelatorio, ativos []Grupo, idsAnt map[string]bool, mostradas int) string {
	if len(ativos) < 2 && !f.ativo() {
		return ""
	}
	chip := func(rotulo string, n int, alvo FiltroRelatorio, ativo bool) string {
		cls, aria := "filtro-chip", ""
		if ativo {
			cls, aria = "filtro-chip filtro-chip--ativo", ` aria-current="true"`
		}
		num := ""
		if n >= 0 {
			num = ` <span class="filtro-num">` + strconv.Itoa(n) + `</span>`
		}
		return `<a class="` + cls + `" href="` + Esc(alvo.url(v.ID)) + `"` + aria + `>` + rotulo + num + `</a>`
	}
	// Gravidade
	porSev := map[string]int{}
	porCerteza := map[string]int{}
	novas := 0
	for i := range ativos {
		porSev[ativos[i].Info.Sev]++
		porCerteza[bCertezaGrupo(&ativos[i])]++
		if idsAnt != nil && !idsAnt[ativos[i].ID] {
			novas++
		}
	}
	semG := f
	semG.Gravidade = ""
	grupoG := chip("Todas", len(ativos), semG, f.Gravidade == "")
	for _, k := range regras.Atual().Gravidades {
		if porSev[k] == 0 {
			continue
		}
		x := f
		x.Gravidade = k
		grupoG += chip(nivel(k)+indef(Rotulo, k), porSev[k], x, f.Gravidade == k)
	}
	linhas := `<div class="filtro-grupo"><span class="filtro-rotulo">Gravidade</span>` + grupoG + `</div>`
	if bTemCerteza(ativos) {
		semC := f
		semC.Certeza = ""
		grupoC := chip("Todas", -1, semC, f.Certeza == "")
		for _, k := range regras.OrdemCertezas {
			if porCerteza[k] == 0 {
				continue
			}
			x := f
			x.Certeza = k
			grupoC += chip(Esc(regras.Atual().Certezas[k].Nome), porCerteza[k], x, f.Certeza == k)
		}
		linhas += `<div class="filtro-grupo"><span class="filtro-rotulo">Certeza</span>` + grupoC + `</div>`
	}
	if novas > 0 {
		x := f
		x.Novas = !f.Novas
		linhas += `<div class="filtro-grupo"><span class="filtro-rotulo">Desde a anterior</span>` + chip("Só as novas", novas, x, f.Novas) + `</div>`
	}
	resumo := ""
	if f.ativo() {
		resumo = `<p class="filtro-resumo">Mostrando ` + strconv.Itoa(mostradas) + ` de ` + plural(len(ativos), "falha aberta", "falhas abertas") + `. <a href="` + Esc(FiltroRelatorio{}.url(v.ID)) + `">Limpar filtro</a></p>`
	}
	return `<nav class="filtros-falhas nao-imprimir mb-4" aria-label="Filtrar falhas">` + linhas + resumo + `</nav>`
}

// bTextoFora: a explicação da seção Desconsideradas (menciona a IA só se ela descartou alguma).
func bTextoFora(v *banco.Varredura, fora []Grupo, sem, com string) string {
	for _, g := range fora {
		if !desconsiderada(v.SistemaID, g.ID) {
			return com
		}
	}
	return sem
}

// bMilhar: 1240 → "1.240".
func bMilhar(n int) string {
	t := strconv.Itoa(n)
	for i := len(t) - 3; i > 0 && t[i-1] != '-'; i -= 3 {
		t = t[:i] + "." + t[i:]
	}
	return t
}

// bPrecisaoTexto: a linha "Testes de ataque" do relatório.
func bPrecisaoTexto(p *banco.Precisao) string {
	s := bMilhar(p.Enviados) + ` enviados`
	if p.Bloqueados > 0 {
		s += ` · <strong>` + bMilhar(p.Bloqueados) + ` barrados</strong>`
		if p.Firewall != "" {
			s += ` (` + Esc(p.Firewall) + `)`
		}
	}
	if p.Descartados > 0 {
		s += ` · ` + plural(p.Descartados, "alarme descartado", "alarmes descartados") + ` na confirmação`
	}
	return s
}

func bFalhaHTML(g *Grupo, x *bGestao) string {
	locais := make([]string, len(g.Itens))
	for i := range g.Itens {
		locais[i] = `<li class="local">` + bLocalHTML(&g.Itens[i], true) + `</li>`
	}
	mais := ""
	if len(locais) > bMostrar {
		mais = `<li><details class="mais-locais"><summary>` + ic("direita", "icone--14") + `Mostrar mais ` + strconv.Itoa(len(locais)-bMostrar) + ` locais</summary><ul class="locais">` + strings.Join(locais[bMostrar:], "") + `</ul></details></li>`
	}
	cves, _ := bRefsGrupo(g)
	selos := bSeloCerteza(g) + bSeloIA(g, x)
	if x != nil {
		if x.Nova {
			selos += `<span class="selo selo--aviso">nova</span>`
		}
		selos += seloEstado(x.Trat)
		if len(cves) > 0 {
			selos += `<span class="selo selo--contorno selo-cve">` + plural(len(cves), "CVE", "CVEs") + `</span>`
		}
		if x.Aberta && x.Prazo != nil && x.Prazo.Dias < 0 {
			selos += `<span class="selo selo--erro">` + ic("relogio") + `atrasada</span>`
		}
	}
	abrir := (g.Info.Sev == "crítica" || g.Info.Sev == "alta") && (x == nil || x.Aberta)
	s := `<details class="falha"`
	if x != nil {
		s += ` id="` + ancora(g.ID) + `"`
	}
	if abrir {
		s += ` open`
	}
	sl := ""
	if selos != "" {
		sl = `<span class="falha-selos">` + selos + `</span>`
	}
	trat := ""
	if x != nil {
		trat = bTratamentoHTML(g, x)
	}
	return s + `>
  <summary>` + ic("direita", "chevron") + gravidade(g.Info.Sev) + `<span class="falha-titulo">` + Esc(g.Info.Titulo) + sl + `</span><span class="falha-locais">` + plural(len(g.Itens), "local", "locais") + `</span></summary>
  <div class="falha-corpo">
    <div class="falha-secao"><h4 class="falha-secao-titulo">O risco</h4><p>` + Esc(g.Info.Risco) + `</p></div>
    <div class="falha-secao"><h4 class="falha-secao-titulo">Como corrigir</h4><p>` + Esc(g.Info.Correcao) + `</p></div>
    ` + bReferenciasHTML(g) + `
    <div class="falha-secao"><h4 class="falha-secao-titulo">Normas</h4>` + bNormasHTML(g) + `</div>
    <div class="falha-secao"><h4 class="falha-secao-titulo">Onde</h4><ul class="locais">` + strings.Join(locais[:min(bMostrar, len(locais))], "") + mais + `</ul></div>
    ` + bSecaoIA(g, x) + trat + `
  </div>
</details>`
}

// ---------- Login da varredura ----------

// bFrase: fecha a frase com ponto, para juntar duas mensagens sem embolar.
func bFrase(t string) string {
	x := strings.TrimSpace(t)
	if x == "" || strings.HasSuffix(x, ".") || strings.HasSuffix(x, "!") || strings.HasSuffix(x, "?") {
		return x
	}
	return x + "."
}

func bFaixaLogin(v *banco.Varredura, sistema *banco.Sistema, admin bool) string {
	if s := bLerInfo(v.Sessao); s != nil {
		comum := ""
		if s2 := bLerInfo(v.Sessao2); s2 != nil {
			if s2.Ok {
				comum = ` Controle de acesso testado também com o usuário comum: ` + Esc(bFrase(s2.Detalhe))
			} else {
				comum = ` <strong>O usuário comum não entrou</strong> (` + Esc(s2.Detalhe) + `), então o controle de acesso entre perfis não foi testado.`
			}
		}
		if s.Ok {
			return `<div class="faixa-login faixa-login--ok" role="status">` + ic("ok") + `<div><strong>Login automático:</strong> ` + Esc(bFrase(s.Detalhe)) + comum + `</div></div>`
		}
		link := ""
		if admin && sistema != nil {
			link = ` <a href="/sistemas#s-` + sistema.ID + `">Testar o login de ` + Esc(sistema.Nome) + `</a>`
		}
		return `<div class="faixa-login faixa-login--erro" role="status">` + ic("aviso") + `<div><strong>Login automático:</strong> ` + Esc(bFrase(s.Detalhe)) + ` A varredura seguiu sem login, então a área logada não foi testada.` + link + `</div></div>`
	}
	if v.Logado {
		return `<div class="faixa-login faixa-login--ok" role="status">` + ic("ok") + `<div>Varredura feita com os cabeçalhos de sessão colados nas opções avançadas.</div></div>`
	}
	return `<div class="faixa-login faixa-login--sem">` + ic("aviso") + `<div>Sem login automático para esta varredura. Só as páginas públicas foram testadas.</div></div>`
}

func bDescLogin(v *banco.Varredura, sistema *banco.Sistema) string {
	if s := bLerInfo(v.Sessao); s != nil {
		if !s.Ok {
			return "Login falhou"
		}
		if sistema != nil && sistema.Login != nil {
			return `Com login (` + Esc(sistema.Login.Usuario) + `)`
		}
		return "Com login"
	}
	if v.Logado {
		return "Cabeçalhos colados"
	}
	return "Sem login"
}

// bNomePerfil: o PERFIS[p]?.nome || p do JavaScript.
func bNomePerfil(p string) string {
	if f, ok := regras.Atual().Perfis[p]; ok && f.Nome != "" {
		return f.Nome
	}
	return p
}

// ---------- 07 Relatório ----------

// OpRelatorio: as opções { anterior, sistema, links } do relatório.
type OpRelatorio struct {
	Anterior *banco.Varredura      // última concluída do mesmo sistema antes desta (nil = sem comparação)
	Sistema  *banco.Sistema        // cadastro do sistema (nil se não existe mais)
	Links    []banco.Compartilhado // links compartilhados desta varredura
	Filtro   FiltroRelatorio       // o que mostrar na lista de falhas (zero = tudo)
}

// FiltroRelatorio: filtros da lista de falhas, vindos do endereço (?gravidade=&certeza=&novas=1).
type FiltroRelatorio struct {
	Gravidade string
	Certeza   string
	Novas     bool
}

func (f FiltroRelatorio) ativo() bool { return f.Gravidade != "" || f.Certeza != "" || f.Novas }

// url: o endereço do relatório com este filtro.
func (f FiltroRelatorio) url(id string) string {
	var q []string
	if f.Gravidade != "" {
		q = append(q, "gravidade="+bEncodeURI(f.Gravidade))
	}
	if f.Certeza != "" {
		q = append(q, "certeza="+bEncodeURI(f.Certeza))
	}
	if f.Novas {
		q = append(q, "novas=1")
	}
	u := "/varreduras/" + id
	if len(q) > 0 {
		u += "?" + strings.Join(q, "&")
	}
	return u + "#t-falhas"
}

// TelaRelatorio: o relatório de uma varredura. Usa c.Agora (relativa, prazos, links vencidos).
func TelaRelatorio(c *Ctx, v *banco.Varredura, quem string, op OpRelatorio) string {
	if v.Situacao == "rodando" {
		return TelaAndamento(*c, v, quem)
	}
	agora := c.Agora
	anterior, sistema := op.Anterior, op.Sistema
	admin := c.U != nil && c.U.Papel == "admin"
	grav := regras.Atual().Gravidades
	grupos := Agrupar(v.Achados)
	n := contagem(abertos(v))
	pior := piorSev(n)
	var nAnt map[string]int
	if anterior != nil {
		nAnt = contagem(abertos(anterior))
	}
	titulo := v.Sistema
	if titulo == "" {
		titulo = semProtocolo(v.Alvo)
	}
	titulo = Esc(titulo)
	// Gestão: o prazo só faz sentido na varredura mais recente do sistema (nas antigas, a falha pode já ter sido corrigida).
	var hist []*banco.Varredura
	if v.SistemaID != "" {
		hist = historicoAte(v)
	}
	maisRecente := true
	for _, x := range todas() {
		if x.SistemaID == v.SistemaID && x.Situacao == "concluída" && x.Inicio > v.Inicio {
			maisRecente = false
			break
		}
	}
	var idsAnt map[string]bool
	if anterior != nil {
		idsAnt = map[string]bool{}
		for _, a := range anterior.Achados {
			idsAnt[a.ID] = true
		}
	}
	gestao := func(g *Grupo) *bGestao {
		x := &bGestao{C: c, V: v, Aberta: !foraDasContas(v, g.ID), Nova: idsAnt != nil && !idsAnt[g.ID],
			Retestar: maisRecente && v.SistemaID != "", Reteste: bLerReteste(v, g.ID)}
		if v.SistemaID != "" {
			x.Trat = tratamentoDe(v.SistemaID, g.ID)
			x.Desde = abertaDesde(hist, v, g.ID)
		}
		if maisRecente && x.Desde != "" {
			x.Prazo = prazoDe(g.Info.Sev, x.Desde, agora)
		}
		return x
	}
	var ativos, fora []Grupo
	for _, g := range grupos {
		if foraDasContas(v, g.ID) {
			fora = append(fora, g)
		} else {
			ativos = append(ativos, g)
		}
	}
	cves := bCVEsDaVarredura(ativos)
	secaoFora := ""
	if len(fora) > 0 {
		secaoFora = `<section class="grupo-gravidade" aria-labelledby="grupo-desconsideradas"><h3 class="grupo-gravidade-titulo" id="grupo-desconsideradas">Desconsideradas <span class="contagem">` + strconv.Itoa(len(fora)) + `</span></h3><p class="secao-descricao mb-4">` + bTextoFora(v, fora, "Marcadas como falso positivo ou risco aceito. Não entram na contagem nem no risco geral. Para voltar a contar, mude a situação para Aberta.", "Marcadas como falso positivo ou risco aceito, ou descartadas pela IA como alarme falso. Não entram na contagem nem no risco geral. Para voltar a contar, mude a situação para Aberta (nas descartadas pela IA, use Manter no relatório).") + `</p>`
		for i := range fora {
			secaoFora += bFalhaHTML(&fora[i], gestao(&fora[i]))
		}
		secaoFora += `</section>`
	}
	excluir := ""
	if admin {
		excluir = confirmar(c, "/varreduras/"+v.ID+"/excluir", ic("lixo")+"Excluir", "<strong>Excluir este relatório?</strong> Ele some do histórico e da visão geral. A exclusão fica registrada na auditoria e não pode ser desfeita.", "Excluir relatório", "botao botao--fantasma")
	}
	paginas, temPaginas := bNumero(v.Paginas)
	parametros, temParametros := bNumero(v.Parametros)
	traco := func(f float64, ok bool) string {
		if ok {
			return bNumTexto(f)
		}
		return "—"
	}
	fim, dur := "—", "—"
	if v.Fim != "" {
		fim, dur = dataCompleta(v.Fim), duracao(v.Inicio, v.Fim)
	}
	perfil := v.Perfil
	if perfil == "" {
		perfil = "padrao"
	}
	nuclei := "—"
	if v.UsouNuclei != nil {
		if *v.UsouNuclei {
			nuclei = "Rodou"
		} else {
			nuclei = "Não instalado"
		}
	}
	nomePerfil := v.Perfil
	if f, ok := regras.Atual().Perfis[perfil]; ok && f.Nome != "" {
		nomePerfil = f.Nome
	}
	meta := [][2]string{{"Executada por", Esc(quem)}, {"Início", dataCompleta(v.Inicio) + ` <span class="texto-3">` + relativa(v.Inicio, agora) + `</span>`}, {"Fim", fim},
		{"Duração", dur}, {"Login", bDescLogin(v, sistema)}, {"Perfil", Esc(nomePerfil)}, {"Páginas visitadas", traco(paginas, temPaginas)}, {"Parâmetros testados", traco(parametros, temParametros)},
		{"Nuclei", nuclei}}
	if a := bLerInfo(v.API); a != nil {
		meta = append(meta, [2]string{"API (Swagger)", Esc(a.Detalhe)})
	}
	if a := bLerInfo(v.Navegador); a != nil {
		meta = append(meta, [2]string{"Navegador", Esc(a.Detalhe)})
	}
	if v.Precisao != nil {
		meta = append(meta, [2]string{"Testes de ataque", bPrecisaoTexto(v.Precisao)})
	}
	qs := ""
	if v.SistemaID != "" {
		qs = "?sistema=" + bEncodeURI(v.SistemaID)
	}
	deNovo := `<a class="botao botao--secundario botao--pequeno" href="/varreduras` + qs + `">` + ic("atualizar") + `Iniciar de novo</a>`
	iniciarDeNovo := `<span class="alerta-acao">` + deNovo + `</span>`
	estado := ""
	as := ""
	if v.Fim != "" {
		as = ` às ` + hora(v.Fim)
	}
	if v.Situacao == "cancelada" {
		if v.Motivo == "horario" || v.Motivo == "manutencao" {
			porque := "entrou no horário proibido do sistema"
			if v.Motivo == "manutencao" {
				porque = "começou a janela de manutenção do sistema"
			}
			estado = alerta("info", `<strong>Varredura parada sozinha</strong>`+as+`: `+porque+`. O relatório mostra só o que foi testado até ali.`, iniciarDeNovo)
		} else {
			estado = alerta("info", `<strong>Varredura cancelada</strong>`+as+`. O relatório mostra só o que foi testado até ali.`, iniciarDeNovo)
		}
	}
	if v.Situacao == "interrompida" {
		estado = alerta("aviso", "<strong>Varredura interrompida.</strong> A Sonda reiniciou durante a varredura (atualização ou desligamento do servidor). O relatório mostra o que foi testado até ali.", iniciarDeNovo)
	}
	if v.Enxugada != "" {
		estado = alerta("info", `<strong>Detalhes apagados em `+dataCurta(v.Enxugada)+`</strong>, pelo prazo de guarda das Configurações. Ficaram só os tipos de falha e as contagens, que a evolução e as notas usam.`) + estado
	}
	evolucao := ""
	if v.SistemaID != "" {
		evolucao = `<a class="botao botao--secundario" href="/evolucao/` + v.SistemaID + `">` + ic("sobe") + `Evolução</a>`
	}
	metaHTML := ""
	for _, m := range meta {
		metaHTML += `<div class="metadado"><dt>` + m[0] + `</dt><dd>` + m[1] + `</dd></div>`
	}
	// Uma linha com o essencial; o resto fica em "Detalhes técnicos".
	situacaoTxt := map[string]string{"concluída": "Concluída", "cancelada": "Cancelada", "falhou": "Falhou", "interrompida": "Interrompida"}[v.Situacao]
	if situacaoTxt == "" {
		situacaoTxt = Esc(v.Situacao)
	}
	resumoLinha := []string{situacaoTxt + ` em ` + fim, `<span title="Início: ` + dataCompleta(v.Inicio) + `">` + dur + `</span>`, `por ` + Esc(quem), `perfil ` + Esc(nomePerfil)}
	if loginOk(v) {
		resumoLinha = append(resumoLinha, "com login")
	} else {
		resumoLinha = append(resumoLinha, "sem login")
	}
	if temPaginas {
		resumoLinha = append(resumoLinha, plural(int(paginas), "página", "páginas"))
	}
	baixar := `<details class="confirmar menu-acoes"><summary class="botao botao--secundario">` + ic("baixar") + `Baixar` + ic("baixo", "icone--14") + `</summary><div class="confirmar-caixa menu-acoes-caixa"><a class="botao botao--fantasma" href="/falhas.csv?varredura=` + v.ID + `" download>` + ic("baixar") + `Planilha (CSV)</a><a class="botao botao--fantasma" href="/varreduras/` + v.ID + `.json" download>` + ic("json") + `Dados completos (JSON)</a></div></details>`
	cabeca := `<header class="relatorio-cabecalho">
  <div class="relatorio-topo">
    <div class="titulo-bloco"><p class="sobretitulo">` + migalha("/varreduras", "Varreduras", "Relatório de varredura") + `</p><h1 class="titulo-pagina">` + titulo + `</h1><p class="relatorio-endereco">` + Esc(v.Alvo) + `</p><p class="relatorio-resumo">` + strings.Join(resumoLinha, ` <span aria-hidden="true">·</span> `) + `</p></div>
    <div class="acoes nao-imprimir"><a class="botao botao--secundario" href="/varreduras/` + v.ID + `/imprimir">` + ic("imprimir") + `Versão para imprimir</a><a class="botao botao--secundario" href="/varreduras/` + v.ID + `/conformidade">` + ic("escudo") + `Conformidade</a>` + evolucao + baixar + excluir + `</div>
  </div>
  <details class="detalhes-varredura"><summary>` + ic("direita", "icone--14") + `Detalhes técnicos da varredura</summary><dl class="metadados">` + metaHTML + `</dl></details>
  ` + bAvisoFirewall(v) + bFaixaLogin(v, sistema, admin) + `
</header>` + avisos(c) + estado
	vazio := func(tipo, icone, t, texto string, extra ...string) string {
		return `<div class="vazio"><span class="vazio-icone vazio-icone--` + tipo + `">` + ic(icone) + `</span><h2 class="vazio-titulo">` + t + `</h2><p class="vazio-texto">` + texto + `</p>` + ou(extra, 0, "") + `</div>`
	}
	tituloTela := "Relatório " + v.Sistema
	if v.Sistema == "" {
		tituloTela = "Relatório " + v.Alvo
	}
	corpo := ""
	switch {
	case v.Situacao == "falhou":
		erro := ""
		if v.Erro != "" {
			erro = "<pre class=\"evidencia mt-2\"><span class=\"evidencia-rotulo\">Mensagem</span>\n" + Esc(v.Erro) + `</pre>`
		}
		corpo = vazio("erro", "x", "A varredura falhou", "Nada, ou quase nada, foi testado. Este relatório não diz nada sobre a segurança do sistema.",
			erro+`<ul class="vazio-lista"><li>`+ic("check")+`Confira se o sistema estava no ar nesse horário.</li><li>`+ic("check")+`Confira se o servidor da Sonda alcança o endereço do sistema.</li></ul><div class="acoes">`+deNovo+`</div>`)
	case temPaginas && paginas == 0:
		corpo = vazio("aviso", "globo", "Nenhuma página respondeu", "Confira se o endereço está acessível a partir do servidor da Sonda. Se o sistema usa um certificado da rede interna, marque “Aceitar certificado interno” no cadastro do sistema e rode de novo.")
	case len(grupos) > 0 && len(ativos) == 0:
		corpo = vazio("sucesso", "ok", "Nenhuma falha aberta", "Tudo o que a varredura encontrou foi marcado como falso positivo ou risco aceito.") + secaoFora
	case len(grupos) == 0:
		txt := ""
		if temPaginas {
			txt = `As ` + plural(int(paginas), "página", "páginas") + ` e os ` + plural(int(parametros), "parâmetro", "parâmetros") + ` testados não mostraram falhas conhecidas. `
		}
		fimTxt := ": sem login, a área logada não foi testada."
		if loginOk(v) {
			fimTxt = "."
		}
		corpo = vazio("sucesso", "ok", "Nenhuma falha encontrada", txt+`Isso vale para o que a varredura alcançou`+fimTxt)
	}
	if corpo != "" {
		return Layout(tituloTela, cabeca+corpo, c, "varreduras", "")
	}

	total := len(ativos)
	x := 0.0
	distribuicao := ""
	for _, k := range grav {
		if n[k] == 0 {
			continue
		}
		w := float64(n[k]) / float64(total) * 1000
		distribuicao += `<rect class="m-` + indef(cl, k) + `" x="` + bToFixed1(x) + `" y="0" width="` + bToFixed1(math.Max(w-6, 1)) + `" height="8"/>`
		x += w
	}
	regua := `<section class="regua mb-6" aria-label="Resumo por gravidade"><div class="regua-item regua-item--risco"><div class="risco-geral"><span class="risco-rotulo">Risco geral</span><span class="risco-valor risco-valor--` + indef(cl, pior) + `">` + nivel(pior) + indef(Rotulo, pior) + `</span><span class="risco-nota">Definido pela falha mais grave encontrada.</span></div><svg class="distribuicao" viewBox="0 0 1000 8" preserveAspectRatio="none" aria-hidden="true" focusable="false">` + distribuicao + `</svg></div>`
	for _, k := range grav {
		if n[k] != 0 {
			fk := op.Filtro
			fk.Gravidade = k
			atual := ""
			if op.Filtro.Gravidade == k {
				fk.Gravidade, atual = "", ` regua-item--ativo" aria-current="true`
			}
			regua += `<a class="regua-item regua-item--` + indef(cl, k) + atual + `" href="` + Esc(fk.url(v.ID)) + `" title="Mostrar só estas"><span class="regua-rotulo">` + nivel(k) + indef(Rotulo, k) + `</span><span class="regua-numero">` + strconv.Itoa(n[k]) + `</span></a>`
		} else {
			regua += `<div class="regua-item regua-item--` + indef(cl, k) + `"><span class="regua-rotulo">` + nivel(k) + indef(Rotulo, k) + `</span><span class="regua-numero">0</span></div>`
		}
	}
	regua += `</section>`
	f := op.Filtro
	passa := func(g *Grupo) bool {
		return (f.Gravidade == "" || g.Info.Sev == f.Gravidade) && (f.Certeza == "" || bCertezaGrupo(g) == f.Certeza) && (!f.Novas || idsAnt != nil && !idsAnt[g.ID])
	}
	secoes := ""
	indice := ""
	mostradas := 0
	for _, k := range grav {
		nk := 0
		for i := range ativos {
			if ativos[i].Info.Sev == k && passa(&ativos[i]) {
				nk++
			}
		}
		if nk == 0 {
			continue
		}
		mostradas += nk
		secoes += `<section class="grupo-gravidade" aria-labelledby="grupo-` + indef(cl, k) + `"><h3 class="grupo-gravidade-titulo" id="grupo-` + indef(cl, k) + `">` + indef(pluralSev, k) + ` <span class="contagem">` + strconv.Itoa(nk) + `</span></h3>`
		for i := range ativos {
			if ativos[i].Info.Sev == k && passa(&ativos[i]) {
				secoes += bFalhaHTML(&ativos[i], gestao(&ativos[i]))
			}
		}
		secoes += `</section>`
		indice += `<li><a href="#grupo-` + indef(cl, k) + `"><span>` + indef(pluralSev, k) + `</span><span class="num">` + strconv.Itoa(nk) + `</span></a></li>`
	}
	if f.ativo() {
		if mostradas == 0 {
			secoes = `<div class="vazio vazio--compacto"><p class="vazio-texto">Nenhuma falha com este filtro. <a href="` + Esc(FiltroRelatorio{}.url(v.ID)) + `">Mostrar todas</a></p></div>`
		}
	} else {
		secoes += secaoFora
	}
	// Novas e corrigidas em relação à anterior. Só numa varredura concluída a ausência quer dizer "corrigida".
	novas := 0
	if idsAnt != nil {
		for _, g := range ativos {
			if !idsAnt[g.ID] {
				novas++
			}
		}
	}
	idsAgora := map[string]bool{}
	for _, a := range v.Achados {
		idsAgora[a.ID] = true
	}
	var corrigidas []Grupo
	if anterior != nil && v.Situacao == "concluída" {
		for _, g := range Agrupar(abertos(anterior)) {
			if !idsAgora[g.ID] {
				corrigidas = append(corrigidas, g)
			}
		}
	}
	mudancas, comparacao := "", ""
	if anterior != nil {
		nv := "Nenhuma falha nova"
		if novas > 0 {
			nv = `<strong>` + plural(novas, "falha nova", "falhas novas") + `</strong>`
		}
		cr := "nenhuma corrigida"
		lista := ""
		if len(corrigidas) > 0 {
			cr = `<strong class="texto-sucesso">` + plural(len(corrigidas), "corrigida", "corrigidas") + `</strong>`
			lista = `<ul class="lista-corrigidas" aria-label="Corrigidas desde a anterior">`
			for _, g := range corrigidas {
				lista += `<li>` + ic("check") + `<span>` + Esc(g.Info.Titulo) + `</span></li>`
			}
			lista += `</ul>`
		}
		mudancas = `<div><h2 class="lado-titulo">Desde ` + diaMes(anterior.Inicio) + `</h2>
<p class="pequeno">` + nv + ` · ` + cr + `</p>
` + lista + `</div>`
		linhas := ""
		for _, k := range sev4 {
			d := n[k] - nAnt[k]
			dif := "0"
			if d > 0 {
				dif = `<span class="tendencia tendencia--pior">+` + strconv.Itoa(d) + `</span>`
			} else if d < 0 {
				dif = `<span class="tendencia tendencia--melhor">−` + strconv.Itoa(-d) + `</span>`
			}
			linhas += `<tr><th scope="row">` + Rotulo[k] + `</th><td class="num">` + strconv.Itoa(nAnt[k]) + `</td><td class="num">` + strconv.Itoa(n[k]) + `</td><td class="num">` + dif + `</td></tr>`
		}
		comparacao = `<div><h2 class="lado-titulo">Em relação à anterior</h2>
<table class="tabela tabela--densa"><thead><tr><th scope="col"></th><th scope="col" class="num">` + diaMes(anterior.Inicio) + `</th><th scope="col" class="num">Agora</th><th scope="col" class="num">Dif.</th></tr></thead><tbody>` + linhas + `</tbody></table></div>`
	}
	ateParada := ""
	if v.Situacao == "cancelada" || v.Situacao == "interrompida" {
		ateParada = " até a parada"
	}
	secaoCVEs := ""
	if len(cves) > 0 {
		linhas := ""
		for _, x := range cves {
			sev := "—"
			if bEhGravidade(x.Sev) {
				sev = gravidade(x.Sev)
			}
			if bVerdade(x.CVSS) {
				sev += ` <span class="cve-cvss">CVSS ` + Esc(bTextoJS(x.CVSS)) + `</span>`
			}
			resumo := `<span class="texto-3">—</span>`
			if x.Resumo != "" {
				resumo = Esc(x.Resumo)
			}
			linhas += `<tr><td class="sem-quebra"><a class="cve-id" href="` + bLinkNvd(x.ID) + `" ` + bExterno + `>` + Esc(x.ID) + `</a></td><td class="sem-quebra">` + sev + `</td><td><a href="#` + x.Ancora + `">` + Esc(x.Falha) + `</a></td><td class="quebra">` + resumo + `</td></tr>`
		}
		secaoCVEs = `<section class="secao-cves" aria-labelledby="t-cves">
      <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-cves">CVEs encontrados <span class="contagem">` + strconv.Itoa(len(cves)) + `</span></h2><span class="secao-descricao">Falhas públicas e catalogadas dos softwares que o sistema usa. Cada código abre a ficha oficial na NVD.</span></div>
      <div class="tabela-envoltorio"><table class="tabela tabela--densa tabela-cves">
        <caption class="visualmente-oculto">CVEs desta varredura, do mais grave para o mais leve</caption>
        <thead><tr><th scope="col">CVE</th><th scope="col">Gravidade</th><th scope="col">Onde</th><th scope="col">O que permite</th></tr></thead>
        <tbody>` + linhas + `</tbody>
      </table></div>
    </section>`
		indice += `<li><a href="#t-cves"><span>CVEs</span><span class="num">` + strconv.Itoa(len(cves)) + `</span></a></li>`
	}
	legenda := ""
	if bTemCerteza(ativos) {
		legenda = ` O selo ao lado do título diz a certeza: <strong>Confirmada</strong> (há prova), <strong>Provável</strong> ou <strong>Indício</strong> (confira à mão).`
	}
	compartilhar := ""
	if admin && v.Situacao == "concluída" {
		compartilhar = bBlocoCompartilhar(c, v, op.Links)
	}
	return Layout(tituloTela, cabeca+regua+bBlocoIA(c, v, ativos)+bFiltros(v, f, ativos, idsAnt, mostradas)+`
<div class="relatorio-corpo">
  <section aria-labelledby="t-falhas">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-falhas">Falhas abertas`+ateParada+` <span class="contagem">`+strconv.Itoa(total)+`</span></h2><span class="secao-descricao">Agrupadas por tipo, da mais grave para a mais leve. Críticas e altas já vêm abertas.`+legenda+`</span></div>
    `+secoes+`
    `+secaoCVEs+`
  </section>
  <aside class="relatorio-lado" aria-label="Navegação do relatório">
    <nav aria-labelledby="t-indice"><h2 class="lado-titulo" id="t-indice">Nesta página</h2><ul class="indice">`+indice+`</ul></nav>
    `+mudancas+`
    `+comparacao+`
    `+compartilhar+`
  </aside>
</div>`, c, "varreduras", "")
}

// Link só de leitura para quem não tem conta (fornecedor, auditoria). Aparece uma vez; depois só a lista para revogar.
func bBlocoCompartilhar(c *Ctx, v *banco.Varredura, links []banco.Compartilhado) string {
	agora := float64(c.Agora.UnixMilli())
	novo := ""
	if c.LinkNovo != "" {
		novo = `<div class="chave-nova" role="status"><p class="chave-nova-topo">` + ic("cadeado") + `Link criado</p><pre class="evidencia chave-nova-valor" tabindex="0">` + Esc(c.LinkNovo) + `</pre><p class="minimo">Copie agora: ele <strong>não aparece de novo</strong>. Mande por um canal seguro.</p></div>`
	}
	ativos := ""
	for _, x := range links {
		if t, ok := ms(x.Expira); !ok || t <= agora {
			continue
		}
		ev := " · com evidências"
		if x.SemEvidencia {
			ev = ""
		}
		aberto := "ainda não foi aberto"
		if x.Acessos != 0 {
			aberto = `aberto ` + plural(x.Acessos, "vez", "vezes") + `, a última ` + relativa(x.UltimoAcesso, c.Agora)
		}
		ativos += `<li><span>vale até ` + diaHora(x.Expira) + ev + `<span class="minimo texto-3">` + aberto + `</span></span>` + formBotao(c, "/varreduras/"+v.ID+"/compartilhar/revogar?link="+x.ID, "Revogar", "botao botao--link pequeno") + `</li>`
	}
	if ativos != "" {
		ativos = `<ul class="links-ativos">` + ativos + `</ul>`
	}
	opcoes := ""
	for _, d := range []struct {
		d int
		t string
	}{{1, "1 dia"}, {3, "3 dias"}, {7, "7 dias"}, {30, "30 dias"}} {
		sel := ""
		if d.d == 7 {
			sel = " selected"
		}
		opcoes += `<option value="` + strconv.Itoa(d.d) + `"` + sel + `>` + d.t + `</option>`
	}
	return `<section class="compartilhar nao-imprimir" aria-labelledby="t-compartilhar">
  <h2 class="lado-titulo" id="t-compartilhar">Compartilhar com quem não tem conta</h2>
  ` + novo + `
  ` + ativos + `
  <form class="formulario formulario--compacto" method="post" action="/varreduras/` + v.ID + `/compartilhar">` + campoCsrf(c) + `
    <div class="campo"><label class="campo-rotulo" for="link-validade">Vale por</label><span class="selecao"><select class="entrada" id="link-validade" name="dias">` + opcoes + `</select>` + ic("baixo") + `</span></div>
    <label class="caixa-selecao"><input type="checkbox" name="evidencia" value="1"><span class="caixa-selecao-texto">Incluir as evidências</span><span class="campo-dica">Sem elas, vão só o risco, a correção e onde está cada falha.</span></label>
    <button class="botao botao--secundario botao--bloco" type="submit">` + ic("mais") + `Criar link</button>
  </form>
  <p class="minimo texto-3">Mostra a versão para imprimir desta varredura, sem o nome de quem executou. Cada abertura fica na auditoria.</p>
</section>`
}

// ---------- 08 Impressão ----------

// OpImpressao: as opções { anterior, sistema, compartilhado } da versão para imprimir.
type OpImpressao struct {
	Anterior      *banco.Varredura
	Sistema       *banco.Sistema
	Compartilhado *banco.Compartilhado // aberta pelo link compartilhado, sem conta (c pode ser nil)
}

var bRiscoTxt = map[string]string{"crítica": "crítico", "alta": "alto", "média": "médio", "baixa": "baixo", "info": "baixo"}

// TelaImpressao: o relatório em folha A4 (Ctrl+P), também o que abre pelo link compartilhado.
func TelaImpressao(c *Ctx, v *banco.Varredura, quem string, op OpImpressao) string {
	anterior, sistema, comp := op.Anterior, op.Sistema, op.Compartilhado
	if comp != nil && comp.SemEvidencia {
		copia := *v
		copia.Achados = make([]banco.Achado, len(v.Achados))
		for i, a := range v.Achados {
			a.Evidencia = ""
			copia.Achados[i] = a
		}
		v = &copia
	}
	if comp != nil {
		quem = "equipe de segurança"
	}
	todos := Agrupar(v.Achados)
	n := contagem(abertos(v))
	pior := piorSev(n)
	var grupos, fora []Grupo
	for _, g := range todos {
		if foraDasContas(v, g.ID) {
			fora = append(fora, g)
		} else {
			grupos = append(grupos, g)
		}
	}
	var idsAnt map[string]bool
	if anterior != nil {
		idsAnt = map[string]bool{}
		for _, a := range anterior.Achados {
			idsAnt[a.ID] = true
		}
	}
	nome := v.Sistema
	if nome == "" {
		nome = semProtocolo(v.Alvo)
	}
	nome = Esc(nome)
	urgentes := n["crítica"] + n["alta"]
	dataDoc := ""
	if v.Inicio != "" {
		dataDoc = dataCurta(v.Inicio)
	}
	doc := `<div class="folha-cabecalho"><span class="marca">` + marca + `<span class="marca-nome">sonda</span></span><span>` + nome + ` · ` + dataDoc + `</span></div>`
	falhas := ""
	for i := range grupos {
		g := &grupos[i]
		extra := ""
		if idsAnt != nil && !idsAnt[g.ID] {
			extra = " (nova)"
		}
		if t := tratamentoDe(v.SistemaID, g.ID); t != nil {
			extra += ` · ` + strings.ToLower(indef(Estados, t.Estado))
		}
		refs := ""
		if cves, cwes := bRefsGrupo(g); len(cves) > 0 || len(cwes) > 0 {
			var p []string
			for _, x := range bOrdenarCVEs(cves) {
				t := x.ID
				if x.Resumo != "" {
					t += ` (` + x.Resumo + `)`
				}
				p = append(p, Esc(t))
			}
			for _, k := range cwes {
				t := "CWE-" + strconv.Itoa(k)
				if bNomeCWE(k) != "" {
					t += " " + bNomeCWE(k)
				}
				p = append(p, Esc(t))
			}
			refs = `<h4>Referências</h4><p>` + strings.Join(p, " · ") + `</p>`
		}
		normas := ""
		if t := bTextoNormas(bNormasGrupo(g)); len(t) > 0 {
			normas = `<h4>Normas</h4><p>` + Esc(strings.Join(t, " · ")) + `</p>`
		}
		onde := ""
		for j := 0; j < len(g.Itens) && j < bMostrar; j++ {
			onde += bLocalHTML(&g.Itens[j], false)
		}
		if len(g.Itens) > bMostrar {
			onde += `<p class="doc-nota">E mais ` + plural(len(g.Itens)-bMostrar, "local", "locais") + ` (lista completa no JSON).</p>`
		}
		falhas += `<article class="doc-falha"><div class="doc-falha-topo">` + gravidade(g.Info.Sev) + `<span class="doc-falha-titulo">` + Esc(g.Info.Titulo) + extra + `</span><span class="doc-falha-locais">` + plural(len(g.Itens), "local", "locais") + `</span></div>
<h4>O risco</h4><p>` + Esc(g.Info.Risco) + `</p><h4>Como corrigir</h4><p>` + Esc(g.Info.Correcao) + `</p>` + refs + normas + `<h4>Onde</h4>` + onde + `</article>`
	}
	barra := `<a class="botao botao--fantasma botao--pequeno" href="/varreduras/` + v.ID + `">` + ic("esquerda") + `Voltar ao relatório</a>`
	if comp != nil {
		emp := empresa()
		if emp == "" {
			emp = "empresa"
		}
		barra = `<span>Link compartilhado pela ` + Esc(emp) + `, só para leitura. Vale até ` + diaHora(comp.Expira) + `.</span>`
	}
	rotuloEmp := ""
	if empresa() != "" {
		rotuloEmp = ` · ` + Esc(empresa())
	}
	fimHora := ""
	if v.Fim != "" {
		fimHora = ` às ` + hora(v.Fim)
	}
	paginas, _ := bNumero(v.Paginas)
	parametros, _ := bNumero(v.Parametros)
	perfil := ""
	if v.Perfil != "" && v.Perfil != "padrao" {
		perfil = ` · perfil ` + Esc(bNomePerfil(v.Perfil))
	}
	atencao := ""
	if v.Situacao != "concluída" {
		e := ""
		if v.Erro != "" {
			e = ` (` + Esc(v.Erro) + `)`
		}
		atencao = `<p class="doc-nota"><strong>Atenção:</strong> varredura ` + Esc(v.Situacao) + e + `. O relatório cobre só o que foi testado.</p>`
	}
	contagens := ""
	for _, k := range regras.Atual().Gravidades {
		contagens += `<div class="doc-contagem doc-contagem--` + indef(cl, k) + `"><span class="doc-contagem-rotulo">` + nivel(k) + indef(Rotulo, k) + `</span><span class="doc-contagem-num">` + strconv.Itoa(n[k]) + `</span></div>`
	}
	risco := `<strong>Nenhuma falha encontrada</strong> no que a varredura alcançou.`
	if pior != "" {
		u := "Nenhuma falha crítica ou alta encontrada."
		if urgentes > 0 {
			u = `Há ` + plural(urgentes, "falha crítica ou alta", "falhas críticas ou altas") + `: devem ser corrigidas antes das outras.`
		}
		risco = `<strong>Risco geral: ` + indef(bRiscoTxt, pior) + `.</strong> ` + u
	}
	top5 := ""
	if len(grupos) > 0 {
		top5 = `<h2 class="doc-secao-titulo">As ` + strconv.Itoa(min(5, len(grupos))) + ` falhas mais graves</h2>
<ol class="doc-top5">`
		for _, g := range grupos[:min(5, len(grupos))] {
			top5 += `<li>` + gravidade(g.Info.Sev) + `<p><strong>` + Esc(g.Info.Titulo) + `:</strong> ` + Esc(g.Info.Risco) + `</p></li>`
		}
		top5 += `</ol>`
	}
	compara := ""
	if anterior != nil {
		nAnt := contagem(abertos(anterior))
		var p []string
		for _, k := range sev4 {
			p = append(p, strings.ToLower(pluralSev[k])+" "+strconv.Itoa(nAnt[k])+" → "+strconv.Itoa(n[k]))
		}
		compara = `<p class="doc-nota">Em relação à varredura anterior (` + dataCurta(anterior.Inicio) + `): ` + strings.Join(p, "; ") + `.</p>`
	}
	if falhas != "" {
		falhas = `<h2 class="doc-secao-titulo">Todas as falhas abertas</h2>` + falhas
	}
	desc := ""
	if len(fora) > 0 {
		desc = `<h2 class="doc-secao-titulo">Desconsideradas</h2><p class="doc-nota">` + bTextoFora(v, fora, "Falhas marcadas como falso positivo ou risco aceito. Não entram no resumo acima.", "Falhas marcadas como falso positivo ou risco aceito, ou descartadas pela IA como alarme falso. Não entram no resumo acima.") + `</p><ul class="doc-desconsideradas">`
		for _, g := range fora {
			t := tratamentoDe(v.SistemaID, g.ID)
			if !desconsiderada(v.SistemaID, g.ID) {
				desc += `<li><strong>` + Esc(g.Info.Titulo) + `</strong>: descartada pela IA como alarme falso (` + Esc(v.IA.Triagem[g.ID].Motivo) + `)</li>`
				continue
			}
			quemT := t.Nome
			if quemT == "" {
				quemT = t.Por
			}
			nt := ""
			if t.Nota != "" {
				nt = ` (` + Esc(t.Nota) + `)`
			}
			desc += `<li><strong>` + Esc(g.Info.Titulo) + `</strong>: ` + strings.ToLower(indef(Estados, t.Estado)) + ` por ` + Esc(quemT) + ` em ` + dataCurta(t.Em) + nt + `</li>`
		}
		desc += `</ul>`
	}
	entrou := ""
	if loginOk(v) {
		entrou = ", entrou com o usuário de teste"
	}
	tituloTela := "Relatório " + v.Sistema
	if v.Sistema == "" {
		tituloTela = "Relatório " + v.Alvo
	}
	return cabecaHTML(tituloTela, "") + `
<body>
<div class="documento">
  <div class="documento-barra">` + barra + `<span>Use Ctrl+P (ou ⌘P) e escolha “Salvar como PDF”. Papel A4, margens padrão.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>` + doc + `</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Relatório de varredura de segurança` + rotuloEmp + `</p>
<h1 class="doc-titulo">` + nome + `</h1>
<p class="doc-endereco">` + Esc(v.Alvo) + `</p>
<dl class="doc-meta">
  <div><dt>Data</dt><dd>` + dataCompleta(v.Inicio) + fimHora + `</dd></div>
  <div><dt>Executada por</dt><dd>` + Esc(quem) + `</dd></div>
  <div><dt>Login</dt><dd>` + bDescLogin(v, sistema) + `</dd></div>
  <div><dt>Alcance</dt><dd>` + plural(int(paginas), "página", "páginas") + ` · ` + plural(int(parametros), "parâmetro", "parâmetros") + perfil + `</dd></div>
</dl>
` + atencao + `
<h2 class="doc-secao-titulo">Resumo</h2>
<div class="doc-contagens">` + contagens + `</div>
<p class="doc-risco">` + risco + `</p>
` + bResumoIAImpressao(v) + top5 + `
` + compara + `
` + falhas + `
` + desc + `
<h2 class="doc-secao-titulo">Sobre este relatório</h2>
<p class="doc-nota">A Sonda navegou pelo sistema a partir do endereço cadastrado, sem sair dele` + entrou + ` e testou cada parâmetro encontrado. Uma falha “possível” foi indicada pela resposta do sistema, mas vale confirmar no código. Nenhum dado sensível encontrado foi copiado para este relatório.</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Relatório de varredura de segurança</span><span></span></div>
</section>
</div>
</body>
</html>`
}
