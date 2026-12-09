package telas

// Mapa de conformidade de uma varredura (para imprimir): situação de cada categoria do OWASP Top 10, de cada
// requisito do PCI DSS e da LGPD, pelas falhas abertas. As normas vêm de internal/regras.

import (
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ItemOwasp: uma categoria do OWASP Top 10 no mapa.
type ItemOwasp struct {
	K        string
	Nome     string
	Alcance  string
	Nota     string
	Fal      []Grupo
	Situacao string // falha | ok | parcial | fora | nao_testado
}

// ItemPCI: um requisito do PCI DSS no mapa.
type ItemPCI struct {
	K, Nome string
	Fal     []Grupo
}

// Mapa: o resultado de MapaConformidade.
type Mapa struct {
	Owasp     []ItemOwasp
	PCI       []ItemPCI
	Dados     []Grupo // falhas que podem expor dados pessoais (LGPD)
	SemClasse []Grupo // sem norma conhecida (Nuclei sem etiqueta conhecida)
}

// MapaConformidade: OWASP, PCI DSS e LGPD pelas falhas abertas da varredura (sem as informativas).
func MapaConformidade(v *banco.Varredura) Mapa {
	r := regras.Atual()
	type com struct {
		g  Grupo
		nm *regras.Norma
	}
	var l []com
	for _, g := range Agrupar(abertos(v)) {
		if g.Info.Sev != "info" {
			l = append(l, com{g, bNormasGrupo(&g)})
		}
	}
	nuclei := v.UsouNuclei != nil && *v.UsouNuclei
	params, _ := bNumero(v.Parametros)
	var m Mapa
	for _, k := range r.OrdemOwasp {
		o := r.Owasp[k]
		var fal []Grupo
		for _, x := range l {
			if x.nm != nil && x.nm.Owasp == k {
				fal = append(fal, x.g)
			}
		}
		sit := "ok"
		switch {
		case len(fal) > 0:
			sit = "falha"
		case o.Alcance == "fora":
			sit = "fora"
		case o.Alcance == "nuclei" && !nuclei:
			sit = "nao_testado"
		case k == "A10" && params == 0 && !nuclei:
			sit = "nao_testado"
		case k == "A07" && !loginOk(v):
			sit = "parcial"
		case o.Alcance == "parcial":
			sit = "parcial"
		}
		m.Owasp = append(m.Owasp, ItemOwasp{K: k, Nome: o.Nome, Alcance: o.Alcance, Nota: o.Nota, Fal: fal, Situacao: sit})
	}
	for _, k := range r.OrdemPCI {
		var fal []Grupo
		for _, x := range l {
			if x.nm != nil && bContem(x.nm.PCI, k) {
				fal = append(fal, x.g)
			}
		}
		m.PCI = append(m.PCI, ItemPCI{K: k, Nome: r.PCI[k], Fal: fal})
	}
	for _, x := range l {
		if x.nm == nil {
			m.SemClasse = append(m.SemClasse, x.g)
		} else if x.nm.Dados {
			m.Dados = append(m.Dados, x.g)
		}
	}
	return m
}

func bContem(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

var bSituacaoNorma = map[string]string{"falha": "Falha encontrada", "ok": "Nada encontrado", "parcial": "Nada encontrado (cobertura parcial)", "fora": "Fora do alcance", "nao_testado": "Não testado"}

// bPiorDe: a gravidade mais alta entre as falhas.
func bPiorDe(fal []Grupo) string {
	s := make([]string, len(fal))
	for i, g := range fal {
		s[i] = g.Info.Sev
	}
	sort.SliceStable(s, func(a, b int) bool { return nivelSev[s[a]] > nivelSev[s[b]] })
	return s[0]
}

func bListaFalhas(fal []Grupo) string {
	p := make([]string, len(fal))
	for i, g := range fal {
		p[i] = Esc(g.Info.Titulo) + ` <span class="doc-fraco">(` + strings.ToLower(indef(Rotulo, g.Info.Sev)) + `)</span>`
	}
	return strings.Join(p, "; ")
}

// bK07: nota do A07 sem login: explica por que a cobertura é parcial.
func bK07(o ItemOwasp, v *banco.Varredura) string {
	if o.K == "A07" && !loginOk(v) {
		return "Sem login automático: a sessão e o limite de tentativas não foram testados."
	}
	return ""
}

// bMinusculaInicial: a primeira letra em minúscula.
func bMinusculaInicial(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// OpConformidade: as opções { sistema } do mapa de conformidade.
type OpConformidade struct {
	Sistema *banco.Sistema
}

// TelaConformidade: o mapa de conformidade em folha A4 (Ctrl+P).
func TelaConformidade(c *Ctx, v *banco.Varredura, quem string, op OpConformidade) string {
	r := regras.Atual()
	m := MapaConformidade(v)
	nome := v.Sistema
	if nome == "" {
		nome = semProtocolo(v.Alvo)
	}
	nome = Esc(nome)
	comFalha := 0
	for _, o := range m.Owasp {
		if len(o.Fal) > 0 {
			comFalha++
		}
	}
	var fora []Grupo
	for _, g := range Agrupar(v.Achados) {
		if desconsiderada(v.SistemaID, g.ID) {
			fora = append(fora, g)
		}
	}
	doc := `<div class="folha-cabecalho"><span class="marca">` + marca + `<span class="marca-nome">sonda</span></span><span>` + nome + ` · ` + dataCurta(v.Inicio) + `</span></div>`
	situacao := func(fal []Grupo, sit string) string {
		t := bSituacaoNorma[sit]
		if len(fal) > 0 {
			t = gravidade(bPiorDe(fal)) + plural(len(fal), "falha", "falhas")
		}
		return `<span class="doc-situacao doc-situacao--` + sit + `">` + t + `</span>`
	}
	owasp := ""
	for _, o := range m.Owasp {
		col := `<span class="doc-fraco">—</span>`
		if len(o.Fal) > 0 {
			col = bListaFalhas(o.Fal)
		} else if o.Nota != "" && o.Situacao != "ok" {
			t := bK07(o, v)
			if t == "" {
				t = o.Nota
			}
			col = `<span class="doc-fraco">` + Esc(t) + `</span>`
		}
		owasp += `<tr><th scope="row"><span class="doc-codigo">` + o.K + `</span> ` + Esc(o.Nome) + `</th><td>` + situacao(o.Fal, o.Situacao) + `</td><td>` + col + `</td></tr>`
	}
	pci := ""
	for _, x := range m.PCI {
		sit, col := "ok", `<span class="doc-fraco">—</span>`
		if len(x.Fal) > 0 {
			sit, col = "falha", bListaFalhas(x.Fal)
		}
		pci += `<tr><th scope="row"><span class="doc-codigo">` + x.K + `</span> ` + Esc(x.Nome) + `</th><td>` + situacao(x.Fal, sit) + `</td><td>` + col + `</td></tr>`
	}
	art46, art48 := r.LGPD["art46"], r.LGPD["art48"]
	lgpd := `<p class="doc-risco doc-risco--ok"><strong>Nenhuma falha aberta que exponha dados pessoais</strong> no que a varredura alcançou. ` + Esc(art46) + `.</p>`
	if len(m.Dados) > 0 {
		itens := ""
		for _, g := range m.Dados {
			itens += `<li>` + bListaFalhas([]Grupo{g}) + `</li>`
		}
		lgpd = `<p class="doc-risco"><strong>` + plural(len(m.Dados), "falha aberta pode", "falhas abertas podem") + ` expor dados pessoais.</strong> ` + Esc(art46) + `. Se alguma for explorada, vale o ` + Esc(bMinusculaInicial(art48)) + `.</p>
<ul class="doc-desconsideradas">` + itens + `</ul>`
	}
	semClasse := ""
	if len(m.SemClasse) > 0 {
		semClasse = `<p class="doc-nota"><strong>Sem classificação:</strong> ` + bListaFalhas(m.SemClasse) + `. Vieram de templates do Nuclei sem etiqueta conhecida.</p>`
	}
	foraHTML := ""
	if len(fora) > 0 {
		t := make([]string, len(fora))
		for i, g := range fora {
			t[i] = Esc(g.Info.Titulo)
		}
		foraHTML = `<p class="doc-nota"><strong>Fora do mapa:</strong> ` + plural(len(fora), "falha marcada", "falhas marcadas") + ` como falso positivo ou risco aceito (` + strings.Join(t, "; ") + `).</p>`
	}
	rotuloEmp := ""
	if empresa() != "" {
		rotuloEmp = ` · ` + Esc(empresa())
	}
	atencao := ""
	if v.Situacao != "concluída" {
		atencao = `<p class="doc-nota"><strong>Atenção:</strong> varredura ` + Esc(v.Situacao) + `. O mapa cobre só o que foi testado.</p>`
	}
	tituloTela := "Conformidade " + v.Sistema
	if v.Sistema == "" {
		tituloTela = "Conformidade " + v.Alvo
	}
	return cabecaHTML(tituloTela, "") + `
<body>
<div class="documento">
  <div class="documento-barra"><a class="botao botao--fantasma botao--pequeno" href="/varreduras/` + v.ID + `">` + ic("esquerda") + `Voltar ao relatório</a><span>Ctrl+P (ou ⌘P) e “Salvar como PDF”.</span></div>
  <section class="folha">
<table class="folha-moldura" role="presentation"><thead><tr><td>` + doc + `</td></tr></thead><tbody><tr><td>
<p class="doc-rotulo">Mapa de conformidade` + rotuloEmp + `</p>
<h1 class="doc-titulo">` + nome + `</h1>
<p class="doc-endereco">` + Esc(v.Alvo) + `</p>
<dl class="doc-meta">
  <div><dt>Varredura</dt><dd>` + dataCompleta(v.Inicio) + `</dd></div>
  <div><dt>Executada por</dt><dd>` + Esc(quem) + `</dd></div>
  <div><dt>Login</dt><dd>` + bDescLogin(v, op.Sistema) + `</dd></div>
  <div><dt>OWASP com falha</dt><dd>` + strconv.Itoa(comFalha) + ` de ` + strconv.Itoa(len(r.OrdemOwasp)) + `</dd></div>
</dl>
` + atencao + `
<h2 class="doc-secao-titulo">OWASP Top 10 (2021)</h2>
<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Categoria</th><th scope="col">Situação</th><th scope="col">Falhas abertas</th></tr></thead>
<tbody>` + owasp + `</tbody></table>
<h2 class="doc-secao-titulo">PCI DSS 4.0</h2>
<table class="doc-tabela doc-tabela--normas"><thead><tr><th scope="col">Requisito</th><th scope="col">Situação</th><th scope="col">Falhas abertas</th></tr></thead>
<tbody>` + pci + `</tbody></table>
<p class="doc-nota">O PCI DSS tem muitos requisitos que não aparecem numa varredura web (rede, processos, registros, pessoas). Aqui estão só os que uma falha de aplicação web pode ferir.</p>
<h2 class="doc-secao-titulo">LGPD</h2>
` + lgpd + `
` + semClasse + `
` + foraHTML + `
<h2 class="doc-secao-titulo">Como ler</h2>
<p class="doc-nota">“Nada encontrado” quer dizer que a varredura não achou falha daquele tipo no que ela alcançou, não que o sistema está certificado. O mapa ajuda a mostrar onde agir e serve de apoio para auditorias, mas não substitui a avaliação de um auditor (QSA no caso do PCI DSS) nem a análise do encarregado de dados (LGPD).</p>
</td></tr></tbody></table>
<div class="folha-tela-rodape"><span>Sonda · Mapa de conformidade</span><span></span></div>
</section>
</div>
</body>
</html>`
}
