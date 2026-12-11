package motor

// ---------- Componentes com falha conhecida (CVE) ou sem suporte ----------
//
// As assinaturas, as falhas, os ciclos de suporte e os textos vêm de regras.Motor().Comp (motor-componentes.json).
// A base baixada todo dia (OSV, NVD, endoflife.date; ver m1_basefalhas.go) soma às falhas embutidas:
// UsarBaseExterna troca a base em uso.
//
//	ComponentesEm(texto, onde, hoje)  componentes em texto ("js" = conteúdo de .js, "url" = endereço, "cabecalho" =
//	                                  Server/X-Powered-By) que têm falha conhecida ou estão sem suporte em hoje (AAAA-MM-DD)
//	InfoComponente(a)                 texto da falha para o relatório (achado "componente:" + a.Chave)
//	EvidenciaComponente(a, visto)     evidência: onde foi visto, CVEs e fim de suporte

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf16"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// SemSuporte: o ramo da versão parou de receber correções. Ate "" = a data não é conhecida.
type SemSuporte struct {
	Ramo string
	Ate  string
}

// ComponenteAchado: um componente com falha conhecida ou sem suporte.
type ComponenteAchado struct {
	Chave       string
	Comp        *regras.Componente // já com a base baixada
	Versao      string
	Falhas      []regras.FalhaConhecida
	SemSuporte  *SemSuporte
	Sev         string
	RamoBom     string // ramo com suporte por pelo menos a folga das regras ("" = nenhum)
	Corrigida   string // maior versão que corrige ("" = nenhuma conhecida)
	SemCorrecao bool   // alguma falha não tem versão corrigida
	Distro      bool   // pacote de distribuição Linux: gravidade limitada
}

// ---------- Base baixada ----------

type baseExterna struct {
	componentes map[string]*compExterno
}

type compExterno struct {
	falhas []regras.FalhaConhecida
	ciclos regras.Ciclos
}

var baseEmUso atomic.Pointer[baseExterna]

var (
	reRamoBase = regexp.MustCompile(`^\d+(?:\.\d+){0,2}$`)
	reDataBase = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reMarcas   = regexp.MustCompile(`^[ix]{0,2}$`)
)

// UsarBaseExterna confere o arquivo da base baixada (JSON) e passa a usá-lo. Um arquivo estragado não pode
// derrubar a varredura: o que não estiver no formato fica de fora; sem "componentes", volta para a lista embutida
// e devolve false.
func UsarBaseExterna(b []byte) bool {
	baseEmUso.Store(nil)
	var topo map[string]json.RawMessage
	if json.Unmarshal(b, &topo) != nil || topo == nil {
		return false
	}
	brutos := map[string]json.RawMessage{}
	raw := bytes.TrimSpace(topo["componentes"])
	switch {
	case len(raw) > 0 && raw[0] == '{':
		if json.Unmarshal(raw, &brutos) != nil {
			return false
		}
	case len(raw) > 0 && raw[0] == '[': // um array também é "objeto" no JavaScript: nenhum componente
	default:
		return false
	}
	rc := &regras.Motor().Comp
	base := &baseExterna{componentes: map[string]*compExterno{}}
	for _, comp := range rc.Componentes {
		r := bytes.TrimSpace(brutos[comp.Chave])
		if len(r) == 0 || (r[0] != '{' && r[0] != '[') {
			continue
		}
		ext := &compExterno{falhas: []regras.FalhaConhecida{}}
		base.componentes[comp.Chave] = ext
		var campos map[string]json.RawMessage
		if r[0] != '{' || json.Unmarshal(r, &campos) != nil {
			continue
		}
		var falhas []json.RawMessage
		json.Unmarshal(campos["falhas"], &falhas)
		for _, f := range falhas {
			if x, ok := falhaExterna(rc, f); ok {
				ext.falhas = append(ext.falhas, x)
			}
		}
		if c := bytes.TrimSpace(campos["ciclos"]); len(c) > 0 && c[0] == '{' {
			chaves, valores, err := regras.ObjetoOrdenadoJS(c)
			if err != nil {
				continue
			}
			for i, ramo := range chaves {
				if !reRamoBase.MatchString(ramo) {
					continue
				}
				v := bytes.TrimSpace(valores[i])
				var data string
				if string(v) == "true" {
					ext.ciclos = append(ext.ciclos, regras.Ciclo{Ramo: ramo, SemData: true})
				} else if json.Unmarshal(v, &data) == nil && reDataBase.MatchString(data) {
					ext.ciclos = append(ext.ciclos, regras.Ciclo{Ramo: ramo, Ate: data})
				}
			}
		}
	}
	baseEmUso.Store(base)
	return true
}

// falhaExterna: [CVE, gravidade, faixas, resumo, explorada], conferida como no JavaScript.
func falhaExterna(rc *regras.RegrasComponentes, raw json.RawMessage) (regras.FalhaConhecida, bool) {
	var f []json.RawMessage
	if json.Unmarshal(raw, &f) != nil || len(f) < 3 {
		return regras.FalhaConhecida{}, false
	}
	var id, sev string
	if json.Unmarshal(f[0], &id) != nil || id == "" || len(utf16.Encode([]rune(id))) >= rc.Base.IDMax {
		return regras.FalhaConhecida{}, false
	}
	if json.Unmarshal(f[1], &sev) != nil {
		return regras.FalhaConhecida{}, false
	}
	if _, ok := rc.NivelSev[sev]; !ok {
		return regras.FalhaConhecida{}, false
	}
	var faixasBrutas []json.RawMessage
	if json.Unmarshal(f[2], &faixasBrutas) != nil || len(faixasBrutas) == 0 {
		return regras.FalhaConhecida{}, false
	}
	x := regras.FalhaConhecida{ID: id, Sev: sev}
	for _, fb := range faixasBrutas {
		var fx []json.RawMessage
		if json.Unmarshal(fb, &fx) != nil || fx == nil {
			return regras.FalhaConhecida{}, false
		}
		var faixa regras.FaixaVersao
		for i, destino := range []*string{&faixa.De, &faixa.Ate, &faixa.Marcas} {
			if i >= len(fx) || string(bytes.TrimSpace(fx[i])) == "null" {
				continue
			}
			if json.Unmarshal(fx[i], destino) != nil {
				return regras.FalhaConhecida{}, false
			}
			if (i < 2 && !regras.VersaoValida(*destino)) || (i == 2 && !reMarcas.MatchString(*destino)) {
				return regras.FalhaConhecida{}, false
			}
		}
		x.Faixas = append(x.Faixas, faixa)
	}
	if len(f) > 3 {
		x.Resumo = cortarUTF16(textoJS(f[3]), rc.Base.ResumoMax)
	}
	if len(f) > 4 {
		x.Explorada = verdadeiroJS(f[4])
	}
	return x, true
}

// textoJS: String(valor || ”) do JavaScript para os tipos simples.
func textoJS(raw json.RawMessage) string {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil || !verdadeiroJS(raw) {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		if f, err := x.Float64(); err == nil {
			return strconv.FormatFloat(f, 'f', -1, 64)
		}
		return x.String()
	case bool:
		return "true"
	case []any:
		return "" // raro: o JavaScript juntaria os itens com vírgula
	}
	return "[object Object]"
}

// verdadeiroJS: !!valor do JavaScript.
func verdadeiroJS(raw json.RawMessage) bool {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false
	}
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	}
	return true
}

func cortarUTF16(s string, n int) string {
	u := utf16.Encode([]rune(s))
	if len(u) <= n {
		return s
	}
	return string(utf16.Decode(u[:n]))
}

// componenteEfetivo: o embutido com a base baixada (ciclos novos; falhas novas no fim; as exploradas marcadas).
func componenteEfetivo(comp *regras.Componente) *regras.Componente {
	b := baseEmUso.Load()
	if b == nil {
		return comp
	}
	ext := b.componentes[comp.Chave]
	if ext == nil {
		return comp
	}
	c := *comp
	if ext.ciclos != nil {
		c.Ciclos = ext.ciclos
	}
	minhas := map[string]bool{}
	exploradas := map[string]bool{}
	for _, f := range comp.Falhas {
		minhas[f.ID] = true
	}
	for _, f := range ext.falhas {
		if f.Explorada {
			exploradas[f.ID] = true
		}
	}
	c.Falhas = make([]regras.FalhaConhecida, 0, len(comp.Falhas)+len(ext.falhas))
	for _, f := range comp.Falhas {
		if exploradas[f.ID] {
			f.Explorada = true
		}
		c.Falhas = append(c.Falhas, f)
	}
	for _, f := range ext.falhas {
		if !minhas[f.ID] {
			c.Falhas = append(c.Falhas, f)
		}
	}
	return &c
}

// ---------- Versões ----------

var rePartesVersao = regexp.MustCompile(`(?i)^(\d+)(?:\.(\d+))?(?:\.(\d+))?([a-z]?)`)

// partesVersao: "1.0.1f" -> [1, 0, 1, 6] (a letra do OpenSSL vira a 4ª parte). nil se não é versão.
func partesVersao(v string) []int {
	m := rePartesVersao.FindStringSubmatch(v)
	if m == nil {
		return nil
	}
	p := make([]int, 4)
	for i := 1; i <= 3; i++ {
		if m[i] != "" {
			p[i-1], _ = strconv.Atoi(m[i])
		}
	}
	if m[4] != "" {
		p[3] = int(strings.ToLower(m[4])[0]) - 96
	}
	return p
}

func compararVersao(a, b []int) int {
	for i := 0; i < 4; i++ {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return 0
}

func naFaixa(v []int, fx regras.FaixaVersao) bool {
	if fx.De != "" {
		c := compararVersao(v, partesVersao(fx.De))
		if strings.Contains(fx.Marcas, "x") && c <= 0 || !strings.Contains(fx.Marcas, "x") && c < 0 {
			return false
		}
	}
	if fx.Ate == "" {
		return true
	}
	c := compararVersao(v, partesVersao(fx.Ate))
	if strings.Contains(fx.Marcas, "i") {
		return c <= 0
	}
	return c < 0
}

func corrigidaEm(fx regras.FaixaVersao) string {
	if fx.Ate != "" && !strings.Contains(fx.Marcas, "i") {
		return fx.Ate
	}
	return ""
}

type ramo struct {
	r string
	c regras.Ciclo
	p []int
}

// suporteDe: o ramo da versão nos ciclos, se está sem suporte hoje; nil se tem suporte ou o ramo é desconhecido e mais novo.
func suporteDe(comp *regras.Componente, v []int, hoje string) *SemSuporte {
	if comp.Ciclos == nil || len(comp.Ciclos) == 0 {
		return nil
	}
	ramos := make([]ramo, 0, len(comp.Ciclos))
	for _, c := range comp.Ciclos {
		var p []int
		for _, s := range strings.Split(c.Ramo, ".") {
			n, _ := strconv.Atoi(s)
			p = append(p, n)
		}
		ramos = append(ramos, ramo{c.Ramo, c, p})
	}
	var meu *ramo
	for i := range ramos { // o mais específico (1.1.1 antes de 1.1); empate: o primeiro
		x := &ramos[i]
		igual := true
		for j, n := range x.p {
			if j >= 4 || v[j] != n {
				igual = false
				break
			}
		}
		if igual && (meu == nil || len(x.p) > len(meu.p)) {
			meu = x
		}
	}
	if meu != nil {
		if meu.c.SemData {
			return &SemSuporte{Ramo: meu.r}
		}
		if meu.c.Ate < hoje {
			return &SemSuporte{Ramo: meu.r, Ate: meu.c.Ate}
		}
		return nil
	}
	velho := ramos[0]
	for _, x := range ramos[1:] {
		if compararVersao(partesVersao(velho.r), partesVersao(x.r)) > 0 {
			velho = x
		}
	}
	if compararVersao(v, partesVersao(velho.r)) < 0 {
		n := len(velho.p)
		if n > 4 {
			n = 4
		}
		partes := make([]string, n)
		for i := 0; i < n; i++ {
			partes[i] = strconv.Itoa(v[i])
		}
		return &SemSuporte{Ramo: strings.Join(partes, ".")}
	}
	return nil
}

var reAnoCVE = regexp.MustCompile(`-(\d{4})-`)

func anoDe(id string) int {
	if m := reAnoCVE.FindStringSubmatch(id); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// Hoje: a data de hoje em UTC (AAAA-MM-DD), como o JavaScript usa.
func Hoje() string { return time.Now().UTC().Format("2006-01-02") }

// ComponentesEm procura componentes no texto e devolve os que têm falha conhecida ou estão sem suporte.
// onde: "js", "url" ou "cabecalho". hoje: AAAA-MM-DD ("" = hoje).
func ComponentesEm(texto, onde, hoje string) []ComponenteAchado {
	if hoje == "" {
		hoje = Hoje()
	}
	m := regras.Motor()
	rc := &m.Comp
	nivel := rc.NivelSev
	var achados []ComponenteAchado
	for i := range rc.Componentes {
		embutido := &rc.Componentes[i]
		a := embutido.Assinatura(onde)
		if a == nil {
			continue
		}
		versao := a.Versao(texto)
		v := partesVersao(versao)
		if v == nil {
			continue
		}
		comp := componenteEfetivo(embutido)
		// Ordem: exploradas na prática, depois as mais graves, depois as mais novas.
		var falhas []regras.FalhaConhecida
		for _, f := range comp.Falhas {
			for _, fx := range f.Faixas {
				if naFaixa(v, fx) {
					falhas = append(falhas, f)
					break
				}
			}
		}
		sort.SliceStable(falhas, func(x, y int) bool {
			a, b := falhas[x], falhas[y]
			if a.Explorada != b.Explorada {
				return a.Explorada
			}
			if nivel[a.Sev] != nivel[b.Sev] {
				return nivel[a.Sev] > nivel[b.Sev]
			}
			return anoDe(a.ID) > anoDe(b.ID)
		})
		semSuporte := suporteDe(comp, v, hoje)
		if len(falhas) == 0 && semSuporte == nil {
			continue
		}
		// Para onde atualizar: ramo ainda com suporte por pelo menos a folga; senão, a maior versão corrigida.
		folga := ""
		if t, err := time.Parse("2006-01-02", hoje); err == nil {
			folga = t.AddDate(0, 0, rc.FolgaSuporteDias).Format("2006-01-02")
		} else if t, err := time.Parse(time.RFC3339, hoje); err == nil {
			folga = t.UTC().Add(time.Duration(rc.FolgaSuporteDias) * 24 * time.Hour).Format("2006-01-02")
		}
		var bons []regras.Ciclo
		for _, c := range comp.Ciclos {
			if !c.SemData && c.Ate > folga {
				bons = append(bons, c)
			}
		}
		sort.SliceStable(bons, func(x, y int) bool { return compararVersao(partesVersao(bons[x].Ramo), partesVersao(bons[y].Ramo)) < 0 })
		ramoBom := ""
		if len(bons) > 0 {
			ramoBom = bons[0].Ramo
		}
		// Se alguma falha não tem versão corrigida conhecida, o número vira só um mínimo.
		semCorrecao := false
		var fixas []string
		for _, f := range falhas {
			fx := ""
			for _, faixa := range f.Faixas {
				if naFaixa(v, faixa) {
					fx = corrigidaEm(faixa)
					break
				}
			}
			if fx == "" {
				semCorrecao = true
			} else {
				fixas = append(fixas, fx)
			}
		}
		sort.SliceStable(fixas, func(x, y int) bool { return compararVersao(partesVersao(fixas[x]), partesVersao(fixas[y])) > 0 })
		corrigida := ""
		if len(fixas) > 0 {
			corrigida = fixas[0]
		}
		sev := ""
		pôr := func(s string) {
			if sev == "" || nivel[s] > nivel[sev] {
				sev = s
			}
		}
		for _, f := range falhas {
			pôr(f.Sev)
		}
		if semSuporte != nil {
			s := comp.SemSuporteSev
			if s == "" {
				s = rc.SemSuporteSev.Biblioteca
				if comp.Servidor {
					s = rc.SemSuporteSev.Servidor
				}
			}
			pôr(s)
		}
		// Pacote de distribuição: recebe correções sem mudar o número; não dá para afirmar que está vulnerável.
		distro := comp.Servidor && m.Expressoes.DistroNoCabecalho.MatchString(texto)
		if distro && nivel[sev] > nivel[rc.LimiteSev] {
			sev = rc.LimiteSev
		}
		achados = append(achados, ComponenteAchado{Chave: embutido.Chave, Comp: comp, Versao: versao, Falhas: falhas, SemSuporte: semSuporte,
			Sev: sev, RamoBom: ramoBom, Corrigida: corrigida, SemCorrecao: semCorrecao, Distro: distro})
	}
	return achados
}

func resumoCve(rc *regras.RegrasComponentes, f regras.FalhaConhecida) string {
	if f.Explorada && !rc.Explorada.MatchString(f.Resumo) {
		return rc.Texto("resumoExplorada", "resumo", f.Resumo)
	}
	return f.Resumo
}

// InfoComponente: o texto da falha "componente:<chave>" no relatório.
func InfoComponente(a ComponenteAchado) *banco.Info {
	rc := &regras.Motor().Comp
	nome, n := a.Comp.Nome, len(a.Falhas)
	risco := ""
	if a.Distro {
		risco = rc.Texto("riscoDistro", "nome", nome, "versao", a.Versao)
	}
	if n > 0 {
		quantas := rc.Texto("umaFalha")
		if n > 1 {
			quantas = rc.Texto("variasFalhas", "n", strconv.Itoa(n))
		}
		risco += rc.Texto("riscoFalhas", "nome", nome, "versao", a.Versao, "quantas", quantas)
	} else {
		risco += rc.Texto("riscoSemSuporte", "nome", nome, "versao", a.Versao)
	}
	if a.Comp.Servidor && !a.Distro {
		risco += " " + rc.Texto("distro")
	}
	exploradas := 0
	for _, f := range a.Falhas {
		if f.Explorada {
			exploradas++
		}
	}
	if exploradas > 0 {
		quantas := rc.Texto("umaExplorada")
		if exploradas > 1 {
			quantas = rc.Texto("variasExploradas", "n", strconv.Itoa(exploradas))
		}
		risco += rc.Texto("exploradas", "quantas", quantas)
	}
	var correcao string
	switch {
	case a.SemSuporte != nil && a.RamoBom != "":
		correcao = rc.Texto("corrigirRamo", "nome", nome, "ramo", a.RamoBom)
	case a.SemSuporte != nil && a.Comp.Migrar != "":
		correcao = a.Comp.Migrar
	case a.SemSuporte != nil && a.Corrigida != "":
		correcao = rc.Texto("corrigirVersao", "nome", nome, "versao", a.Corrigida)
	case a.SemSuporte != nil, a.Corrigida == "":
		correcao = rc.Texto("corrigirMaisNova", "nome", nome)
	case a.SemCorrecao:
		correcao = rc.Texto("corrigirMaisNovaDoRamo", "nome", nome, "versao", a.Corrigida)
	default:
		correcao = rc.Texto("corrigirVersao", "nome", nome, "versao", a.Corrigida)
	}
	titulo := rc.Texto("tituloSemSuporte", "nome", nome, "versao", a.Versao)
	if n > 0 {
		s := ""
		if n > 1 {
			s = rc.Texto("plural")
		}
		titulo = rc.Texto("tituloFalhas", "nome", nome, "versao", a.Versao, "s", s)
	}
	cves := []banco.CVE{}
	for i, f := range a.Falhas {
		if i >= rc.MaxCVEs {
			break
		}
		cves = append(cves, banco.CVE{ID: f.ID, Sev: f.Sev, Resumo: resumoCve(rc, f)})
	}
	return &banco.Info{Sev: a.Sev, Titulo: titulo, Risco: risco, Correcao: correcao, Tags: rc.Tags, CVEs: cves, CWEs: append([]int{}, rc.CWEs...)}
}

// EvidenciaComponente: onde foi visto, as CVEs (até o máximo das regras) e o fim de suporte, uma por linha.
func EvidenciaComponente(a ComponenteAchado, visto string) string {
	rc := &regras.Motor().Comp
	linhas := []string{rc.Texto("visto", "visto", visto)}
	for i, f := range a.Falhas {
		if i >= rc.MaxCVEs {
			break
		}
		linhas = append(linhas, rc.Texto("linhaCve", "cve", f.ID, "sev", f.Sev, "resumo", resumoCve(rc, f)))
	}
	if len(a.Falhas) > rc.MaxCVEs {
		linhas = append(linhas, rc.Texto("maisFalhas", "n", strconv.Itoa(len(a.Falhas)-rc.MaxCVEs)))
	}
	if a.SemSuporte != nil {
		desde := ""
		if a.SemSuporte.Ate != "" {
			p := strings.Split(a.SemSuporte.Ate, "-")
			for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
				p[i], p[j] = p[j], p[i]
			}
			desde = rc.Texto("semSuporteDesde", "data", strings.Join(p, "/"))
		}
		linhas = append(linhas, rc.Texto("semSuporte", "desde", desde, "nome", a.Comp.Nome, "ramo", a.SemSuporte.Ramo))
	}
	return strings.Join(linhas, "\n")
}

// ComponentesDaBase: os componentes conhecidos com a base baixada aplicada, ou seja, o que a varredura usa agora.
func ComponentesDaBase() []regras.Componente {
	rc := &regras.Motor().Comp
	out := make([]regras.Componente, 0, len(rc.Componentes))
	for i := range rc.Componentes {
		out = append(out, *componenteEfetivo(&rc.Componentes[i]))
	}
	return out
}
