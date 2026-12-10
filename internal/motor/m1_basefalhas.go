package motor

// ---------- Base de falhas conhecidas baixada todo dia (o estadoBase/atualizarBase do atualizacao.js) ----------
//
// Fontes: OSV (bibliotecas npm), NVD (servidores, por CPE) e endoflife.date (fim de suporte). Endereços em
// servicos.json (osv, nvd, endoflife; variáveis SONDA_OSV_URL, SONDA_NVD_URL, SONDA_EOL_URL); o resto (pausa da NVD,
// validade, nome do arquivo) em motor-componentes.json, "base". Grava <dados>/base-falhas.json no mesmo formato
// da versão em JavaScript.
//
//	b := AbrirBase(dir)            lê o arquivo que já existe e passa a usá-lo
//	b.Estado()                     o que a tela Atualizações mostra
//	b.Atualizar(ctx)               baixa tudo de novo (espera terminar; nunca falha: o erro fica no estado)
//	b.AtualizarEmSegundoPlano(ctx) o mesmo, sem esperar (já marca "rodando" antes de voltar)
//	b.Vencida(agora)               a base tem mais que a validade das regras (22 h)

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// EstadoBase: o mesmo do telas.EstadoBase (o servidor converte).
type EstadoBase struct {
	GeradaEm    string   `json:"geradaEm"`
	Total       int      `json:"total"`
	Componentes int      `json:"componentes"`
	Falhou      []string `json:"falhou"`
	Erro        string   `json:"erro"`
	Rodando     bool     `json:"rodando"`
	TentouEm    string   `json:"tentouEm"`
}

type BaseFalhas struct {
	arquivo string
	Cliente *http.Client // nil = cliente padrão com o tempo limite das regras
	// Log: mensagens de fonte que falhou (nil = saída de erro).
	Log func(string)

	mu     sync.Mutex
	estado EstadoBase
}

// AbrirBase: a base de <dir>/base-falhas.json. Se o arquivo existe e está no formato, passa a valer na varredura.
func AbrirBase(dir string) *BaseFalhas {
	b := &BaseFalhas{arquivo: filepath.Join(dir, regras.Motor().Comp.Base.Arquivo), estado: EstadoBase{Falhou: []string{}}}
	if dados, err := os.ReadFile(b.arquivo); err == nil && UsarBaseExterna(dados) {
		b.resumir(dados)
	}
	return b
}

func (b *BaseFalhas) Estado() EstadoBase {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.estado
	e.Falhou = append([]string{}, e.Falhou...)
	return e
}

// Vencida: ainda não baixada, ou baixada há mais que a validade.
func (b *BaseFalhas) Vencida(agora time.Time) bool {
	e := b.Estado()
	if e.GeradaEm == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339Nano, e.GeradaEm)
	if err != nil {
		return false // como o Date.parse que não entende: NaN > x é falso
	}
	return agora.Sub(t) > time.Duration(regras.Motor().Comp.Base.ValidadeHoras)*time.Hour
}

func (b *BaseFalhas) resumir(dados []byte) {
	var base struct {
		GeradaEm    any      `json:"geradaEm"`
		Falhou      []string `json:"falhou"`
		Componentes map[string]struct {
			Falhas []json.RawMessage `json:"falhas"`
			Ciclos json.RawMessage   `json:"ciclos"`
		} `json:"componentes"`
	}
	json.Unmarshal(dados, &base)
	ids := map[string]bool{}
	comps := 0
	for _, c := range base.Componentes {
		if len(c.Falhas) > 0 || verdadeiroJS(c.Ciclos) {
			comps++
		}
		for _, f := range c.Falhas {
			var x []json.RawMessage
			var id string
			if json.Unmarshal(f, &x) == nil && len(x) > 0 && json.Unmarshal(x[0], &id) == nil {
				ids[id] = true
			}
		}
	}
	g, _ := base.GeradaEm.(string)
	if base.Falhou == nil {
		base.Falhou = []string{}
	}
	b.mu.Lock()
	b.estado.GeradaEm, b.estado.Total, b.estado.Componentes, b.estado.Falhou = g, len(ids), comps, base.Falhou
	b.mu.Unlock()
}

// iniciar marca "rodando"; false se já estava.
func (b *BaseFalhas) iniciar() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.estado.Rodando {
		return false
	}
	b.estado.Rodando, b.estado.TentouEm, b.estado.Erro = true, agoraISO(), ""
	return true
}

func agoraISO() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

// Atualizar baixa tudo de novo e devolve o estado. Se já está baixando, devolve o estado na hora.
func (b *BaseFalhas) Atualizar(ctx context.Context) EstadoBase {
	if !b.iniciar() {
		return b.Estado()
	}
	b.executar(ctx)
	return b.Estado()
}

// AtualizarEmSegundoPlano: começa a baixar e volta logo (o estado já sai como "rodando").
func (b *BaseFalhas) AtualizarEmSegundoPlano(ctx context.Context) {
	if b.iniciar() {
		go b.executar(ctx)
	}
}

func (b *BaseFalhas) executar(ctx context.Context) {
	erro := ""
	defer func() {
		b.mu.Lock()
		b.estado.Rodando, b.estado.Erro = false, erro
		b.mu.Unlock()
	}()
	rc := &regras.Motor().Comp
	anterior := map[string]json.RawMessage{}
	if dados, err := os.ReadFile(b.arquivo); err == nil {
		var x struct {
			Componentes map[string]json.RawMessage `json:"componentes"`
		}
		if json.Unmarshal(dados, &x) == nil && x.Componentes != nil {
			anterior = x.Componentes
		}
	}
	var chaves []string
	componentes := map[string]json.RawMessage{}
	falhou := []string{}
	for i := range rc.Componentes {
		fonte := &rc.Componentes[i]
		if fonte.NPM == "" && len(fonte.CPE) == 0 && fonte.EOL == "" {
			continue
		}
		comp, err := b.baixarComponente(ctx, fonte)
		if err != nil {
			falhou = append(falhou, fonte.Nome)
			if a, ok := anterior[fonte.Chave]; ok {
				chaves = append(chaves, fonte.Chave)
				componentes[fonte.Chave] = a
			}
			b.log(fmt.Sprintf("Base de falhas (%s): %v", fonte.Nome, err))
			continue
		}
		chaves = append(chaves, fonte.Chave)
		componentes[fonte.Chave] = comp
	}
	if len(falhou) == len(rc.Componentes) {
		erro = rc.Base.NenhumaFonte
		return
	}
	var buf bytes.Buffer
	buf.WriteString(`{"geradaEm":`)
	g, _ := json.Marshal(agoraISO())
	buf.Write(g)
	buf.WriteString(`,"falhou":`)
	f := mustJSON(falhou)
	buf.Write(f)
	buf.WriteString(`,"componentes":{`)
	for i, k := range chaves {
		if i > 0 {
			buf.WriteByte(',')
		}
		kk := mustJSON(k)
		buf.Write(kk)
		buf.WriteByte(':')
		var compacto bytes.Buffer
		if json.Compact(&compacto, componentes[k]) == nil {
			buf.Write(compacto.Bytes())
		} else {
			buf.Write(componentes[k])
		}
	}
	buf.WriteString("}}")
	dados := buf.Bytes()
	tmp := b.arquivo + ".tmp"
	if err := os.WriteFile(tmp, dados, 0o644); err != nil {
		erro = err.Error()
		return
	}
	if err := banco.TrocarArquivo(tmp, b.arquivo); err != nil {
		erro = err.Error()
		return
	}
	UsarBaseExterna(dados)
	b.resumir(dados)
}

func (b *BaseFalhas) log(m string) {
	if b.Log != nil {
		b.Log(m)
		return
	}
	fmt.Fprintln(os.Stderr, m)
}

// ---------- Download ----------

func (b *BaseFalhas) cliente() *http.Client {
	if b.Cliente != nil {
		return b.Cliente
	}
	return &http.Client{Timeout: time.Duration(regras.Motor().Comp.Base.TempoLimiteMs) * time.Millisecond}
}

// baixarJSON: nil, nil para 404; erro para outro status.
func (b *BaseFalhas) baixarJSON(ctx context.Context, metodo, endereco string, corpo []byte) ([]byte, error) {
	var leitor io.Reader
	if corpo != nil {
		leitor = bytes.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, endereco, leitor)
	if err != nil {
		return nil, err
	}
	req.Header.Set("user-agent", regras.Motor().Comp.Base.UserAgent)
	req.Header.Set("accept", "application/json")
	if corpo != nil {
		req.Header.Set("content-type", "application/json")
	}
	r, err := b.cliente().Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode == 404 {
		return nil, nil
	}
	if r.StatusCode < 200 || r.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return io.ReadAll(r.Body)
}

// pausaNvd: SONDA_NVD_PAUSA (ms) ou o padrão das regras. Sem chave, a NVD aceita 5 consultas a cada 30 segundos.
func pausaNvd(base *regras.FontesBase) time.Duration {
	if v, ok := os.LookupEnv(base.PausaNvdVariavel); ok {
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return 0 // Number("abc") = NaN: o JavaScript não espera
		}
		return time.Duration(n * float64(time.Millisecond))
	}
	return time.Duration(base.PausaNvdMs) * time.Millisecond
}

func (b *BaseFalhas) baixarComponente(ctx context.Context, fonte *regras.Componente) (json.RawMessage, error) {
	base := &regras.Motor().Comp.Base
	var falhas []falhaFonte
	temFalhas := false
	if fonte.NPM != "" {
		temFalhas = true
		var vulns []json.RawMessage
		pagina := ""
		for i := 0; i < base.OsvMaxPaginas; i++ {
			pedido := map[string]any{"package": map[string]string{"name": fonte.NPM, "ecosystem": base.OsvEcossistema}}
			if pagina != "" {
				pedido["page_token"] = pagina
			}
			corpo, _ := json.Marshal(pedido)
			dados, err := b.baixarJSON(ctx, "POST", regras.Endereco("osv"), corpo)
			if err != nil {
				return nil, err
			}
			var j struct {
				Vulns []json.RawMessage `json:"vulns"`
				Next  string            `json:"next_page_token"`
			}
			if dados != nil {
				json.Unmarshal(dados, &j)
			}
			vulns = append(vulns, j.Vulns...)
			pagina = j.Next
			if pagina == "" {
				break
			}
		}
		falhas = falhasDoOsv(vulns, fonte.NPM)
	}
	if len(fonte.CPE) > 0 {
		temFalhas = true
		falhas = []falhaFonte{}
		for _, cpe := range fonte.CPE {
			for inicio, total := 0, 1; inicio < total && inicio < base.NvdMaxInicio; {
				if p := pausaNvd(base); p > 0 {
					select {
					case <-time.After(p):
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				endereco := regras.Endereco("nvd") + "?virtualMatchString=" + codificarURI(base.CpePrefixo+cpe) +
					"&resultsPerPage=" + strconv.Itoa(base.NvdPorPagina) + "&startIndex=" + strconv.Itoa(inicio)
				dados, err := b.baixarJSON(ctx, "GET", endereco, nil)
				if err != nil {
					return nil, err
				}
				if dados == nil {
					break
				}
				var j struct {
					Total int               `json:"totalResults"`
					Vulns []json.RawMessage `json:"vulnerabilities"`
				}
				json.Unmarshal(dados, &j)
				total = j.Total
				if len(j.Vulns) > 0 {
					inicio += len(j.Vulns)
				} else {
					inicio += total
				}
				vistos := map[string]bool{}
				for _, f := range falhas {
					vistos[f.id] = true
				}
				for _, f := range falhasDaNvd(j.Vulns, fonte.CPE) {
					if !vistos[f.id] {
						falhas = append(falhas, f)
					}
				}
			}
		}
	}
	var buf bytes.Buffer
	buf.WriteByte('{')
	if temFalhas {
		if falhas == nil {
			falhas = []falhaFonte{}
		}
		f := mustJSON(falhas)
		buf.WriteString(`"falhas":`)
		buf.Write(f)
	}
	if fonte.EOL != "" {
		dados, err := b.baixarJSON(ctx, "GET", regras.Endereco("endoflife")+codificarURI(fonte.EOL), nil)
		if err != nil {
			return nil, err
		}
		c, _ := json.Marshal(ciclosDoEol(dados))
		if temFalhas {
			buf.WriteByte(',')
		}
		buf.WriteString(`"ciclos":`)
		buf.Write(c)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

// codificarURI: o encodeURIComponent do JavaScript.
func codificarURI(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// ---------- Conversão das fontes ----------

// falhaFonte: uma falha como vai para o arquivo: [cve, gravidade, faixas, resumo] (OSV) ou com explorada (NVD).
type falhaFonte struct {
	id, sev   string
	faixas    []regras.FaixaVersao
	resumo    string
	explorada *bool
}

func (f falhaFonte) MarshalJSON() ([]byte, error) {
	v := []any{f.id, f.sev, f.faixas, f.resumo}
	if f.explorada != nil {
		v = append(v, *f.explorada)
	}
	return mustJSON(v), nil
}

var reCVEID = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// espacoJS: o \s do JavaScript.
func espacoJS(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// frase: primeira frase, sem quebras, até 200 caracteres (o frase do atualizacao.js).
func frase(t string) string {
	var b strings.Builder
	espaco := false
	for _, r := range t {
		if espacoJS(r) {
			espaco = true
			continue
		}
		if espaco && b.Len() > 0 {
			b.WriteByte(' ')
		}
		espaco = false
		b.WriteRune(r)
	}
	u := utf16.Encode([]rune(b.String()))
	// /^(.{30,200}?\.)\s/ em s + ' ': a menor frase de 30 a 200 caracteres que termina em ponto seguido de espaço.
	for k := 31; k <= 201 && k <= len(u); k++ {
		if u[k-1] == '.' && (k == len(u) || u[k] == ' ') {
			return string(utf16.Decode(u[:k]))
		}
	}
	if len(u) > 200 {
		return string(utf16.Decode(u[:197])) + "…"
	}
	return b.String()
}

func severidade(base *regras.FontesBase, nota string) string {
	if s, ok := base.Severidade[strings.ToUpper(nota)]; ok {
		return s
	}
	return base.SeveridadePadrao
}

func faixasBoas(faixas []regras.FaixaVersao) []regras.FaixaVersao {
	var boas []regras.FaixaVersao
	for _, f := range faixas {
		if (f.De == "" || regras.VersaoValida(f.De)) && (f.Ate == "" || regras.VersaoValida(f.Ate)) {
			boas = append(boas, f)
		}
	}
	return boas
}

// falhasDoOsv: os eventos vêm em ordem: introduced abre a faixa; fixed (exclusive) ou last_affected (inclusive) fecha.
func falhasDoOsv(vulns []json.RawMessage, pacote string) []falhaFonte {
	base := &regras.Motor().Comp.Base
	tipos := map[string]bool{}
	for _, t := range base.OsvTiposFaixa {
		tipos[t] = true
	}
	var ordem []string
	porID := map[string]*falhaFonte{}
	for _, raw := range vulns {
		var v struct {
			ID        string   `json:"id"`
			Aliases   []string `json:"aliases"`
			Withdrawn any      `json:"withdrawn"`
			Summary   string   `json:"summary"`
			Details   string   `json:"details"`
			Banco     struct {
				Severity any `json:"severity"`
			} `json:"database_specific"`
			Affected []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
				} `json:"package"`
				Ranges []struct {
					Type   string                       `json:"type"`
					Events []map[string]json.RawMessage `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
		}
		if json.Unmarshal(raw, &v) != nil || verdadeiroJS(mustJSON(v.Withdrawn)) {
			continue
		}
		id := ""
		for _, x := range append([]string{v.ID}, v.Aliases...) {
			if reCVEID.MatchString(x) {
				id = x
				break
			}
		}
		if id == "" {
			continue
		}
		var faixas []regras.FaixaVersao
		for _, a := range v.Affected {
			if a.Package.Ecosystem != base.OsvEcossistema || a.Package.Name != pacote {
				continue
			}
			for _, r := range a.Ranges {
				if !tipos[r.Type] {
					continue
				}
				aberto, desde := false, ""
				for _, e := range r.Events {
					texto := func(k string) string { var s string; json.Unmarshal(e[k], &s); return s }
					if _, ok := e["introduced"]; ok {
						aberto, desde = true, texto("introduced")
						if desde == "0" {
							desde = ""
						}
					} else if _, fx := e["fixed"]; aberto && fx {
						faixas = append(faixas, regras.FaixaVersao{De: desde, Ate: texto("fixed")})
						aberto = false
					} else if _, la := e["last_affected"]; aberto && la {
						faixas = append(faixas, regras.FaixaVersao{De: desde, Ate: texto("last_affected"), Marcas: "i"})
						aberto = false
					}
				}
				if aberto {
					faixas = append(faixas, regras.FaixaVersao{De: desde})
				}
			}
		}
		boas := faixasBoas(faixas)
		if len(boas) == 0 {
			continue
		}
		nota, _ := v.Banco.Severity.(string)
		if ant := porID[id]; ant != nil {
			ant.faixas = append(ant.faixas, boas...)
			continue
		}
		resumo := v.Summary
		if resumo == "" {
			resumo = v.Details
		}
		porID[id] = &falhaFonte{id: id, sev: severidade(base, nota), faixas: boas, resumo: frase(resumo)}
		ordem = append(ordem, id)
	}
	out := make([]falhaFonte, 0, len(ordem))
	for _, id := range ordem {
		out = append(out, *porID[id])
	}
	return out
}

// mustJSON: JSON como o JSON.stringify do JavaScript (sem trocar <, > e & por \u003c...).
func mustJSON(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(v) != nil {
		return json.RawMessage("null")
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// falhasDaNvd: só conta o CPE do próprio produto (nginx, não nginx_plus).
func falhasDaNvd(vulns []json.RawMessage, cpes []string) []falhaFonte {
	base := &regras.Motor().Comp.Base
	meus := map[string]bool{}
	for _, c := range cpes {
		meus[c] = true
	}
	type metrica struct {
		Dados struct {
			Nota string `json:"baseSeverity"`
		} `json:"cvssData"`
		Nota string `json:"baseSeverity"`
	}
	var saida []falhaFonte
	for _, raw := range vulns {
		var v struct {
			CVE *struct {
				ID            string                         `json:"id"`
				Status        string                         `json:"vulnStatus"`
				Explorada     any                            `json:"cisaExploitAdd"`
				Descricoes    []struct{ Lang, Value string } `json:"descriptions"`
				Metricas      map[string][]metrica           `json:"metrics"`
				Configuracoes []struct {
					Nodes []struct {
						Negate   bool `json:"negate"`
						CpeMatch []struct {
							Vulnerable            bool   `json:"vulnerable"`
							Criteria              string `json:"criteria"`
							VersionStartIncluding string `json:"versionStartIncluding"`
							VersionStartExcluding string `json:"versionStartExcluding"`
							VersionEndIncluding   string `json:"versionEndIncluding"`
							VersionEndExcluding   string `json:"versionEndExcluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
			} `json:"cve"`
		}
		if json.Unmarshal(raw, &v) != nil || v.CVE == nil || !reCVEID.MatchString(v.CVE.ID) || base.NvdRejeitada.MatchString(v.CVE.Status) {
			continue
		}
		var faixas []regras.FaixaVersao
		for _, conf := range v.CVE.Configuracoes {
			for _, no := range conf.Nodes {
				for _, m := range no.CpeMatch {
					if !m.Vulnerable || no.Negate {
						continue
					}
					p := strings.Split(m.Criteria, ":")
					if len(p) < 6 || !meus[p[3]+":"+p[4]] {
						continue
					}
					versao, extra := p[5], ""
					if len(p) > 6 {
						extra = p[6]
					}
					if versao == "*" || versao == "-" {
						de := m.VersionStartIncluding
						if de == "" {
							de = m.VersionStartExcluding
						}
						ate := m.VersionEndExcluding
						if ate == "" {
							ate = m.VersionEndIncluding
						}
						if de == "" && ate == "" {
							continue // "todas as versões": vago demais, geraria alarme em todo servidor
						}
						marcas := ""
						if m.VersionEndIncluding != "" {
							marcas += "i"
						}
						if m.VersionStartExcluding != "" {
							marcas += "x"
						}
						faixas = append(faixas, regras.FaixaVersao{De: de, Ate: ate, Marcas: marcas})
					} else if extra == "*" || extra == "-" {
						faixas = append(faixas, regras.FaixaVersao{De: versao, Ate: versao, Marcas: "i"})
					}
				}
			}
		}
		boas := faixasBoas(faixas)
		if len(boas) == 0 {
			continue
		}
		nota := ""
		for _, k := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30"} {
			if l := v.CVE.Metricas[k]; nota == "" && len(l) > 0 {
				nota = l[0].Dados.Nota
			}
		}
		if l := v.CVE.Metricas["cvssMetricV2"]; nota == "" && len(l) > 0 {
			nota = l[0].Nota
		}
		descricao := ""
		for _, d := range v.CVE.Descricoes {
			if d.Lang == "en" {
				descricao = d.Value
				break
			}
		}
		explorada := verdadeiroJS(mustJSON(v.CVE.Explorada))
		saida = append(saida, falhaFonte{id: v.CVE.ID, sev: severidade(base, nota), faixas: boas, resumo: frase(descricao), explorada: &explorada})
	}
	return saida
}

// ciclosDoEol: ramo -> data de fim, true (acabou, data desconhecida) ou a data "sem fim" das regras.
func ciclosDoEol(dados []byte) regras.Ciclos {
	if dados == nil {
		return nil
	}
	var j struct {
		Result struct {
			Releases []struct {
				Name    string `json:"name"`
				EolFrom any    `json:"eolFrom"`
				IsEol   any    `json:"isEol"`
			} `json:"releases"`
		} `json:"result"`
	}
	if json.Unmarshal(dados, &j) != nil {
		return nil
	}
	base := &regras.Motor().Comp.Base
	// Objeto do JavaScript: a mesma chave de novo troca o valor no lugar; a ordem final é a do Object.entries.
	var obj bytes.Buffer
	obj.WriteByte('{')
	n := 0
	for _, r := range j.Result.Releases {
		if !reRamoBase.MatchString(r.Name) {
			continue
		}
		var valor any = base.SemFim
		if s, ok := r.EolFrom.(string); ok && reDataBase.MatchString(s) {
			valor = s
		} else if verdadeiroJS(mustJSON(r.IsEol)) {
			valor = true
		}
		if n > 0 {
			obj.WriteByte(',')
		}
		obj.Write(mustJSON(r.Name))
		obj.WriteByte(':')
		obj.Write(mustJSON(valor))
		n++
	}
	obj.WriteByte('}')
	if n == 0 {
		return nil
	}
	var c regras.Ciclos
	if json.Unmarshal(obj.Bytes(), &c) != nil {
		return nil
	}
	return c
}

// FalhasDoOsv, FalhasDaNvd e CiclosDoEol: as conversões das fontes, em JSON (para testes e ferramentas).
func FalhasDoOsv(vulns []json.RawMessage, pacote string) []byte {
	return mustJSON(falhasDoOsv(vulns, pacote))
}
func FalhasDaNvd(vulns []json.RawMessage, cpes []string) []byte {
	return mustJSON(falhasDaNvd(vulns, cpes))
}
func CiclosDoEol(dados []byte) []byte { return mustJSON(ciclosDoEol(dados)) }
