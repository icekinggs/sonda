package motor

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// Referência gerada pela versão em JavaScript: node ferramentas/gerar-referencia-motor-m1.mjs
type m1Caso struct {
	Rotulo  string          `json:"rotulo"`
	Texto   int             `json:"texto"`
	Onde    string          `json:"onde"`
	Hoje    string          `json:"hoje"`
	Achados json.RawMessage `json:"achados"`
}

type m1Referencia struct {
	Textos      []string `json:"textos"`
	Componentes []m1Caso `json:"componentes"`
	Bases       []struct {
		Rotulo string `json:"rotulo"`
		Base   string `json:"base"`
		Ok     bool   `json:"ok"`
	} `json:"bases"`
	OSV  []m1Conversao `json:"-"`
	Osv  m1Conversao   `json:"osv"`
	Osv2 m1Conversao   `json:"osv2"`
	NVD  struct {
		Entrada []json.RawMessage `json:"entrada"`
		Cpes    []string          `json:"cpes"`
		Saida   json.RawMessage   `json:"saida"`
	} `json:"nvd"`
	EOL []struct {
		Produto string          `json:"produto"`
		Saida   json.RawMessage `json:"saida"`
	} `json:"eol"`
	Fontes struct {
		Osv     map[string]map[string]json.RawMessage `json:"osv"`
		OsvErro []string                              `json:"osvErro"`
		Nvd     map[string]map[string]json.RawMessage `json:"nvd"`
		NvdErro []string                              `json:"nvdErro"`
		Eol     map[string]json.RawMessage            `json:"eol"`
	} `json:"fontes"`
	Anterior     json.RawMessage `json:"anterior"`
	EstadoAntes  json.RawMessage `json:"estadoAntes"`
	Estado       json.RawMessage `json:"estado"`
	EstadoFalhou json.RawMessage `json:"estadoFalhou"`
	GravadaTexto string          `json:"gravadaTexto"`
	Pedidos      [][]string      `json:"pedidos"`
	Depois       []m1Caso        `json:"depois"`
}

type m1Conversao struct {
	Entrada []json.RawMessage `json:"entrada"`
	Pacote  string            `json:"pacote"`
	Saida   json.RawMessage   `json:"saida"`
}

func m1Ler(t *testing.T) *m1Referencia {
	t.Helper()
	b, err := os.ReadFile("testdata/m1_referencia.json")
	if err != nil {
		t.Fatal(err)
	}
	var r m1Referencia
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// m1Normal: o achado no formato do gerador (o mesmo do JavaScript).
func m1Normal(a ComponenteAchado) any {
	falhas := []any{}
	for _, f := range a.Falhas {
		faixas := []any{}
		for _, fx := range f.Faixas {
			faixas = append(faixas, []any{m1Nulo(fx.De), m1Nulo(fx.Ate), fx.Marcas})
		}
		falhas = append(falhas, map[string]any{"id": f.ID, "sev": f.Sev, "faixas": faixas, "resumo": f.Resumo, "explorada": f.Explorada})
	}
	var sem any
	if a.SemSuporte != nil {
		sem = map[string]any{"ramo": a.SemSuporte.Ramo, "ate": m1Nulo(a.SemSuporte.Ate)}
	}
	info := InfoComponente(a)
	cves := []any{}
	for _, c := range info.CVEs {
		cves = append(cves, map[string]any{"id": c.ID, "sev": c.Sev, "resumo": c.Resumo})
	}
	cwes := []any{}
	for _, c := range info.CWEs {
		cwes = append(cwes, float64(c))
	}
	return map[string]any{"chave": a.Chave, "versao": a.Versao, "falhas": falhas, "semSuporte": sem, "sev": a.Sev, "ramoBom": a.RamoBom,
		"corrigida": a.Corrigida, "semCorrecao": a.SemCorrecao, "distro": a.Distro, "evidencia": EvidenciaComponente(a, "script carregado de x"),
		"info": map[string]any{"sev": info.Sev, "titulo": info.Titulo, "risco": info.Risco, "correcao": info.Correcao, "tags": info.Tags, "cves": cves, "cwes": cwes}}
}

func m1Nulo(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func m1Igual(t *testing.T, onde string, esperado json.RawMessage, obtido any) {
	t.Helper()
	var e, o any
	json.Unmarshal(esperado, &e)
	b, _ := json.Marshal(obtido)
	json.Unmarshal(b, &o)
	if !reflect.DeepEqual(e, o) {
		eb, _ := json.MarshalIndent(e, "", " ")
		ob, _ := json.MarshalIndent(o, "", " ")
		t.Fatalf("%s\nesperado: %s\nobtido:   %s", onde, eb, ob)
	}
}

func m1Conferir(t *testing.T, r *m1Referencia, casos []m1Caso) {
	t.Helper()
	for _, c := range casos {
		achados := []any{}
		for _, a := range ComponentesEm(r.Textos[c.Texto], c.Onde, c.Hoje) {
			achados = append(achados, m1Normal(a))
		}
		texto := r.Textos[c.Texto]
		if len(texto) > 80 {
			texto = texto[:80] + "…"
		}
		m1Igual(t, c.Rotulo+" · "+c.Hoje+" · "+c.Onde+" · "+texto, c.Achados, achados)
	}
}

func TestM1Componentes(t *testing.T) {
	r := m1Ler(t)
	defer baseEmUso.Store(nil)
	baseEmUso.Store(nil)
	porRotulo := map[string][]m1Caso{}
	var ordem []string
	for _, c := range r.Componentes {
		if _, ja := porRotulo[c.Rotulo]; !ja {
			ordem = append(ordem, c.Rotulo)
		}
		porRotulo[c.Rotulo] = append(porRotulo[c.Rotulo], c)
	}
	m1Conferir(t, r, porRotulo["embutida"])
	for _, b := range r.Bases {
		if ok := UsarBaseExterna([]byte(b.Base)); ok != b.Ok {
			t.Fatalf("UsarBaseExterna(%s) = %v, esperado %v", b.Rotulo, ok, b.Ok)
		}
		m1Conferir(t, r, porRotulo[b.Rotulo])
	}
	if len(ordem) != len(r.Bases)+1 {
		t.Fatal("casos sem base correspondente")
	}
}

func TestM1Fontes(t *testing.T) {
	r := m1Ler(t)
	m1Igual(t, "OSV", r.Osv.Saida, json.RawMessage(FalhasDoOsv(r.Osv.Entrada, r.Osv.Pacote)))
	m1Igual(t, "OSV 2", r.Osv2.Saida, json.RawMessage(FalhasDoOsv(r.Osv2.Entrada, r.Osv2.Pacote)))
	m1Igual(t, "NVD", r.NVD.Saida, json.RawMessage(FalhasDaNvd(r.NVD.Entrada, r.NVD.Cpes)))
	for _, e := range r.EOL {
		var esperado bytes.Buffer
		json.Compact(&esperado, e.Saida)
		if got := string(CiclosDoEol(r.Fontes.Eol[e.Produto])); got != esperado.String() {
			t.Fatalf("endoflife %s: %s, esperado %s", e.Produto, got, esperado.String())
		}
	}
	if frase("  Curta.  ") != "Curta." || frase(strings.Repeat("a", 250)) != strings.Repeat("a", 197)+"…" {
		t.Fatal("frase")
	}
}

// Fontes de mentira com as mesmas respostas do gerador.
func m1Fontes(t *testing.T, r *m1Referencia) (*httptest.Server, func() [][]string) {
	var mu sync.Mutex
	var pedidos [][]string
	contem := func(l []string, x string) bool {
		for _, y := range l {
			if y == x {
				return true
			}
		}
		return false
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		responder := func(st int, corpo json.RawMessage) {
			w.Header().Set("content-type", "application/json")
			w.WriteHeader(st)
			if corpo == nil {
				corpo = json.RawMessage("{}")
			}
			w.Write(corpo)
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case q.URL.Path == "/osv":
			var b struct {
				Package struct{ Name, Ecosystem string } `json:"package"`
				Pagina  string                           `json:"page_token"`
			}
			json.NewDecoder(q.Body).Decode(&b)
			pedidos = append(pedidos, []string{"POST", "/osv", b.Package.Name, b.Package.Ecosystem, b.Pagina, q.Header.Get("user-agent"), q.Header.Get("content-type")})
			if contem(r.Fontes.OsvErro, b.Package.Name) {
				responder(500, nil)
				return
			}
			responder(200, r.Fontes.Osv[b.Package.Name][b.Pagina])
		case q.URL.Path == "/nvd":
			pedidos = append(pedidos, []string{"GET", q.URL.RequestURI(), q.Header.Get("user-agent")})
			cpe := q.URL.Query().Get("virtualMatchString")
			if contem(r.Fontes.NvdErro, cpe) {
				responder(503, nil)
				return
			}
			if x, ok := r.Fontes.Nvd[cpe][q.URL.Query().Get("startIndex")]; ok {
				responder(200, x)
				return
			}
			responder(200, json.RawMessage(`{"totalResults":0,"vulnerabilities":[]}`))
		case strings.HasPrefix(q.URL.Path, "/eol/"):
			pedidos = append(pedidos, []string{"GET", q.URL.Path, q.Header.Get("user-agent")})
			if x, ok := r.Fontes.Eol[strings.TrimPrefix(q.URL.Path, "/eol/")]; ok {
				responder(200, x)
				return
			}
			responder(404, nil)
		default:
			responder(404, nil)
		}
	}))
	t.Setenv("SONDA_OSV_URL", srv.URL+"/osv")
	t.Setenv("SONDA_NVD_URL", srv.URL+"/nvd")
	t.Setenv("SONDA_EOL_URL", srv.URL+"/eol/")
	t.Setenv("SONDA_NVD_PAUSA", "0")
	return srv, func() [][]string { mu.Lock(); defer mu.Unlock(); return append([][]string{}, pedidos...) }
}

func m1Estado(e EstadoBase) EstadoBase {
	if e.GeradaEm != "" {
		e.GeradaEm = "data"
	}
	if e.TentouEm != "" {
		e.TentouEm = "data"
	}
	return e
}

func m1MesmoEstado(t *testing.T, onde string, esperado json.RawMessage, e EstadoBase) {
	t.Helper()
	var ref struct {
		GeradaEm    *string  `json:"geradaEm"`
		Total       int      `json:"total"`
		Componentes int      `json:"componentes"`
		Falhou      []string `json:"falhou"`
		Erro        *string  `json:"erro"`
		Rodando     bool     `json:"rodando"`
		TentouEm    *string  `json:"tentouEm"`
	}
	json.Unmarshal(esperado, &ref)
	s := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	r := EstadoBase{GeradaEm: s(ref.GeradaEm), Total: ref.Total, Componentes: ref.Componentes, Falhou: ref.Falhou, Erro: s(ref.Erro), Rodando: ref.Rodando, TentouEm: s(ref.TentouEm)}
	if r.Falhou == nil {
		r.Falhou = []string{}
	}
	if r = m1Estado(r); !reflect.DeepEqual(r, m1Estado(e)) {
		t.Fatalf("%s: estado %+v, esperado %+v", onde, m1Estado(e), r)
	}
}

func TestM1BaseFalhas(t *testing.T) {
	r := m1Ler(t)
	defer baseEmUso.Store(nil)
	srv, pedidos := m1Fontes(t, r)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "base-falhas.json"), r.Anterior, 0o644)
	b := AbrirBase(dir)
	b.Log = func(string) {}
	m1MesmoEstado(t, "ao abrir", r.EstadoAntes, b.Estado())
	if b.Vencida(time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)) || !b.Vencida(time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)) {
		t.Fatal("validade de 22 horas")
	}

	e := b.Atualizar(context.Background())
	m1MesmoEstado(t, "depois de atualizar", r.Estado, e)
	gravada, _ := os.ReadFile(filepath.Join(dir, "base-falhas.json"))
	var g map[string]json.RawMessage
	json.Unmarshal(gravada, &g)
	texto := strings.Replace(string(gravada), string(g["geradaEm"]), `"data"`, 1)
	if texto != r.GravadaTexto {
		t.Fatalf("arquivo gravado diferente:\n%s\nesperado:\n%s", texto, r.GravadaTexto)
	}
	if got := pedidos(); !reflect.DeepEqual(got, r.Pedidos) {
		t.Fatalf("pedidos às fontes:\n%v\nesperado:\n%v", got, r.Pedidos)
	}
	m1Conferir(t, r, r.Depois)
	if b.Vencida(time.Now()) {
		t.Fatal("acabou de baixar")
	}

	srv.Close() // todas as fontes fora do ar: erro e a base anterior continua
	e = b.Atualizar(context.Background())
	m1MesmoEstado(t, "fontes fora do ar", r.EstadoFalhou, e)
	if depois, _ := os.ReadFile(filepath.Join(dir, "base-falhas.json")); !bytes.Equal(depois, gravada) {
		t.Fatal("o arquivo não pode mudar quando nada respondeu")
	}
	// Em segundo plano: já sai como "rodando".
	b.AtualizarEmSegundoPlano(context.Background())
	if !b.Estado().Rodando {
		t.Fatal("deveria estar rodando")
	}
	for i := 0; i < 200 && b.Estado().Rodando; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	_ = regras.Motor
}
