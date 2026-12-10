package motor

// Confere a parte M2 contra a saída do scanner.js (testdata/m2_referencia.json, gerado por
// ferramentas/gerar-referencia-motor-m2.mjs): formularios, links, attr, textoComparavel, respostasDiferentes,
// analisarJwt e rotasDaApi.

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type m2Referencia struct {
	HTML        string            `json:"html"`
	Base        string            `json:"base"`
	Formularios []json.RawMessage `json:"formularios"`
	HTMLLinks   string            `json:"htmlLinks"`
	Links       []string          `json:"links"`
	AttrEnt     [][2]string       `json:"attrEntradas"`
	Attr        []*string         `json:"attr"`
	TextosEnt   []struct {
		Corpo    *string
		Enviados []string
	} `json:"-"`
	TextosEntBruto []json.RawMessage `json:"textosEntradas"`
	Textos         []string          `json:"textos"`
	DifEnt         [][2]*struct {
		Corpo  string `json:"corpo"`
		Status int    `json:"status"`
	} `json:"diferencasEntradas"`
	Diferencas []*struct{ A, B string } `json:"diferencas"`
	Jwts       []string                 `json:"jwts"`
	JwtsRes    []*string                `json:"jwtsResultado"`
	Specs      []json.RawMessage        `json:"specs"`
	Rotas      [][]struct {
		Metodo    string          `json:"metodo"`
		URL       string          `json:"url"`
		Query     json.RawMessage `json:"query"`
		Corpo     json.RawMessage `json:"corpo"`
		Seguranca bool            `json:"seguranca"`
	} `json:"rotas"`
}

func m2LerReferencia(t *testing.T) *m2Referencia {
	t.Helper()
	b, err := os.ReadFile("testdata/m2_referencia.json")
	if err != nil {
		t.Fatal(err)
	}
	var r m2Referencia
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// m2CamposDe: um objeto JSON (na ordem do arquivo) como Campos.
func m2CamposDe(t *testing.T, raw json.RawMessage) Campos {
	t.Helper()
	v, err := LerJson(raw)
	if err != nil {
		t.Fatal(err)
	}
	o := v.(*ObjetoJson)
	var c Campos
	for _, k := range o.Chaves() {
		c = append(c, Campo{k, o.Pegar(k).(string)})
	}
	return c
}

func m2Compacto(raw []byte) string {
	var b bytes.Buffer
	json.Compact(&b, raw)
	return b.String()
}

func TestM2ReferenciaHtml(t *testing.T) {
	r := m2LerReferencia(t)
	fs := Formularios(r.HTML, r.Base)
	if len(fs) != len(r.Formularios) {
		t.Fatalf("formulários: %d, esperava %d", len(fs), len(r.Formularios))
	}
	for i, raw := range r.Formularios {
		var e struct {
			Metodo, Acao           string
			Campos                 json.RawMessage
			TemSenha               bool
			Senha, Usuario, Codigo *string
		}
		json.Unmarshal(raw, &e)
		s := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		f := fs[i]
		if f.Metodo != e.Metodo || f.Acao != e.Acao || f.TemSenha != e.TemSenha || f.Senha != s(e.Senha) || f.Usuario != s(e.Usuario) || f.Codigo != s(e.Codigo) {
			t.Errorf("formulário %d: %+v\nesperava %s", i, f, raw)
		}
		if c := m2CamposDe(t, e.Campos); !reflect.DeepEqual(f.Campos, c) {
			t.Errorf("formulário %d, campos:\n%v\nesperava\n%v", i, f.Campos, c)
		}
	}
	if l := Links(r.HTMLLinks, r.Base); !reflect.DeepEqual(l, r.Links) {
		t.Errorf("links:\n%q\nesperava\n%q", l, r.Links)
	}
	for i, e := range r.AttrEnt {
		v, ok := Attr(e[0], e[1])
		if (r.Attr[i] == nil) == ok || (ok && v != *r.Attr[i]) {
			t.Errorf("attr(%q, %q) = %q %v", e[0], e[1], v, ok)
		}
	}
}

func TestM2ReferenciaRespostas(t *testing.T) {
	r := m2LerReferencia(t)
	for i, raw := range r.TextosEntBruto {
		var par []json.RawMessage
		json.Unmarshal(raw, &par)
		var corpo *string
		json.Unmarshal(par[0], &corpo)
		var env []string
		json.Unmarshal(par[1], &env)
		var resp *Resposta
		if corpo != nil {
			resp = &Resposta{Status: 200, Corpo: *corpo}
		}
		if got := TextoComparavel(resp, env...); got != r.Textos[i] {
			t.Errorf("textoComparavel %d: %q, esperava %q", i, got, r.Textos[i])
		}
	}
	for i, par := range r.DifEnt {
		a := &Resposta{Status: par[0].Status, Corpo: par[0].Corpo}
		b := &Resposta{Status: par[1].Status, Corpo: par[1].Corpo}
		got, esp := RespostasDiferentes(a, b), r.Diferencas[i]
		if (got == nil) != (esp == nil) || (got != nil && (got.A != esp.A || got.B != esp.B)) {
			t.Errorf("respostasDiferentes %d: %+v, esperava %+v", i, got, esp)
		}
	}
	for i, tok := range r.Jwts {
		esp := ""
		if r.JwtsRes[i] != nil {
			esp = *r.JwtsRes[i]
		}
		if got := AnalisarJwt(tok); got != esp {
			t.Errorf("analisarJwt(%s) = %q, esperava %q", tok, got, esp)
		}
	}
}

func TestM2ReferenciaApi(t *testing.T) {
	r := m2LerReferencia(t)
	for i, raw := range r.Specs {
		spec, err := LerJson(raw)
		if err != nil {
			t.Fatal(err)
		}
		rotas := RotasDaApi(spec, "http://127.0.0.1:9000/docs/openapi.json")
		esp := r.Rotas[i]
		if len(rotas) != len(esp) {
			t.Fatalf("spec %d: %d rotas, esperava %d: %+v", i, len(rotas), len(esp), rotas)
		}
		for j, x := range rotas {
			e := esp[j]
			corpo := "null"
			if x.Corpo != nil {
				b, _ := x.Corpo.MarshalJSON()
				corpo = string(b)
			}
			if x.Metodo != e.Metodo || x.URL != e.URL || x.Seguranca != e.Seguranca || corpo != m2Compacto(e.Corpo) {
				t.Errorf("spec %d rota %d: %s %s %v %s\nesperava %s %s %v %s", i, j, x.Metodo, x.URL, x.Seguranca, corpo, e.Metodo, e.URL, e.Seguranca, m2Compacto(e.Corpo))
			}
			if q := m2CamposDe(t, e.Query); !(len(q) == 0 && len(x.Query) == 0) && !reflect.DeepEqual(x.Query, q) {
				t.Errorf("spec %d rota %d, query: %v, esperava %v", i, j, x.Query, q)
			}
		}
	}
}
