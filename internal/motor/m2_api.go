package motor

// APIs: Swagger / OpenAPI (JSON). A especificação é lida guardando a ordem das chaves como o JavaScript
// (índices numéricos primeiro), porque a ordem das rotas e dos campos de exemplo vai para o relatório.

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/icekinggs/sonda/internal/regras"
)

// ObjetoJson: objeto JSON com as chaves na ordem de um objeto do JavaScript.
type ObjetoJson struct {
	chaves  Campos // só a ordem (o valor do Campo fica vazio)
	valores map[string]any
}

func NovoObjetoJson() *ObjetoJson { return &ObjetoJson{valores: map[string]any{}} }

func (o *ObjetoJson) Chaves() []string {
	if o == nil {
		return nil
	}
	out := make([]string, len(o.chaves))
	for i, c := range o.chaves {
		out[i] = c.Nome
	}
	return out
}

// Valor: o valor e se a chave existe (null existe, com valor nil).
func (o *ObjetoJson) Valor(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.valores[k]
	return v, ok
}

// Pegar: o valor ou nil.
func (o *ObjetoJson) Pegar(k string) any { v, _ := o.Valor(k); return v }

func (o *ObjetoJson) Definir(k string, v any) {
	if _, ok := o.valores[k]; !ok {
		o.chaves.Definir(k, "")
	}
	o.valores[k] = v
}

func (o *ObjetoJson) Tamanho() int {
	if o == nil {
		return 0
	}
	return len(o.chaves)
}

// MarshalJSON: como o JSON.stringify (ordem das chaves, sem escapar <, > e &).
func (o *ObjetoJson) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	m2EscreverJson(&b, o)
	return b.Bytes(), nil
}

func m2EscreverJson(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case float64:
		if x != x || x > 1.7976931348623157e308 || x < -1.7976931348623157e308 {
			b.WriteString("null")
		} else {
			b.WriteString(m2NumeroJs(x))
		}
	case string:
		b.WriteByte('"')
		for _, r := range x {
			switch r {
			case '"':
				b.WriteString(`\"`)
			case '\\':
				b.WriteString(`\\`)
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if r < 0x20 {
					b.WriteString(`\u00`)
					b.WriteByte("0123456789abcdef"[r>>4])
					b.WriteByte("0123456789abcdef"[r&15])
				} else {
					b.WriteRune(r)
				}
			}
		}
		b.WriteByte('"')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			m2EscreverJson(b, e)
		}
		b.WriteByte(']')
	case *ObjetoJson:
		b.WriteByte('{')
		for i, k := range x.Chaves() {
			if i > 0 {
				b.WriteByte(',')
			}
			m2EscreverJson(b, k)
			b.WriteByte(':')
			m2EscreverJson(b, x.valores[k])
		}
		b.WriteByte('}')
	default:
		j, _ := json.Marshal(x)
		b.Write(j)
	}
}

// LerJson: JSON.parse guardando a ordem das chaves (objetos viram *ObjetoJson; números, float64).
func LerJson(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	v, err := m2LerValor(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, errors.New("sobrou texto depois do JSON")
	}
	return v, nil
}

func m2LerValor(d *json.Decoder) (any, error) {
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			o := NovoObjetoJson()
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				v, err := m2LerValor(d)
				if err != nil {
					return nil, err
				}
				o.Definir(k.(string), v)
			}
			_, err := d.Token()
			return o, err
		case '[':
			l := []any{}
			for d.More() {
				v, err := m2LerValor(d)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			_, err := d.Token()
			return l, err
		}
		return nil, errors.New("JSON inválido")
	}
	return t, nil
}

// CaminhosApi: onde as ferramentas mais comuns publicam a especificação.
func CaminhosApi() []string { return regras.Rede().API.Caminhos }

// m2Ref: valor apontado por um $ref local (#/components/schemas/X), até 8 saltos.
func m2Ref(spec, x any, prof int) any {
	o, ok := x.(*ObjetoJson)
	if !ok || prof > 8 {
		return x
	}
	ref, ok := o.Pegar("$ref").(string)
	if !ok || ref == "" {
		return x
	}
	var alvo any = spec
	for _, k := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		k = strings.ReplaceAll(strings.ReplaceAll(k, "~1", "/"), "~0", "~")
		switch a := alvo.(type) {
		case *ObjetoJson:
			alvo = a.Pegar(k)
		case []any:
			if i, ok := m2Indice(k); ok && i < uint64(len(a)) {
				alvo = a[i]
			} else {
				alvo = nil
			}
		default:
			alvo = nil
		}
	}
	return m2Ref(spec, alvo, prof+1)
}

// ExemploDe: valor de exemplo para um esquema: o exemplo da própria especificação, ou algo do tipo certo.
func ExemploDe(spec, esquema any) any { return m2Exemplo(spec, esquema, 0) }

func m2Exemplo(spec, esquema any, prof int) any {
	ra := regras.Rede().API
	s, _ := m2Ref(spec, esquema, 0).(*ObjetoJson)
	if s == nil {
		s = NovoObjetoJson()
	}
	if prof > 4 {
		return nil
	}
	if v, ok := s.Valor("example"); ok {
		return v
	}
	if v, ok := s.Valor("default"); ok {
		return v
	}
	if l, ok := s.Pegar("enum").([]any); ok && len(l) > 0 {
		return l[0]
	}
	var tipo any = s.Pegar("type")
	if !m2Verdadeiro(tipo) {
		switch {
		case m2Verdadeiro(s.Pegar("properties")):
			tipo = "object"
		case m2Verdadeiro(s.Pegar("items")):
			tipo = "array"
		default:
			tipo = "string"
		}
	}
	if m2Verdadeiro(s.Pegar("allOf")) {
		out := NovoObjetoJson()
		l, _ := s.Pegar("allOf").([]any)
		for _, x := range l {
			switch e := m2Exemplo(spec, x, prof+1).(type) {
			case *ObjetoJson:
				for _, k := range e.Chaves() {
					out.Definir(k, e.valores[k])
				}
			case []any:
				for i, v := range e {
					out.Definir(strconv.Itoa(i), v)
				}
			}
		}
		return out
	}
	if um := s.Pegar("oneOf"); m2Verdadeiro(um) || m2Verdadeiro(s.Pegar("anyOf")) {
		if !m2Verdadeiro(um) {
			um = s.Pegar("anyOf")
		}
		var primeiro any
		if l, ok := um.([]any); ok && len(l) > 0 {
			primeiro = l[0]
		}
		return m2Exemplo(spec, primeiro, prof+1)
	}
	switch tipo {
	case "object":
		out := NovoObjetoJson()
		if p, ok := s.Pegar("properties").(*ObjetoJson); ok {
			for i, k := range p.Chaves() {
				if i >= ra.MaxPropriedades {
					break
				}
				out.Definir(k, m2Exemplo(spec, p.valores[k], prof+1))
			}
		}
		return out
	case "array":
		return []any{m2Exemplo(spec, s.Pegar("items"), prof+1)}
	case "integer", "number":
		return float64(1)
	case "boolean":
		return true
	}
	if f, ok := s.Valor("format"); ok {
		if v := ra.ExemplosFormato[m2TextoJs(f)]; v != "" {
			return v
		}
	}
	return ra.ValorTexto
}

// RotaApi: uma rota da especificação, com exemplos.
type RotaApi struct {
	Metodo    string
	URL       string
	Query     Campos
	Corpo     *ObjetoJson // nil = sem corpo JSON
	Seguranca bool        // a especificação diz que exige autenticação
}

var m2ReVariavel = regexp.MustCompile(`\{[^}]*\}`)
var m2ReParametro = regexp.MustCompile(`\{([^}]+)\}`)

// RotasDaApi: rotas da especificação (só o que dá para montar com exemplos).
func RotasDaApi(spec any, urlSpec string) []RotaApi {
	ra := regras.Rede().API
	sp, _ := spec.(*ObjetoJson)
	if sp == nil {
		sp = NovoObjetoJson()
	}
	var base string
	var ok bool
	if m2Verdadeiro(sp.Pegar("openapi")) {
		var u any
		if l, eh := sp.Pegar("servers").([]any); eh && len(l) > 0 {
			if o, eh := l[0].(*ObjetoJson); eh {
				u = o.Pegar("url")
			}
		}
		t := "/"
		if m2Verdadeiro(u) {
			t = m2TextoJs(u)
		}
		base, ok = m2URL(m2ReVariavel.ReplaceAllString(t, ""), urlSpec)
	} else {
		caminho := "/"
		if v := sp.Pegar("basePath"); m2Verdadeiro(v) {
			caminho = m2TextoJs(v)
		}
		de := urlSpec
		if h := sp.Pegar("host"); m2Verdadeiro(h) {
			esquema := ""
			if l, eh := sp.Pegar("schemes").([]any); eh && len(l) > 0 && m2Verdadeiro(l[0]) {
				esquema = m2TextoJs(l[0])
			} else if u, eh := m2ParseURL(urlSpec, ""); eh {
				esquema = u.Scheme
			} else {
				return nil
			}
			de = esquema + "://" + m2TextoJs(h)
		}
		base, ok = m2URL(caminho, de)
	}
	if !ok {
		return nil
	}
	raiz := strings.TrimSuffix(base, "/")

	var rotas []RotaApi
	caminhos, _ := sp.Pegar("paths").(*ObjetoJson)
	for i, caminho := range caminhos.Chaves() {
		if i >= ra.MaxRotas {
			break
		}
		item, _ := caminhos.valores[caminho].(*ObjetoJson)
		if item == nil {
			continue
		}
		for _, metodo := range ra.Metodos {
			op, _ := item.Pegar(metodo).(*ObjetoJson)
			if op == nil || !m2Verdadeiro(item.Pegar(metodo)) {
				continue
			}
			var params []any
			for _, fonte := range []*ObjetoJson{item, op} {
				if l, eh := fonte.Pegar("parameters").([]any); eh {
					for _, p := range l {
						if r := m2Ref(spec, p, 0); m2Verdadeiro(r) {
							params = append(params, r)
						}
					}
				}
			}
			campo := func(p any, k string) any {
				if o, eh := p.(*ObjetoJson); eh {
					return o.Pegar(k)
				}
				return nil
			}
			valor := func(p any) string {
				alvo := campo(p, "schema")
				if !m2Verdadeiro(alvo) {
					alvo = p
				}
				v := m2Exemplo(spec, alvo, 0)
				switch v.(type) {
				case nil, *ObjetoJson, []any:
					return "1"
				}
				return m2TextoJs(v)
			}
			urlCaminho := m2ReParametro.ReplaceAllStringFunc(caminho, func(m string) string {
				n := m[1 : len(m)-1]
				var achado any = NovoObjetoJson()
				for _, p := range params {
					if campo(p, "in") == "path" && campo(p, "name") == n {
						achado = p
						break
					}
				}
				return m2CodificarComponente(valor(achado))
			})
			var query Campos
			for _, p := range params {
				if campo(p, "in") == "query" {
					nome := campo(p, "name")
					k := "undefined"
					if o, _ := p.(*ObjetoJson); o != nil {
						if _, tem := o.Valor("name"); tem {
							k = m2TextoJs(nome)
						}
					}
					query.Definir(k, valor(p))
				}
			}
			var esquema any
			if m2Verdadeiro(sp.Pegar("openapi")) {
				if rb, _ := m2Ref(spec, op.Pegar("requestBody"), 0).(*ObjetoJson); rb != nil {
					if ct, _ := rb.Pegar("content").(*ObjetoJson); ct != nil {
						if aj, _ := ct.Pegar("application/json").(*ObjetoJson); aj != nil {
							esquema = aj.Pegar("schema")
						}
					}
				}
			} else {
				for _, p := range params {
					if campo(p, "in") == "body" {
						esquema = campo(p, "schema")
						break
					}
				}
			}
			var corpo *ObjetoJson
			if m2Verdadeiro(esquema) {
				corpo, _ = m2Exemplo(spec, esquema, 0).(*ObjetoJson)
			}
			seg, tem := op.Valor("security")
			if !tem || seg == nil {
				seg = sp.Pegar("security")
			}
			seguranca := false
			if l, eh := seg.([]any); eh {
				for _, s := range l {
					switch x := s.(type) {
					case *ObjetoJson:
						seguranca = seguranca || x.Tamanho() > 0
					case string:
						seguranca = seguranca || utf8.RuneCountInString(x) > 0
					case []any:
						seguranca = seguranca || len(x) > 0
					}
				}
			}
			rotas = append(rotas, RotaApi{Metodo: strings.ToUpper(metodo), URL: raiz + urlCaminho, Query: query, Corpo: corpo, Seguranca: seguranca})
		}
	}
	return rotas
}
