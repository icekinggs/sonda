package banco

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
)

// Resto guarda os campos do JSON que o tipo em Go não conhece. Ao gravar de novo, eles voltam: nada se perde
// entre versões (um campo novo gravado por uma versão mais nova continua lá se alguém voltar para esta).
type Resto map[string]json.RawMessage

// lerComResto decodifica b em v (ponteiro para struct com um campo `Resto Resto` sem tag json) e guarda o resto.
func lerComResto(b []byte, v any) error {
	var todos map[string]json.RawMessage
	if err := json.Unmarshal(b, &todos); err != nil {
		return err
	}
	rv := reflect.ValueOf(v).Elem()
	if err := json.Unmarshal(b, rv.Addr().Interface()); err != nil {
		return err
	}
	for _, k := range camposJSON(rv.Type()) {
		delete(todos, k)
	}
	if len(todos) > 0 {
		rv.FieldByName("Resto").Set(reflect.ValueOf(Resto(todos)))
	} else {
		rv.FieldByName("Resto").Set(reflect.Zero(reflect.TypeOf(Resto(nil))))
	}
	return nil
}

// gravarComResto junta os campos conhecidos (v, já sem o método MarshalJSON) com o resto.
func gravarComResto(v any, resto Resto) ([]byte, error) {
	b, err := JSONCompacto(v)
	if err != nil || len(resto) == 0 {
		return b, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for k, x := range resto {
		if _, ja := m[k]; !ja {
			m[k] = x
		}
	}
	return JSONCompacto(m)
}

var cacheCampos sync.Map

func camposJSON(t reflect.Type) []string {
	if c, ok := cacheCampos.Load(t); ok {
		return c.([]string)
	}
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" || f.Name == "Resto" {
			continue
		}
		nome := strings.Split(tag, ",")[0]
		if nome == "" {
			nome = f.Name
		}
		out = append(out, nome)
	}
	cacheCampos.Store(t, out)
	return out
}
