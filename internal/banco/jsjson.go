package banco

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// JSON idêntico ao JSON.stringify do JavaScript, para o que é assinado (auditoria): um caractere
// diferente mudaria a assinatura e todo o histórico gravado pela versão anterior pareceria adulterado.
// Diferenças do encoding/json do Go: não escapa <, >, &, U+2028 e U+2029; controles viram \b \f \n \r \t
// ou \u00xx em minúsculas; números saem como foram lidos.

func jsTexto(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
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
				fmt.Fprintf(b, `\u%04x`, r)
			} else if r >= 0xd800 && r <= 0xdfff { // não acontece em UTF-8 válido; mantido por segurança
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// jsValor escreve um valor lido com json.Decoder.UseNumber (string, json.Number, bool, nil, []any, map).
func jsValor(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case string:
		jsTexto(b, x)
	case json.Number:
		b.WriteString(jsNumero(x))
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int:
		fmt.Fprintf(b, "%d", x)
	case int64:
		fmt.Fprintf(b, "%d", x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			jsValor(b, e)
		}
		b.WriteByte(']')
	default:
		c, _ := JSONCompacto(x)
		b.Write(c)
	}
}

// Número como o JavaScript escreve: 1.0 vira 1, 1e3 vira 1000.
func jsNumero(n json.Number) string {
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		return s
	}
	f, err := n.Float64()
	if err != nil {
		return s
	}
	if f == float64(int64(f)) && f < 1e21 && f > -1e21 {
		return fmt.Sprintf("%d", int64(f))
	}
	return fmt.Sprint(f)
}

func jsLista(vals ...any) []byte {
	var b bytes.Buffer
	jsValor(&b, vals)
	return b.Bytes()
}

