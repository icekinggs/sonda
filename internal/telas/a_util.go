package telas

import (
	"math"
	"net/url"
	"strconv"
	"strings"
)

// Ajudantes das telas de entrada, visão geral, varreduras e andamento (prefixo "a" para não colidir).

// aFixo: o x.toFixed(d) do JavaScript (empate arredonda para longe do zero, sobre o valor binário exato).
func aFixo(x float64, d int) string {
	if math.IsNaN(x) {
		return "NaN"
	}
	neg := x < 0
	if neg {
		x = -x
	}
	// Representação decimal exata do binário (FormatFloat com casas suficientes é exata).
	exato := strings.TrimRight(strconv.FormatFloat(x, 'f', 1100, 64), "0")
	inteiro, frac, _ := strings.Cut(exato, ".")
	for len(frac) <= d {
		frac += "0"
	}
	digitos := []byte(inteiro + frac[:d])
	if frac[d] >= '5' {
		i := len(digitos) - 1
		for ; i >= 0 && digitos[i] == '9'; i-- {
			digitos[i] = '0'
		}
		if i < 0 {
			digitos = append([]byte{'1'}, digitos...)
		} else {
			digitos[i]++
		}
	}
	s := string(digitos)
	r := s[:len(s)-d]
	if d > 0 {
		r += "." + s[len(s)-d:]
	}
	if neg {
		r = "-" + r
	}
	return r
}

// aNum: um número como o JavaScript escreve num texto (String(x)), para os valores das telas.
func aNum(x float64) string { return strconv.FormatFloat(x, 'f', -1, 64) }

// aNumero: o +texto do JavaScript para os textos que a Sonda usa (vazio é 0; inválido é NaN).
func aNumero(s string) float64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || strings.ContainsAny(s, "xXpP_") {
		return math.NaN()
	}
	return f
}

const aHex = "0123456789ABCDEF"

// aEncodeURIComponent: o encodeURIComponent do JavaScript.
func aEncodeURIComponent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(aHex[c>>4])
			b.WriteByte(aHex[c&15])
		}
	}
	return b.String()
}

// aFormURL: o application/x-www-form-urlencoded do URLSearchParams do JavaScript.
func aFormURL(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '*' || c == '-' || c == '.' || c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(aHex[c>>4])
			b.WriteByte(aHex[c&15])
		}
	}
	return b.String()
}

var esquemasEspeciais = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// aCaminhoURL: o new URL(u).pathname do JavaScript; ok = false quando o endereço não é absoluto.
func aCaminhoURL(u string) (string, bool) {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Scheme == "" {
		return "", false
	}
	if esquemasEspeciais[strings.ToLower(p.Scheme)] {
		if p.Host == "" && p.Scheme != "file" {
			return "", false
		}
		c := p.EscapedPath()
		if c == "" {
			c = "/"
		}
		return c, true
	}
	if p.Opaque != "" {
		return p.Opaque, true
	}
	return p.EscapedPath(), true
}

// aTags: as etiquetas da falha como lista (no JavaScript, [].concat(info.tags || [])).
func aTags(t any) []string {
	switch x := t.(type) {
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	case []string:
		return x
	case []any:
		l := make([]string, 0, len(x))
		for _, i := range x {
			if s, ok := i.(string); ok {
				l = append(l, s)
			}
		}
		return l
	}
	return nil
}
