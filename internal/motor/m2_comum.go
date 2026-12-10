package motor

// Ajudantes da parte M2: pequenas regras do JavaScript que o resultado precisa repetir (o que é "verdadeiro",
// como um número vira texto, o \s e o trim com espaços Unicode, endereços resolvidos como o new URL()).

import (
	"math"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// m2S: o \s do JavaScript (o do Go não tem \v nem os espaços Unicode).
const m2S = `[\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`

func m2EhEspaco(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// m2Trim: o String.prototype.trim().
func m2Trim(s string) string { return strings.TrimFunc(s, m2EhEspaco) }

// m2Tam16: tamanho em unidades UTF-16 (o .length do JavaScript).
func m2Tam16(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// m2Fatiar16: s.slice(0, n) do JavaScript (contando unidades UTF-16; não parte um caractere ao meio).
func m2Fatiar16(s string, n int) string {
	c := 0
	for i, r := range s {
		c += utf16.RuneLen(r)
		if c > n {
			return s[:i]
		}
	}
	return s
}

// m2Utf8: Buffer.toString('utf8'): byte inválido vira U+FFFD.
func m2Utf8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n <= 1 {
			sb.WriteRune(utf8.RuneError)
			b = b[1:]
			continue
		}
		sb.Write(b[:n])
		b = b[n:]
	}
	return sb.String()
}

// m2Verdadeiro: o valor conta como verdadeiro no JavaScript (valores vindos de JSON).
func m2Verdadeiro(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	}
	return true
}

// m2NumeroJs: String(numero) do JavaScript.
func m2NumeroJs(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	if a := math.Abs(f); a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // 1e-07 → 1e-7
	i := strings.IndexByte(s, 'e')
	exp := strings.TrimLeft(s[i+2:], "0")
	return s[:i+2] + exp
}

// m2TextoJs: String(valor) do JavaScript para valores vindos de JSON.
func m2TextoJs(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case bool:
		if x {
			return "true"
		}
		return "false"
	case float64:
		return m2NumeroJs(x)
	case []any:
		p := make([]string, len(x))
		for i, e := range x {
			if e != nil {
				p[i] = m2TextoJs(e)
			}
		}
		return strings.Join(p, ",")
	}
	return "[object Object]"
}

// m2CodificarComponente: encodeURIComponent.
func m2CodificarComponente(s string) string {
	const hex = "0123456789ABCDEF"
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hex[c>>4])
			sb.WriteByte(hex[c&15])
		}
	}
	return sb.String()
}

var m2Especiais = map[string]string{"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}

// m2Codificar: troca por %XX os bytes que o new URL() codifica naquele trecho (a lista "fora" mais controles e não-ASCII).
func m2Codificar(s, fora string) string {
	const hex = "0123456789ABCDEF"
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || strings.IndexByte(fora, c) >= 0 {
			sb.WriteByte('%')
			sb.WriteByte(hex[c>>4])
			sb.WriteByte(hex[c&15])
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// m2URL: new URL(ref, base).href, aproximado com net/url: tira espaços das pontas, tabulações e quebras de linha,
// troca \ por / nos esquemas da web, minúsculas no servidor, sem porta padrão, caminho vazio vira "/" e a
// consulta é codificada como no navegador. base pode ser "" (ref tem de ser absoluto).
func m2URL(ref, base string) (string, bool) {
	u, ok := m2ParseURL(ref, base)
	if !ok {
		return "", false
	}
	return u.String(), true
}

func m2ParseURL(ref, base string) (*url.URL, bool) {
	limpar := func(s string) string {
		s = strings.TrimFunc(s, func(r rune) bool { return r <= 0x20 })
		return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
	}
	barras := func(s string, especial bool) string {
		if !especial {
			return s
		}
		fim := strings.IndexAny(s, "?#")
		if fim < 0 {
			fim = len(s)
		}
		return strings.ReplaceAll(s[:fim], `\`, "/") + s[fim:]
	}
	esquemaDe := func(s string) string {
		if i := strings.IndexByte(s, ':'); i > 0 {
			e := strings.ToLower(s[:i])
			for j := 0; j < len(e); j++ {
				c := e[j]
				if !('a' <= c && c <= 'z' || j > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.')) {
					return ""
				}
			}
			return e
		}
		return ""
	}
	ref = limpar(ref)
	var b *url.URL
	if base != "" {
		var ok bool
		if b, ok = m2ParseURL(base, ""); !ok {
			return nil, false
		}
	}
	e := esquemaDe(ref)
	_, refEspecial := m2Especiais[e]
	if e == "" && b != nil {
		_, refEspecial = m2Especiais[b.Scheme]
	}
	if e == "" && b == nil {
		return nil, false
	}
	ref = barras(ref, refEspecial)
	r, err := url.Parse(ref)
	if err != nil {
		return nil, false
	}
	if b != nil && b.Opaque != "" && !r.IsAbs() && ref != "" && ref[0] != '#' {
		return nil, false // base sem hierarquia (mailto:, data:) não resolve relativo
	}
	if b != nil {
		r = b.ResolveReference(r)
	}
	if _, esp := m2Especiais[r.Scheme]; esp {
		if r.Opaque != "" { // "http:x" sem barras: o navegador trata como http://x
			return m2ParseURL(r.Scheme+"://"+r.Opaque+m2Sufixo(r), "")
		}
		if r.Host == "" {
			return nil, false
		}
		h := strings.ToLower(r.Hostname())
		if strings.Contains(h, ":") {
			h = "[" + h + "]"
		}
		if p := r.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n > 65535 {
				return nil, false
			}
			if p = strconv.Itoa(n); p != m2Especiais[r.Scheme] {
				h += ":" + p
			}
		}
		r.Host = h
		if r.Path == "" {
			r.Path, r.RawPath = "/", ""
		}
		r.RawQuery = m2Codificar(r.RawQuery, "\"#<>'")
	} else if r.RawQuery != "" {
		r.RawQuery = m2Codificar(r.RawQuery, "\"#<>")
	}
	return r, true
}

func m2Sufixo(r *url.URL) string {
	s := ""
	if r.RawQuery != "" || r.ForceQuery {
		s += "?" + r.RawQuery
	}
	if r.Fragment != "" {
		s += "#" + r.EscapedFragment()
	}
	return s
}
