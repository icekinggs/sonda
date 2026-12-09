package telas

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Ajudantes das telas de administração (sistemas, usuários, auditoria, configurações e backup).
// Nomes com prefixo "adm" para não colidir com os outros trechos do pacote.

// admPref: um valor das preferências pelo caminho de chaves (nil se não existe). Lê do JSON gravado, então
// funciona igual para blocos já tipados em banco.Preferencias e para os que ainda estão no Resto.
func admPref(caminho ...string) json.RawMessage {
	if D == nil {
		return nil
	}
	b, err := json.Marshal(D.Preferencias)
	if err != nil {
		return nil
	}
	atual := json.RawMessage(b)
	for _, k := range caminho {
		var m map[string]json.RawMessage
		if json.Unmarshal(atual, &m) != nil {
			return nil
		}
		v, ok := m[k]
		if !ok {
			return nil
		}
		atual = v
	}
	return atual
}

// admVerdade: o valor JSON é "verdadeiro" para o JavaScript?
func admVerdade(v json.RawMessage) bool {
	s := string(bytes.TrimSpace(v))
	switch s {
	case "", "null", "false", "0", `""`, "-0":
		return false
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f != 0
	}
	return true
}

// admTamanho: tamanho da lista JSON (0 se não for lista).
func admTamanho(v json.RawMessage) int {
	var l []json.RawMessage
	if json.Unmarshal(v, &l) != nil {
		return 0
	}
	return len(l)
}

// admPrefAtivo: o "preferencias.<bloco>?.<...>?.ativo" do JavaScript.
func admPrefAtivo(caminho ...string) bool {
	return admVerdade(admPref(append(caminho, "ativo")...))
}

// admCodificar: como o URLSearchParams do JavaScript codifica (espaço vira +; só letras, números e *-._ ficam).
func admCodificar(s string) string {
	var b strings.Builder
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '*', c == '-', c == '.', c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}

// admMilhar: o toLocaleString('pt-BR') de um inteiro ("12.345").
func admMilhar(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte('.')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

var admDiasLongos = []string{"domingo", "segunda-feira", "terça-feira", "quarta-feira", "quinta-feira", "sexta-feira", "sábado"}

// admDiaSemana: o fmt(iso, { weekday: 'long' }) do JavaScript, no fuso da Sonda.
func admDiaSemana(iso string) string {
	return formatar(iso, func(t time.Time) string { return admDiasLongos[t.Weekday()] })
}

// admDataHoraSeg: "09/12/2026 14:30:05" (o fmt com data e hora com segundos, sem a vírgula).
func admDataHoraSeg(iso string) string {
	return formatar(iso, func(t time.Time) string {
		return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) + "/" + strconv.Itoa(t.Year()) + " " + doisDig(t.Hour()) + ":" + doisDig(t.Minute()) + ":" + doisDig(t.Second())
	})
}

// admHoraSeg: "14:30:05".
func admHoraSeg(iso string) string {
	return formatar(iso, func(t time.Time) string {
		return doisDig(t.Hour()) + ":" + doisDig(t.Minute()) + ":" + doisDig(t.Second())
	})
}

// admCelCsv: célula de planilha entre aspas; o que começa com = + - @ tab ou CR ganha ' na frente (não vira fórmula).
func admCelCsv(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		s = "'" + s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// admCsv: linhas com ";" e CRLF, com BOM no começo (o Excel em português abre direto).
func admCsv(linhas [][]string) string {
	var b strings.Builder
	b.WriteString("\ufeff")
	for i, l := range linhas {
		if i > 0 {
			b.WriteString("\r\n")
		}
		for j, c := range l {
			if j > 0 {
				b.WriteByte(';')
			}
			b.WriteString(admCelCsv(c))
		}
	}
	b.WriteString("\r\n")
	return b.String()
}
