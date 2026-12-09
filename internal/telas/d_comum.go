package telas

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// Ajudantes das telas de avisos, chamados, integrações, atualizações, erros e endereço (prefixo d).

// dCodificarURI: o encodeURIComponent do JavaScript.
func dCodificarURI(s string) string {
	const livres = "-_.!~*'()"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte(livres, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)>>4, 16)) + strings.ToUpper(strconv.FormatUint(uint64(c)&15, 16)))
	}
	return b.String()
}

// dMilhar: o toLocaleString('pt-BR') de um inteiro ("12.345").
func dMilhar(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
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

// JSONComoJS grava v como o JSON.stringify do JavaScript: sem trocar < > & por < (o padrão do Go).
// Use nas respostas da API do pipeline (ResultadoApi, SarifDe).
func JSONComoJS(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// dForm: o valor do formulário enviado e se o campo veio (o "f[k] ?? padrão" do JavaScript).
func dForm(c *Ctx, k string) (string, bool) {
	if c.Form == nil {
		return "", false
	}
	v, ok := c.Form[k]
	return v, ok
}

// dOuForm: com formulário, o campo dele (ou ""); sem, o salvo (o "f ? f[k] ?? ” : salvo ?? ”").
func dOuForm(c *Ctx, k, salvo string) string {
	if c.Form != nil {
		return c.Form[k]
	}
	return salvo
}

// dMarcadoForm: com formulário, o campo é "1"; sem, o salvo.
func dMarcadoForm(c *Ctx, k string, salvo bool) bool {
	if c.Form != nil {
		return c.Form[k] == "1"
	}
	return salvo
}

func dSe(cond bool, sim, nao string) string {
	if cond {
		return sim
	}
	return nao
}

func dChecked(cond bool) string { return dSe(cond, " checked", "") }

func dSelected(cond bool) string { return dSe(cond, " selected", "") }

// dRotuloMinimo: as opções "a partir de" da gravidade.
func dRotuloMinimo(k string) string {
	return Rotulo[k] + dSe(k == "baixa", " (todas)", " ou mais grave")
}
