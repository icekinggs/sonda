package telas

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Planilha das falhas ----------

// FiltroFalhas: o filtro da planilha (sistema = "" para todos; gravidade mínima; situacao = "todas" inclui as desconsideradas).
type FiltroFalhas struct {
	Sistema, Gravidade, Situacao string
}

// OpcoesFalhasCsv: o que a planilha recebe. Varredura != nil = só aquela varredura; base = endereço da Sonda para os links.
type OpcoesFalhasCsv struct {
	Sistemas  []*banco.Sistema
	Lista     []*banco.Varredura
	Base      string
	Varredura *banco.Varredura
	Filtro    FiltroFalhas
}

// admTags: as etiquetas da falha (lista ou texto), como o [].concat(info.tags) do JavaScript.
func admTags(t any) []string {
	switch x := t.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	case []any:
		var l []string
		for _, e := range x {
			if e == nil {
				l = append(l, "")
			} else {
				l = append(l, fmt.Sprint(e))
			}
		}
		return l
	case []string:
		return x
	}
	return []string{fmt.Sprint(t)}
}

// FalhasCsv: planilha das falhas (CSV com ; e BOM, abre direto no Excel em português). Uma linha por tipo de falha, da
// última varredura concluída de cada sistema (ou de uma varredura só). Fórmulas são neutralizadas (CSV injection).
func FalhasCsv(o OpcoesFalhasCsv, agora time.Time) string {
	data := func(iso string) string {
		if iso == "" {
			return ""
		}
		return dataCurta(iso)
	}
	linhas := [][]string{{"Sistema", "Endereço", "Responsável", "Nota do sistema", "Gravidade", "Falha", "Código", "Situação", "Observação do tratamento", "Chamado", "Aberta desde", "Prazo", "Dias de atraso", "Locais", "Exemplo de local", "CWE", "OWASP", "Varredura", "Link"}}
	minimo, ok := nivelSev[o.Filtro.Gravidade]
	if !ok {
		minimo = nivelSev["baixa"]
	}
	var alvos []*banco.Varredura
	if o.Varredura != nil {
		alvos = []*banco.Varredura{o.Varredura}
	} else {
		for _, s := range o.Sistemas {
			if o.Filtro.Sistema != "" && s.ID != o.Filtro.Sistema {
				continue
			}
			if l := concluidas(o.Lista, s.ID); len(l) > 0 {
				alvos = append(alvos, l[len(l)-1])
			}
		}
	}
	rg := regras.Atual()
	for _, v := range alvos {
		s := &banco.Sistema{}
		for _, x := range o.Sistemas {
			if x.ID == v.SistemaID {
				s = x
				break
			}
		}
		hist := historicoAte(v)
		letra := ""
		if v.Situacao == "concluída" {
			if nt := NotaDe(v, agora); nt != nil {
				letra = nt.Letra
			}
		}
		for _, g := range Agrupar(v.Achados) {
			if !admContem(sev4, g.Info.Sev) || nivelSev[g.Info.Sev] < minimo {
				continue
			}
			t := tratamentoDe(v.SistemaID, g.ID)
			estado := "aberta"
			if t != nil && t.Estado != "" {
				estado = t.Estado
			}
			fora := estado == "risco_aceito" || estado == "falso_positivo"
			if o.Filtro.Situacao != "todas" && fora {
				continue
			}
			desde := abertaDesde(hist, v, g.ID)
			p := prazoDe(g.Info.Sev, desde, agora)
			l := lerLocal(g.Itens[0].URL)
			resp := ""
			if s.Responsavel != nil {
				resp = admOu(s.Responsavel.Nome, strings.Join(s.Responsavel.Emails, ", "))
			}
			nota, chamado := "", ""
			if t != nil {
				nota = t.Nota
				if t.Chamado != nil {
					chamado = t.Chamado.Chave
					if t.Chamado.URL != "" {
						chamado += " " + t.Chamado.URL
					}
				}
			}
			vence, atraso := "", ""
			if p != nil {
				vence = data(p.Vence)
				if p.Dias < 0 && !fora {
					atraso = strconv.Itoa(-p.Dias)
				}
			}
			local := l.URL
			if l.Metodo != "" {
				local = l.Metodo + " " + local
			}
			if l.Param != "" {
				local += " (parâmetro " + l.Param + ")"
			}
			_, cwes := rg.ReferenciasDe(g.ID, nil, g.Info.CWEs, nil)
			var cw []string
			for _, n := range cwes {
				cw = append(cw, "CWE-"+strconv.Itoa(n))
			}
			owasp := ""
			if nm := rg.NormasDe(g.ID, admTags(g.Info.Tags)); nm != nil {
				owasp = nm.Owasp
			}
			link := ""
			if o.Base != "" {
				link = o.Base + "/varreduras/" + v.ID
			}
			linhas = append(linhas, []string{v.Sistema, admOu(s.URL, v.Alvo), resp, letra, indef(Rotulo, g.Info.Sev), g.Info.Titulo, g.ID, admOu(Estados[estado], estado), nota, chamado,
				data(desde), vence, atraso, strconv.Itoa(len(g.Itens)), local, strings.Join(cw, " "), owasp, data(v.Inicio), link})
		}
	}
	return admCsv(linhas)
}
