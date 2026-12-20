package telas

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/icekinggs/sonda/internal/banco"
)

// Referência do relatório, da impressão e do mapa de conformidade, gerada pela versão em JavaScript
// (ferramentas/gerar-referencia-telas-b.mjs). Os dados de exemplo vêm junto, no próprio arquivo.

type casoB struct {
	V, U, Anterior, Sistema, LinkNovo, Aviso, Erro string
	SemChamados, SemEmpresa, TemLinks              bool
	Relatorio, Impressao, Conformidade             string
}

type referenciaB struct {
	Dados struct {
		Usuarios, Sistemas, Tratamentos, Preferencias json.RawMessage
		Varreduras                                    []json.RawMessage
	}
	NomesChamado   map[string]string
	Casos          []casoB
	Links          []banco.Compartilhado
	Compartilhados []struct {
		Link, V, HTML string
		SemEmpresa    bool
	}
	Mapas []map[string]any
}

// comDadosB troca D pelos dados da referência B enquanto f roda.
func comDadosB(t *testing.T, f func(r *referenciaB)) {
	t.Helper()
	b, err := os.ReadFile("testdata/referencia-b.json")
	if err != nil {
		t.Fatal(err)
	}
	var r referenciaB
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "varreduras"), 0o755)
	for n, x := range map[string]json.RawMessage{"usuarios.json": r.Dados.Usuarios, "sistemas.json": r.Dados.Sistemas, "tratamentos.json": r.Dados.Tratamentos, "preferencias.json": r.Dados.Preferencias} {
		os.WriteFile(filepath.Join(dir, n), x, 0o600)
	}
	for _, v := range r.Dados.Varreduras {
		var x struct{ ID string }
		json.Unmarshal(v, &x)
		os.WriteFile(filepath.Join(dir, "varreduras", x.ID+".json"), v, 0o600)
	}
	d, err := banco.Abrir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Varreduras) != len(r.Dados.Varreduras) {
		t.Fatalf("varreduras lidas: %d de %d", len(d.Varreduras), len(r.Dados.Varreduras))
	}
	antes, ult := D, Atualizacao().Ultimo
	D = d
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = nil })
	defer func() {
		D = antes
		MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = ult })
	}()
	f(&r)
}

func usuarioB(id string) *banco.Usuario {
	for _, u := range D.Usuarios {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func sistemaB(id string) *banco.Sistema {
	for _, s := range D.Sistemas {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func TestRelatorioImpressaoConformidade(t *testing.T) {
	comDadosB(t, func(r *referenciaB) {
		igual(t, "NOMES_CHAMADO", NomesChamado, r.NomesChamado)
		const quem = "Ana <adm>"
		for _, k := range r.Casos {
			nome := k.V + " " + k.U
			if k.SemChamados {
				nome += " sem chamados"
			}
			if k.SemEmpresa {
				nome += " sem empresa"
			}
			chamados, emp := D.Preferencias.Chamados, D.Preferencias.Empresa
			if k.SemChamados {
				D.Preferencias.Chamados = nil
			}
			if k.SemEmpresa {
				D.Preferencias.Empresa = ""
			}
			c := &Ctx{U: usuarioB(k.U), CSRF: "tok", Aviso: k.Aviso, Erro: k.Erro, LinkNovo: k.LinkNovo, Agora: agora}
			v := D.Varreduras[k.V]
			var anterior *banco.Varredura
			if k.Anterior != "" {
				anterior = D.Varreduras[k.Anterior]
			}
			var links []banco.Compartilhado
			if k.TemLinks {
				links = r.Links
			}
			sis := sistemaB(k.Sistema)
			texto(t, "relatório "+nome, semTopoRelatorio(TelaRelatorio(c, v, quem, OpRelatorio{Anterior: anterior, Sistema: sis, Links: links})), semTopoRelatorio(k.Relatorio))
			texto(t, "impressão "+nome, TelaImpressao(c, v, quem, OpImpressao{Anterior: anterior, Sistema: sis}), k.Impressao)
			texto(t, "conformidade "+nome, TelaConformidade(c, v, quem, OpConformidade{Sistema: sis}), k.Conformidade)
			D.Preferencias.Chamados, D.Preferencias.Empresa = chamados, emp
		}
		for _, x := range r.Compartilhados {
			emp := D.Preferencias.Empresa
			if x.SemEmpresa {
				D.Preferencias.Empresa = ""
			}
			var link *banco.Compartilhado
			for i := range r.Links {
				if r.Links[i].ID == x.Link {
					link = &r.Links[i]
				}
			}
			texto(t, "link compartilhado "+x.Link+" "+x.V, TelaImpressao(nil, D.Varreduras[x.V], "", OpImpressao{Compartilhado: link}), x.HTML)
			D.Preferencias.Empresa = emp
		}
		ids := func(l []Grupo) []string {
			r := []string{}
			for _, g := range l {
				r = append(r, g.ID)
			}
			return r
		}
		for _, x := range r.Mapas {
			m := MapaConformidade(D.Varreduras[x["v"].(string)])
			var owasp, pci []map[string]any
			for _, o := range m.Owasp {
				owasp = append(owasp, map[string]any{"k": o.K, "situacao": o.Situacao, "fal": ids(o.Fal)})
			}
			for _, p := range m.PCI {
				pci = append(pci, map[string]any{"k": p.K, "fal": ids(p.Fal)})
			}
			igual(t, "mapa "+x["v"].(string), map[string]any{"v": x["v"], "owasp": owasp, "pci": pci, "dados": ids(m.Dados), "semClasse": ids(m.SemClasse)}, x)
		}
	})
}

// Varredura rodando: o relatório mostra a tela de andamento.
func TestRelatorioRodando(t *testing.T) {
	c := &Ctx{U: &banco.Usuario{Nome: "Ana", Papel: "admin"}, CSRF: "tok", Agora: agora}
	v := &banco.Varredura{ID: "x", Situacao: "rodando", Inicio: "2026-12-09T14:00:00.000Z", Fase: "Abrindo páginas", Alvo: "https://x"}
	if TelaRelatorio(c, v, "q", OpRelatorio{}) != TelaAndamento(*c, v, "q") {
		t.Error("rodando: devia mostrar o andamento")
	}
}

func TestAjudantesB(t *testing.T) {
	for n, s := range map[int]string{0: "0", 999: "999", 1240: "1.240", 1234567: "1.234.567"} {
		if g := bMilhar(n); g != s {
			t.Errorf("bMilhar(%d) = %s", n, g)
		}
	}
	for x, s := range map[float64]string{0: "0.0", 0.25: "0.3", 0.05: "0.1", 31.25: "31.3", 1.45: "1.4", 994: "994.0", 333.3333333: "333.3", 2.5: "2.5"} {
		if g := bToFixed1(x); g != s {
			t.Errorf("toFixed(%v) = %s, esperado %s", x, g, s)
		}
	}
	if g := bEncodeURI("a b/ç~*'()!-_.?&="); g != "a%20b%2F%C3%A7~*'()!-_.%3F%26%3D" {
		t.Error("encodeURIComponent:", g)
	}
}

// Sonda 2.1: o nível de certeza aparece em cada falha e a linha "Testes de ataque" nos dados da varredura.
func TestRelatorioCerteza(t *testing.T) {
	comDadosB(t, func(r *referenciaB) {
		var v *banco.Varredura
		for _, x := range D.Varreduras {
			if x.Situacao == "concluída" && len(x.Achados) > 1 && x.SistemaID != "" {
				v = x
				break
			}
		}
		if v == nil {
			t.Fatal("sem varredura de exemplo")
		}
		copia := *v
		copia.Achados = append([]banco.Achado{}, v.Achados...)
		copia.Achados[0].Certeza = "indicio"
		copia.Precisao = &banco.Precisao{Enviados: 120, Bloqueados: 3, Descartados: 2, Firewall: "Cloudflare"}
		c := &Ctx{U: usuarioB(r.Casos[0].U), CSRF: "tok", Agora: agora}
		html := TelaRelatorio(c, &copia, "Ana", OpRelatorio{})
		for _, x := range []string{`selo-certeza selo--contorno" title="A resposta mudou`, `>Indício</span>`, "<dt>Testes de ataque</dt><dd>120 enviados · <strong>3 barrados</strong> (Cloudflare) · 2 alarmes descartados na confirmação</dd>",
			"O selo ao lado do título diz a certeza"} {
			if !strings.Contains(html, x) {
				t.Errorf("relatório sem %q", x)
			}
		}
		// Relatório anterior à 2.1: sem selo nem legenda.
		if html := TelaRelatorio(c, v, "Ana", OpRelatorio{}); strings.Contains(html, "selo-certeza") || strings.Contains(html, "Testes de ataque") {
			t.Error("relatório antigo não ganha selo de certeza")
		}
	})
}

// semTopoRelatorio: o relatório sem o topo redesenhado na Sonda 2.5 (cabeçalho, régua de gravidade e filtros).
// O resto (cada falha, tratamento, retestes, CVEs, lateral) continua comparado com a versão em JavaScript.
var reTopoRelatorio = []*regexp.Regexp{
	regexp.MustCompile(`(?s)<header class="relatorio-cabecalho">.*?</header>`),
	regexp.MustCompile(`(?s)<section class="regua mb-6".*?</section>`),
	regexp.MustCompile(`(?s)<nav class="filtros-falhas.*?</nav>`),
}

func semTopoRelatorio(h string) string {
	for _, re := range reTopoRelatorio {
		h = re.ReplaceAllString(h, "")
	}
	return h
}

// Topo do relatório (Sonda 2.5): linha de resumo, menu Baixar, detalhes técnicos, aviso de firewall e filtros.
func TestRelatorioTopoEFiltros(t *testing.T) {
	comDadosB(t, func(r *referenciaB) {
		var v *banco.Varredura
		for _, x := range D.Varreduras {
			if x.Situacao == "concluída" && len(x.Achados) > 3 && x.SistemaID != "" {
				v = x
				break
			}
		}
		if v == nil {
			t.Fatal("sem varredura de exemplo")
		}
		copia := *v
		copia.Achados = append([]banco.Achado{}, v.Achados...)
		for i := range copia.Achados {
			copia.Achados[i].Certeza = []string{"confirmada", "indicio"}[i%2]
		}
		copia.Precisao = &banco.Precisao{Enviados: 120, Bloqueados: 3, Firewall: "Cloudflare"}
		c := &Ctx{U: usuarioB(r.Casos[0].U), CSRF: "tok", Agora: agora}
		todas := Agrupar(abertos(&copia))
		h := TelaRelatorio(c, &copia, "Ana", OpRelatorio{})
		for _, x := range []string{`<p class="relatorio-resumo">Concluída em `, "por Ana", `<details class="detalhes-varredura">`, "<dt>Parâmetros testados</dt>",
			`href="/falhas.csv?varredura=` + copia.ID + `" download>`, `Dados completos (JSON)`, "O firewall (Cloudflare) barrou 3 testes de ataque.",
			`<nav class="filtros-falhas`, `href="/varreduras/` + copia.ID + `?certeza=confirmada#t-falhas"`, `grupo-desconsideradas`} {
			if !strings.Contains(h, x) && !(x == `grupo-desconsideradas` && len(Agrupar(copia.Achados)) == len(todas)) {
				t.Errorf("relatório sem %q", x)
			}
		}
		if strings.Contains(h, "Mostrando ") {
			t.Error("sem filtro não mostra o resumo do filtro")
		}
		// Filtro por gravidade: só as falhas dela, régua marcada, resumo com limpar, sem desconsideradas.
		sev := todas[0].Info.Sev
		n := 0
		for _, g := range todas {
			if g.Info.Sev == sev {
				n++
			}
		}
		hf := TelaRelatorio(c, &copia, "Ana", OpRelatorio{Filtro: FiltroRelatorio{Gravidade: sev}})
		if strings.Count(hf, `<details class="falha`) != n {
			t.Errorf("filtro por gravidade: %d falhas, esperava %d", strings.Count(hf, `<details class="falha`), n)
		}
		for _, x := range []string{"Mostrando " + strconv.Itoa(n) + " de ", "Limpar filtro", `regua-item--ativo" aria-current="true"`, `filtro-chip filtro-chip--ativo`} {
			if !strings.Contains(hf, x) {
				t.Errorf("filtro sem %q", x)
			}
		}
		if strings.Contains(hf, "grupo-desconsideradas") {
			t.Error("filtro não mostra desconsideradas")
		}
		// Filtro sem resultado: mensagem e caminho de volta.
		hv := TelaRelatorio(c, &copia, "Ana", OpRelatorio{Filtro: FiltroRelatorio{Novas: true}})
		if !strings.Contains(hv, "Nenhuma falha com este filtro.") {
			t.Error("filtro vazio sem mensagem")
		}
		// Sem bloqueio, sem aviso de firewall.
		copia.Precisao = &banco.Precisao{Enviados: 120}
		if strings.Contains(TelaRelatorio(c, &copia, "Ana", OpRelatorio{}), "barrou") {
			t.Error("aviso de firewall sem bloqueio")
		}
	})
}
