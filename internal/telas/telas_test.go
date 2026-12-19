package telas

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Referência gerada pela versão em JavaScript (ferramentas/gerar-referencia-telas.mjs): a versão em Go
// precisa gerar exatamente o mesmo, com os mesmos dados (testdata/dados) e o mesmo "agora".

type referencia map[string]json.RawMessage

var (
	ref   referencia
	agora time.Time
)

func TestMain(m *testing.M) {
	b, err := os.ReadFile("testdata/referencia.json")
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(b, &ref); err != nil {
		panic(err)
	}
	dir, err := os.MkdirTemp("", "sonda-telas-")
	if err != nil {
		panic(err)
	}
	copiar("testdata/dados", dir)
	if D, err = banco.Abrir(dir); err != nil {
		panic(err)
	}
	// Como no gerador: a varredura "rodando" vira "interrompida" ao carregar e volta a rodar.
	D.Varreduras["v1h"].Situacao, D.Varreduras["v1h"].Fase = "rodando", "Testando parâmetros (14 de 52)"
	var x struct {
		Agora, Commit string
		Notas         []NotaVersao
	}
	json.Unmarshal(b, &x)
	agora, _ = time.Parse(time.RFC3339, x.Agora)
	Versao.Commit, Versao.Numero, Versao.Data = x.Commit, "1.45.0", "2026-12-01T01:30:00Z"
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Notas = x.Notas })
	cod := m.Run()
	os.RemoveAll(dir)
	os.Exit(cod)
}

func copiar(de, para string) {
	filepath.WalkDir(de, func(p string, e os.DirEntry, err error) error {
		rel, _ := filepath.Rel(de, p)
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(para, rel), 0o755)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(filepath.Join(para, rel), b, 0o600)
	})
}

// js: um valor da referência, lido em v.
func js(t *testing.T, chave string, v any) {
	t.Helper()
	if err := json.Unmarshal(ref[chave], v); err != nil {
		t.Fatalf("%s: %v", chave, err)
	}
}

// igual compara pelo JSON (a ordem das chaves não importa).
func igual(t *testing.T, nome string, goV, jsV any) {
	t.Helper()
	norm := func(v any) any {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var x any
		json.Unmarshal(b, &x)
		return x
	}
	if a, b := norm(goV), norm(jsV); !reflect.DeepEqual(a, b) {
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		t.Errorf("%s difere\n Go: %s\n JS: %s", nome, ja, jb)
	}
}

// texto compara HTML e mostra onde começa a diferença.
func texto(t *testing.T, nome, goV, jsV string) {
	t.Helper()
	goV = strings.ReplaceAll(goV, navIA, "")                                                 // item de menu novo da Sonda 2.2 (a versão JS não tem a IA)
	goV = strings.ReplaceAll(goV, `<option value="ia">Inteligência artificial</option>`, "") // filtro da auditoria
	if goV == jsV {
		return
	}
	i := 0
	for i < len(goV) && i < len(jsV) && goV[i] == jsV[i] {
		i++
	}
	ini := max(0, i-80)
	t.Errorf("%s difere na posição %d\n Go: …%s\n JS: …%s", nome, i, goV[ini:min(len(goV), i+80)], jsV[ini:min(len(jsV), i+80)])
}

// navIA: o item "Inteligência artificial" do menu de administração.
var navIA = `<li><a class="nav-item" href="/ia">` + ic("ia") + `<span>Inteligência artificial</span></a></li>`

func TestEsc(t *testing.T) {
	var l [][2]string
	js(t, "esc", &l)
	for _, x := range l {
		texto(t, "esc "+x[0], Esc(x[0]), x[1])
	}
}

func TestDatas(t *testing.T) {
	var l []map[string]string
	js(t, "datas", &l)
	for _, x := range l {
		iso := x["iso"]
		texto(t, "dataCompleta "+iso, dataCompleta(iso), x["dataCompleta"])
		texto(t, "diaMes "+iso, diaMes(iso), x["diaMes"])
		texto(t, "hora "+iso, hora(iso), x["hora"])
		texto(t, "diaHora "+iso, diaHora(iso), x["diaHora"])
		texto(t, "relativa "+iso, relativa(iso, agora), x["relativa"])
		texto(t, "quando "+iso, quando(agora, iso), x["quando"])
		texto(t, "quandoExtra "+iso, quando(agora, iso, " data--x"), x["quandoExtra"])
		texto(t, "paraCampoData "+iso, paraCampoData(iso), x["paraCampoData"])
		texto(t, "dataCurta "+iso, dataCurta(iso), x["dataCurta"])
	}
	var v map[string]string
	js(t, "vazias", &v)
	texto(t, "dataCompleta vazia", dataCompleta(""), v["dataCompleta"])
	texto(t, "quando vazio", quando(agora, ""), v["quando"])
	texto(t, "paraCampoData vazio", paraCampoData(""), v["paraCampoData"])
	var d [][3]string
	js(t, "duracao", &d)
	for _, x := range d {
		texto(t, "duracao "+x[0]+" "+x[1], duracao(x[0], x[1]), x[2])
	}
	if s := isoJS(time.Date(2026, 1, 2, 3, 4, 5, 6e6, time.UTC)); s != "2026-01-02T03:04:05.006Z" {
		t.Error("isoJS:", s)
	}
}

func TestPecas(t *testing.T) {
	var p map[string]json.RawMessage
	js(t, "pecas", &p)
	s := func(k string) string {
		var x string
		if err := json.Unmarshal(p[k], &x); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		return x
	}
	ls := func(k string, v any) {
		if err := json.Unmarshal(p[k], v); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
	c := &Ctx{CSRF: "tok123", Aviso: "Salvo <ok>", Erro: `Deu "erro"`}
	texto(t, "campoCsrf", campoCsrf(c), s("campoCsrf"))
	texto(t, "formBotao", formBotao(c, "/x", "Ir"), s("formBotao"))
	texto(t, "formBotaoClasse", formBotao(c, "/x", "Ir", "botao"), s("formBotaoClasse"))
	texto(t, "confirmar", confirmar(c, "/apagar", "Apagar", "Tem certeza?", "Sim"), s("confirmar"))
	texto(t, "confirmarTudo", confirmar(c, "/apagar", "Apagar", "Tem certeza?", "Sim", "cl", `Apagar "x"`), s("confirmarTudo"))
	sevs := []string{"crítica", "alta", "média", "baixa", "info"}
	var niveis, gravs []string
	ls("nivel", &niveis)
	ls("gravidade", &gravs)
	for i, sev := range sevs {
		texto(t, "nivel "+sev, nivel(sev), niveis[i])
		texto(t, "gravidade "+sev, gravidade(sev), gravs[i])
	}
	var alertas []string
	ls("alerta", &alertas)
	for i, tipo := range []string{"erro", "sucesso", "aviso", "info"} {
		texto(t, "alerta "+tipo, alerta(tipo, "<b>oi</b>"), alertas[i])
	}
	texto(t, "alertaExtra", alerta("info", "x", "<a>y</a>"), s("alertaExtra"))
	texto(t, "avisos", avisos(c), s("avisos"))
	texto(t, "avisosVazio", avisos(&Ctx{}), s("avisosVazio"))
	texto(t, "campo", campo("c1", "Nome", `<input class="entrada" name="n">`), s("campo"))
	texto(t, "campoDica", campo("c2", "Nome", `<input class="entrada" name="n"><input name="m">`, opCampo{Dica: "Dica <b>", Opc: true}), s("campoDica"))
	texto(t, "campoTexto", campo("c3", "Obs", `<textarea name="o"></textarea>`, opCampo{Opc: true}), s("campoTexto"))
	texto(t, "cabecalho", cabecalho("Título"), s("cabecalho"))
	texto(t, "cabecalhoTudo", cabecalho("Título", opCabecalho{Sub: "Sub", Sobre: "Sobre", Acoes: "<a>x</a>"}), s("cabecalhoTudo"))
	texto(t, "migalha", migalha("/s", "Sistemas", "Loja"), s("migalha"))
	var pares [][2]string
	ls("iniciais", &pares)
	for _, x := range pares {
		texto(t, "iniciais "+x[0], iniciais(x[0]), x[1])
	}
	texto(t, "cabecaHtml", cabecaHTML("Tela <1>", ""), s("cabecaHtml"))
	texto(t, "cabecaHtmlRefresh", cabecaHTML("Tela", "0;url=/a&b"), s("cabecaHtmlRefresh"))
	var ics [][3]string
	ls("icones", &ics)
	for _, x := range ics {
		texto(t, "ic "+x[0], ic(x[0]), x[1])
		texto(t, "ic extra "+x[0], ic(x[0], "icone--14"), x[2])
	}
	var w [][2]any
	ls("w5", &w)
	for _, x := range w {
		texto(t, "w5", w5(x[0].(float64)), x[1].(string))
	}
	ls("semProtocolo", &pares)
	for _, x := range pares {
		texto(t, "semProtocolo "+x[0], semProtocolo(x[0]), x[1])
	}
	ls("ancora", &pares)
	for _, x := range pares {
		texto(t, "ancora "+x[0], ancora(x[0]), x[1])
	}
	var fases [][2]json.RawMessage
	ls("lerFase", &fases)
	for _, x := range fases {
		var f string
		var j struct {
			Nome, Detalhe string
			Feito, Total  *int
		}
		json.Unmarshal(x[0], &f)
		json.Unmarshal(x[1], &j)
		g := lerFase(f)
		para := func(p *int) int {
			if p == nil {
				return -1
			}
			return *p
		}
		if g.Nome != j.Nome || g.Detalhe != j.Detalhe || g.Feito != para(j.Feito) || g.Total != para(j.Total) {
			t.Errorf("lerFase %q: Go %+v, JS %+v", f, g, j)
		}
	}
	var locais [][2]json.RawMessage
	ls("lerLocal", &locais)
	for _, x := range locais {
		var u string
		var j localAchado
		json.Unmarshal(x[0], &u)
		json.Unmarshal(x[1], &j)
		if g := lerLocal(u); g != j {
			t.Errorf("lerLocal %q: Go %+v, JS %+v", u, g, j)
		}
	}
	var selos []string
	ls("selo", &selos)
	for i, g := range []string{selo("rodando"), selo("concluída"), selo("cancelada", "Parou"), selo("falhou", "Falhou", " situacao--x"), selo("interrompida")} {
		texto(t, "selo", g, selos[i])
	}
	var prazos [][2]any
	ls("textoPrazo", &prazos)
	for _, x := range prazos {
		texto(t, "textoPrazo", textoPrazo(&Prazo{Dias: int(x[0].(float64))}), x[1].(string))
	}
	var conts [][4]json.RawMessage
	ls("resumoContagem", &conts)
	for _, x := range conts {
		var n map[string]int
		var a, b, c string
		json.Unmarshal(x[0], &n)
		json.Unmarshal(x[1], &a)
		json.Unmarshal(x[2], &b)
		json.Unmarshal(x[3], &c)
		texto(t, "resumoContagem", resumoContagem(n), a)
		texto(t, "celulasContagem", celulasContagem(n), b)
		texto(t, "celulasContagem vazio", celulasContagem(n, true), c)
	}
	texto(t, "thContagem", thContagem, s("thContagem"))
	texto(t, "seloLogado", seloLogado, s("seloLogado"))
	texto(t, "marcaAcesso", marcaAcesso, s("marcaAcesso"))
	var estados []string
	ls("seloEstado", &estados)
	for i, e := range []string{"em_correcao", "risco_aceito", "falso_positivo"} {
		texto(t, "seloEstado "+e, seloEstado(&banco.Tratamento{Estado: e}), estados[i])
	}
	var notas []string
	ls("seloNota", &notas)
	for i, g := range []string{SeloNota(&Nota{Letra: "E", Motivo: "Pior <x>"}), SeloNota(&Nota{Letra: "A", Motivo: "ok"}, true), SeloNota(nil)} {
		texto(t, "seloNota", g, notas[i])
	}
	var pl []string
	ls("plural", &pl)
	for i, g := range []string{plural(1, "dia", "dias"), plural(0, "dia", "dias"), plural(2, "dia", "dias")} {
		texto(t, "plural", g, pl[i])
	}
	ls("curto", &pl)
	texto(t, "curto", curto(Versao.Commit), pl[0])
	texto(t, "curto vazio", curto(""), pl[1])
	texto(t, "acesso", acesso("Entrar", "<p>corpo</p>", ""), s("acesso"))
	texto(t, "acessoRefresh", Acesso("Entrar", "<p>corpo</p>", "4"), s("acessoRefresh"))
}

func TestSituacoes(t *testing.T) {
	var l []struct {
		ID, Detalhe, ComSituacao string
		LoginOk                  bool
	}
	js(t, "situacoes", &l)
	for _, x := range l {
		v := D.Varreduras[x.ID]
		texto(t, "detalheSituacao "+x.ID, detalheSituacao(v), x.Detalhe)
		texto(t, "comSituacao "+x.ID, comSituacao(v), x.ComSituacao)
		if loginOk(v) != x.LoginOk {
			t.Errorf("loginOk %s", x.ID)
		}
	}
}

func TestFalhas(t *testing.T) {
	var l []map[string]json.RawMessage
	js(t, "falhas", &l)
	for _, x := range l {
		var id string
		json.Unmarshal(x["id"], &id)
		v := D.Varreduras[id]
		var grupos []map[string]any
		for _, g := range Agrupar(v.Achados) {
			urls := []string{}
			for _, i := range g.Itens {
				urls = append(urls, i.URL)
			}
			grupos = append(grupos, map[string]any{"id": g.ID, "sev": g.Info.Sev, "titulo": g.Info.Titulo, "itens": urls})
		}
		if grupos == nil {
			grupos = []map[string]any{}
		}
		igual(t, "agrupar "+id, grupos, x["agrupar"])
		igual(t, "contagem "+id, contagem(abertos(v)), x["contagem"])
		igual(t, "notaDe "+id, NotaDe(v, agora), x["nota"])
		igual(t, "foraDoPrazo "+id, foraDoPrazo(v, agora), x["foraDoPrazo"])
		novas := []map[string]any{}
		for _, n := range NovasDaVarredura(v) {
			novas = append(novas, map[string]any{"sev": n.Sev, "titulo": n.Titulo, "paginas": n.Paginas, "id": n.ID})
		}
		igual(t, "novasDaVarredura "+id, novas, x["novas"])
		alta := []string{}
		for _, n := range NovasDaVarredura(v, "alta") {
			alta = append(alta, n.ID)
		}
		igual(t, "novasDaVarredura alta "+id, alta, x["novasAlta"])
		igual(t, "sumiramNaVarredura "+id, SumiramNaVarredura(v), x["sumiram"])
		prazos := []any{}
		for _, g := range Agrupar(abertos(v)) {
			p := prazoDe(g.Info.Sev, abertaDesde(historicoAte(v), v, g.ID), agora)
			if p == nil {
				prazos = append(prazos, []any{g.ID, nil, nil})
			} else {
				prazos = append(prazos, []any{g.ID, p, textoPrazo(p)})
			}
		}
		igual(t, "prazos "+id, prazos, x["prazos"])
	}
	if NotaDe(nil, agora) != nil || string(ref["notaNula"]) != "null" {
		t.Error("notaDe(null)")
	}
}

func TestAgenda(t *testing.T) {
	var l []struct {
		Agenda    banco.Agenda
		Descricao string
		Proximas  [][2]string
	}
	js(t, "agenda", &l)
	for _, x := range l {
		texto(t, "descricaoAgenda", DescricaoAgenda(&x.Agenda), x.Descricao)
		for _, p := range x.Proximas {
			d, _ := time.Parse(time.RFC3339, p[0])
			texto(t, "proximaExecucao "+x.Descricao+" depois de "+p[0], isoJS(ProximaExecucao(&x.Agenda, d)), p[1])
		}
	}
	var ss []struct {
		ID            string
		Proxima       *string
		TextoBloqueio *string
		FimManutencao *string
		Momentos      []struct {
			M                             string
			Bloqueado, Manutencao, Futura bool
			Impedimento                   string
		}
	}
	js(t, "sistemas", &ss)
	for _, x := range ss {
		s := D.Sistema(x.ID)
		var prox *string
		if p := ProximaDoSistema(s); p != nil {
			v := isoJS(*p)
			prox = &v
		}
		igual(t, "proximaDoSistema "+x.ID, prox, x.Proxima)
		if s.Bloqueio != nil {
			texto(t, "textoBloqueio", TextoBloqueio(s.Bloqueio), *x.TextoBloqueio)
		}
		if s.Manutencao != nil {
			texto(t, "fimManutencao", FimManutencao(s.Manutencao), *x.FimManutencao)
		}
		for _, m := range x.Momentos {
			d, _ := time.Parse(time.RFC3339, m.M)
			if BloqueadoEm(s, d) != m.Bloqueado || EmManutencao(s, d) != m.Manutencao || ManutencaoFutura(s, d) != m.Futura {
				t.Errorf("%s em %s: bloqueado/manutenção/futura diferem", x.ID, m.M)
			}
			texto(t, "impedimento "+x.ID+" "+m.M, Impedimento(s, d), m.Impedimento)
		}
	}
	igual(t, "atrasadasPorSistema", AtrasadasPorSistema(D.Sistemas, agora), ref["atrasadas"])
}

func lista() []*banco.Varredura { return todas() }

func projPonto(p Ponto) map[string]any {
	return map[string]any{"v": p.V.ID, "n": p.N, "corrigidas": p.Corrigidas, "novas": p.Novas, "atrasadas": p.Atrasadas}
}

func projResumo(r Resumo) map[string]any {
	itens := []any{}
	for _, x := range r.Itens {
		if x.SemDados {
			itens = append(itens, map[string]any{"s": x.S.ID, "semDados": true})
			continue
		}
		itens = append(itens, map[string]any{"s": x.S.ID, "ult": x.Ult.ID, "n": x.N, "nBase": x.NBase, "varreduras": x.Varreduras, "novas": x.Novas,
			"corrigidas": x.Corrigidas, "t": x.T, "atrasadas": x.Atrasadas, "diasSemTeste": x.DiasSemTeste})
	}
	com := []string{}
	for _, x := range r.Com {
		com = append(com, x.S.ID)
	}
	resp := []any{}
	for _, g := range r.Responsaveis {
		resp = append(resp, map[string]any{"nome": g.Nome, "sistemas": g.Sistemas, "corrigidas": g.Corrigidas, "atrasadas": g.Atrasadas, "t": g.T})
	}
	return map[string]any{"dias": r.Dias, "inicio": r.Inicio, "itens": itens, "com": com, "n": r.N, "nBase": r.NBase, "varreduras": r.Varreduras,
		"novas": r.Novas, "corrigidas": r.Corrigidas, "tempoMedio": r.TempoMedio, "t": r.T, "responsaveis": resp, "atrasadas": r.Atrasadas, "pontos": r.Pontos}
}

func TestExecutivo(t *testing.T) {
	var ev []struct {
		ID     string
		Pontos json.RawMessage
	}
	js(t, "evolucao", &ev)
	for _, x := range ev {
		p := []any{}
		for _, pt := range EvolucaoDoSistema(x.ID, lista()) {
			p = append(p, projPonto(pt))
		}
		igual(t, "evolucaoDoSistema "+x.ID, p, x.Pontos)
	}
	var ex []struct {
		Dias   int
		ID     string
		Resumo json.RawMessage
		Texto  TextoResumo
	}
	js(t, "executivo", &ex)
	for _, x := range ex {
		r := ResumoExecutivo(D.Sistemas, lista(), x.Dias, agora)
		igual(t, "resumoExecutivo", projResumo(r), x.Resumo)
		igual(t, "textoExecutivo", TextoExecutivo(r), x.Texto)
	}
	js(t, "executivoSistema", &ex)
	for _, x := range ex {
		s := D.Sistema(x.ID)
		r := ResumoExecutivo([]*banco.Sistema{s}, lista(), 30, agora)
		igual(t, "resumoExecutivo "+x.ID, projResumo(r), x.Resumo)
		igual(t, "textoExecutivo "+x.ID, TextoExecutivo(r, s.Nome), x.Texto)
	}
}

func TestLayout(t *testing.T) {
	var l []struct {
		U, Ativo, Caminho, AlertaCertificado, HTML string
		Refresh                                    any
	}
	js(t, "layout", &l)
	MudarAtualizacao(func(e *EstadoAtualizacao) {
		e.Ultimo = &CommitGitHub{Sha: "novo1234", Numero: "1.46.0", Mensagem: "Versão <nova> & melhor"}
	})
	for _, x := range l {
		c := &Ctx{U: D.Usuario(x.U), CSRF: "tok", Caminho: x.Caminho, AlertaCertificado: x.AlertaCertificado}
		refresh := ""
		switch r := x.Refresh.(type) {
		case float64:
			refresh = strconv.Itoa(int(r))
		case string:
			refresh = r
		}
		texto(t, "layout "+x.U+" "+x.Ativo, Layout("Tela <x>", "<p>Corpo</p>", c, x.Ativo, refresh), x.HTML)
	}
	var h string
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = &CommitGitHub{Sha: "novo1234", Mensagem: "Sem número"} })
	js(t, "layoutSemNumero", &h)
	texto(t, "layout sem número", Layout("T", "c", &Ctx{U: D.Usuario("u-admin"), CSRF: "tok"}, "visao", ""), h)
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = &CommitGitHub{Sha: Versao.Commit, Mensagem: "A mesma"} })
	js(t, "layoutSemNovidade", &h)
	texto(t, "layout sem novidade", Layout("T", "c", &Ctx{U: D.Usuario("u-admin"), CSRF: "tok"}, "visao", ""), h)
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = nil })
}
