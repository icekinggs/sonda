package telas

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Referência gerada pela versão em JavaScript (ferramentas/gerar-referencia-telas-a.mjs), com os dados de
// testdata/dados-a: telas de entrada, visão geral, evolução, relatório executivo, varreduras e andamento.

var (
	refAOnce sync.Once
	refA     map[string]json.RawMessage
	dadosA   *banco.Dados
	agoraA   time.Time
	nomesA   map[string]string
)

// usarDadosA troca D pelos dados de testdata/dados-a durante o teste.
func usarDadosA(t *testing.T) {
	t.Helper()
	refAOnce.Do(func() {
		b, err := os.ReadFile("testdata/referencia-a.json")
		if err != nil {
			panic(err)
		}
		if err := json.Unmarshal(b, &refA); err != nil {
			panic(err)
		}
		dir, err := os.MkdirTemp("", "sonda-telas-a-")
		if err != nil {
			panic(err)
		}
		copiar("testdata/dados-a", dir)
		if dadosA, err = banco.Abrir(dir); err != nil {
			panic(err)
		}
		dadosA.Varreduras["v1h"].Situacao, dadosA.Varreduras["v1h"].Fase = "rodando", "Testando parâmetros (14 de 52)"
		var x struct{ Agora string }
		json.Unmarshal(b, &x)
		agoraA, _ = time.Parse(time.RFC3339, x.Agora)
		json.Unmarshal(refA["nomes"], &nomesA)
	})
	antes := D
	D = dadosA
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo = nil })
	t.Cleanup(func() { D = antes })
}

func jsA(t *testing.T, chave string, v any) {
	t.Helper()
	if err := json.Unmarshal(refA[chave], v); err != nil {
		t.Fatalf("%s: %v", chave, err)
	}
}

// aCtxJS: o "c" de cada caso, como está na referência.
type aCtxJS struct {
	U, Aviso, Erro, Login, Empresa, Nome, ErroRestaurar string
	Codigos                                             []string
	Form                                                map[string]string
	Duas                                                json.RawMessage
}

func (k aCtxJS) ctx() Ctx {
	c := Ctx{CSRF: "tok", Aviso: k.Aviso, Erro: k.Erro, Login: k.Login, Empresa: k.Empresa, Nome: k.Nome, ErroRestaurar: k.ErroRestaurar, Codigos: k.Codigos, Form: k.Form, Agora: agoraA}
	if k.U != "" {
		u := *D.Usuario(k.U)
		if len(k.Duas) > 0 {
			var b *bool
			json.Unmarshal(k.Duas, &b)
			u.DuasEtapas = nil
			if b != nil {
				u.DuasEtapas = &banco.DuasEtapas{Ativo: *b}
			}
		}
		c.U = &u
	}
	return c
}

// listaA: todas as varreduras da mais recente para a mais antiga (o lista() do servidor).
func listaA() []*banco.Varredura {
	l := todas()
	sort.SliceStable(l, func(a, b int) bool { return l[a].Inicio > l[b].Inicio })
	return l
}

func varrA(ids []string) []*banco.Varredura {
	l := make([]*banco.Varredura, len(ids))
	for i, id := range ids {
		l[i] = D.Varreduras[id]
	}
	return l
}

func sisA(ids []string) []*banco.Sistema {
	l := make([]*banco.Sistema, len(ids))
	for i, id := range ids {
		l[i] = D.Sistema(id)
	}
	return l
}

// comSSO: liga a configuração de login pela conta da empresa durante f.
func comSSO(t *testing.T, nome string, f func(x ConfigSSO, ligado bool)) {
	var todos map[string]json.RawMessage
	jsA(t, "sso", &todos)
	var x ConfigSSO
	if nome != "" {
		if D.Preferencias.Resto == nil {
			D.Preferencias.Resto = banco.Resto{}
		}
		D.Preferencias.Resto["sso"] = todos[nome]
		json.Unmarshal(todos[nome], &x)
	}
	defer delete(D.Preferencias.Resto, "sso")
	f(x, x.Ativo && x.ClientID != "" && x.Segredo != "")
}

func TestDataHoraLonga(t *testing.T) {
	usarDadosA(t)
	var l [][2]string
	jsA(t, "dataHoraLonga", &l)
	for _, x := range l {
		d, _ := time.Parse(time.RFC3339, x[0])
		texto(t, "dataHoraLonga "+x[0], DataHoraLonga(d), x[1])
	}
}

func TestTelasEntrada(t *testing.T) {
	usarDadosA(t)
	var login []struct {
		Ctx       aCtxJS
		Sso, HTML string
	}
	jsA(t, "login", &login)
	for i, x := range login {
		comSSO(t, x.Sso, func(_ ConfigSSO, ligado bool) {
			texto(t, "telaLogin "+itoa(i), TelaLogin(x.Ctx.ctx(), ligado), x.HTML)
		})
	}
	var h string
	jsA(t, "entrando", &h)
	texto(t, "telaEntrando", TelaEntrando(), h)
	var ce []struct {
		Ctx       aCtxJS
		Sso, HTML string
	}
	jsA(t, "contaEmpresa", &ce)
	for i, x := range ce {
		comSSO(t, x.Sso, func(s ConfigSSO, _ bool) {
			texto(t, "telaContaEmpresa "+itoa(i), TelaContaEmpresa(x.Ctx.ctx(), s, "https://sonda.x/login/empresa/retorno?a=1&b=2"), x.HTML)
		})
	}
	var cod []struct {
		Ctx  aCtxJS
		HTML string
	}
	jsA(t, "codigo", &cod)
	for i, x := range cod {
		texto(t, "telaCodigo "+itoa(i), TelaCodigo(x.Ctx.ctx()), x.HTML)
	}
	var de []struct {
		Ctx  aCtxJS
		Op   OpDuasEtapas
		HTML string
	}
	jsA(t, "duasEtapas", &de)
	for i, x := range de {
		texto(t, "telaDuasEtapas "+itoa(i), TelaDuasEtapas(x.Ctx.ctx(), x.Op), x.HTML)
	}
	var ins []struct {
		Ctx           aCtxJS
		Arquivo, HTML string
	}
	jsA(t, "instalar", &ins)
	for i, x := range ins {
		texto(t, "telaInstalar "+itoa(i), TelaInstalar(x.Ctx.ctx(), x.Arquivo), x.HTML)
	}
	jsA(t, "conta", &cod)
	for i, x := range cod {
		texto(t, "telaConta "+itoa(i), TelaConta(x.Ctx.ctx()), x.HTML)
	}
}

func TestTelasVisao(t *testing.T) {
	usarDadosA(t)
	var vg []struct {
		Ctx             aCtxJS
		Sistemas, Lista []string
		HTML            string
	}
	jsA(t, "visao", &vg)
	for i, x := range vg {
		texto(t, "telaVisaoGeral "+itoa(i), TelaVisaoGeral(x.Ctx.ctx(), OpVisaoGeral{Sistemas: sisA(x.Sistemas), Lista: varrA(x.Lista), Nomes: nomesA}), x.HTML)
	}
	var ev []struct {
		Ctx   aCtxJS
		S     string
		Lista []string
		HTML  string
	}
	jsA(t, "evolucao", &ev)
	for i, x := range ev {
		texto(t, "telaEvolucao "+itoa(i)+" "+x.S, TelaEvolucao(x.Ctx.ctx(), D.Sistema(x.S), varrA(x.Lista)), x.HTML)
	}
	var ex []struct {
		Dias     int
		Sistemas []string
		Fora     []string // varreduras que ficam de fora da lista
		Empresa  *string
		HTML     string
	}
	jsA(t, "executivo", &ex)
	for i, x := range ex {
		antes := D.Preferencias.Empresa
		if x.Empresa != nil {
			D.Preferencias.Empresa = *x.Empresa
		}
		var l []*banco.Varredura
		for _, v := range listaA() {
			if !slices.Contains(x.Fora, v.ID) {
				l = append(l, v)
			}
		}
		c := aCtxJS{U: "u-admin"}.ctx()
		texto(t, "telaExecutivo "+itoa(i), TelaExecutivo(c, ResumoExecutivo(sisA(x.Sistemas), l, x.Dias, agoraA)), x.HTML)
		D.Preferencias.Empresa = antes
	}
}

func TestTelasVarreduras(t *testing.T) {
	usarDadosA(t)
	var vs []struct {
		Ctx             aCtxJS
		Sistemas, Lista []string
		Filtro          FiltroVarreduras
		Form            FormVarredura
		HTML            string
	}
	jsA(t, "varreduras", &vs)
	for i, x := range vs {
		texto(t, "telaVarreduras "+itoa(i), TelaVarreduras(x.Ctx.ctx(), OpVarreduras{Lista: varrA(x.Lista), Sistemas: sisA(x.Sistemas), Nomes: nomesA, Filtro: x.Filtro, Form: x.Form}), x.HTML)
	}
	var an []struct {
		Ctx  aCtxJS
		Muda map[string]json.RawMessage
		Quem string
		HTML string
	}
	jsA(t, "andamento", &an)
	for i, x := range an {
		b, _ := json.Marshal(D.Varreduras["v1h"])
		var m map[string]json.RawMessage
		json.Unmarshal(b, &m)
		for k, v := range x.Muda {
			m[k] = v
		}
		b, _ = json.Marshal(m)
		var v banco.Varredura
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		texto(t, "telaAndamento "+itoa(i), TelaAndamento(x.Ctx.ctx(), &v, x.Quem), x.HTML)
	}
}

func TestFixo(t *testing.T) {
	for _, c := range []struct {
		x    float64
		d    int
		quer string
	}{{0.25, 1, "0.3"}, {0.35, 1, "0.3"}, {1.45, 1, "1.4"}, {2.5, 0, "3"}, {-2.5, 0, "-3"}, {9.96, 1, "10.0"}, {196, 1, "196.0"}, {-0.04, 1, "-0.0"}, {113.4, 1, "113.4"}} {
		if g := aFixo(c.x, c.d); g != c.quer {
			t.Errorf("aFixo(%v, %d) = %s, quer %s", c.x, c.d, g, c.quer)
		}
	}
}
