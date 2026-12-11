package telas

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/icekinggs/sonda/internal/banco"
)

// Referência das telas de avisos, chamados, descoberta, integrações, atualizações, erros e endereço,
// gerada por ferramentas/gerar-referencia-telas-d.mjs com os mesmos dados de testdata/dados.

var (
	refDUma sync.Once
	refD    map[string]json.RawMessage
)

func jsD(t *testing.T, chave string, v any) {
	t.Helper()
	refDUma.Do(func() {
		b, err := os.ReadFile("testdata/referencia-d.json")
		if err == nil {
			err = json.Unmarshal(b, &refD)
		}
		if err != nil {
			panic(err)
		}
	})
	if err := json.Unmarshal(refD[chave], v); err != nil {
		t.Fatalf("%s: %v", chave, err)
	}
}

// casoD: o que todo caso tem em comum (o contexto da tela e o HTML esperado).
type casoD struct {
	U     *string           `json:"u"` // nil = u-admin; "" = sem usuário
	Form  map[string]string `json:"form"`
	Aviso string            `json:"aviso"`
	Erro  string            `json:"erro"`
	HTML  string            `json:"html"`
}

func (k casoD) ctx() Ctx {
	c := Ctx{CSRF: "tok", Form: k.Form, Aviso: k.Aviso, Erro: k.Erro, Agora: agora}
	switch {
	case k.U == nil:
		c.U = D.Usuario("u-admin")
	case *k.U != "":
		c.U = D.Usuario(*k.U)
	}
	return c
}

func TestAvisosD(t *testing.T) {
	var l []struct {
		casoD
		Av           *banco.Avisos `json:"av"`
		Sugestao     string        `json:"sugestao"`
		Responsaveis int           `json:"responsaveis"`
	}
	jsD(t, "avisos", &l)
	for i, k := range l {
		texto(t, "avisos "+itoa(i), TelaAvisos(k.ctx(), OpcoesAvisos{Av: k.Av, Sugestao: k.Sugestao, Responsaveis: k.Responsaveis}), k.HTML)
	}
}

func TestChamadosD(t *testing.T) {
	var l []struct {
		casoD
		Ch *banco.ConfigChamados `json:"ch"`
	}
	jsD(t, "chamados", &l)
	for i, k := range l {
		texto(t, "chamados "+itoa(i), TelaChamados(k.ctx(), k.Ch), k.HTML)
	}
}

func TestDescobertaD(t *testing.T) {
	var l []struct {
		casoD
		D           *banco.Descoberta  `json:"d"`
		Rodando     *DescobertaRodando `json:"rodando"`
		Sugerido    string             `json:"sugerido"`
		Cadastrados []string           `json:"cadastrados"`
	}
	jsD(t, "descoberta", &l)
	for i, k := range l {
		o := OpcoesDescoberta{D: k.D, Rodando: k.Rodando, Sugerido: k.Sugerido, Cadastrado: func(n string) bool { return slices.Contains(k.Cadastrados, n) }}
		texto(t, "descoberta "+itoa(i), TelaDescoberta(k.ctx(), o), k.HTML)
	}
}

func varreduraD(t *testing.T, id string) *banco.Varredura {
	if v := D.Varreduras[id]; v != nil {
		return v
	}
	var extras []*banco.Varredura
	jsD(t, "extras", &extras)
	for _, v := range extras {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("varredura %s não existe", id)
	return nil
}

func TestApiSarifD(t *testing.T) {
	var api []struct{ ID, FalharEm, Base, JSON string }
	jsD(t, "api", &api)
	for _, k := range api {
		b, err := JSONComoJS(ResultadoApi(varreduraD(t, k.ID), k.FalharEm, k.Base, agora))
		if err != nil {
			t.Fatal(err)
		}
		texto(t, "api "+k.ID+" "+k.FalharEm, string(b), k.JSON)
	}
	var sarif []struct{ ID, JSON string }
	jsD(t, "sarif", &sarif)
	for _, k := range sarif {
		b, err := JSONComoJS(SarifDe(varreduraD(t, k.ID), "https://sonda.x"))
		if err != nil {
			t.Fatal(err)
		}
		texto(t, "sarif "+k.ID, string(b), k.JSON)
	}
	var s string
	jsD(t, "sarifSemNumero", &s)
	numero := Versao.Numero
	Versao.Numero = ""
	b, _ := JSONComoJS(SarifDe(varreduraD(t, "vx2"), ""))
	Versao.Numero = numero
	texto(t, "sarif sem número", string(b), s)
}

func TestIntegracoesD(t *testing.T) {
	var l []struct {
		casoD
		Tokens []banco.Integracao `json:"tokens"`
		Base   string             `json:"base"`
		Novo   *ChaveNova         `json:"novo"`
	}
	jsD(t, "integracoes", &l)
	for i, k := range l {
		texto(t, "integracoes "+itoa(i), TelaIntegracoes(k.ctx(), OpcoesIntegracoes{Tokens: k.Tokens, Sistemas: D.Sistemas, Novo: k.Novo, Base: k.Base}), k.HTML)
	}
}

func TestErrosD(t *testing.T) {
	var l []struct {
		U             string
		Codigo        int
		Titulo, Texto string
		HTML          string
	}
	jsD(t, "erros", &l)
	notas := Atualizacao().Notas // no gerador, as notas da versão estão vazias aqui
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Notas = nil })
	defer MudarAtualizacao(func(e *EstadoAtualizacao) { e.Notas = notas })
	for _, k := range l {
		c := Ctx{Agora: agora}
		if k.U != "" {
			c.U, c.CSRF = D.Usuario(k.U), "tok"
		}
		texto(t, "erro "+k.U, TelaErro(c, k.Codigo, k.Titulo, k.Texto), k.HTML)
	}
}

func TestEnderecoD(t *testing.T) {
	var portas []int
	jsD(t, "portas", &portas)
	var l []struct {
		casoD
		SemD          bool            `json:"semD"`
		Conf          ConfDominio     `json:"conf"`
		Tarefa        TarefaDominio   `json:"tarefa"`
		Porta         int             `json:"porta"`
		HTTPS         bool            `json:"https"`
		IPs           []IPMaquina     `json:"ips"`
		Conferencia   *ConferenciaDNS `json:"conferencia"`
		Linux         bool            `json:"linux"`
		PortaFalhou   *PortaFalhou    `json:"portaFalhou"`
		SoCloudflare  bool            `json:"soCloudflare"`
		ViaCloudflare bool            `json:"viaCloudflare"`
	}
	jsD(t, "endereco", &l)
	for i, k := range l {
		o := OpcoesEndereco{Porta: k.Porta, HTTPS: k.HTTPS, IPs: k.IPs, Conferencia: k.Conferencia, Linux: k.Linux, PortaFalhou: k.PortaFalhou, SoCloudflare: k.SoCloudflare, ViaCloudflare: k.ViaCloudflare}
		if !k.SemD {
			o.D = &EstadoDominio{Conf: k.Conf, Tarefa: k.Tarefa, PortasProxyCloudflare: portas}
		}
		texto(t, "endereco "+itoa(i), TelaEndereco(k.ctx(), o), k.HTML)
	}
	var m []struct {
		Nova, Antiga int
		Destino      string
		HTML         string
	}
	jsD(t, "mudandoPorta", &m)
	for _, k := range m {
		texto(t, "mudando porta", TelaMudandoPorta(Ctx{}, OpcoesMudandoPorta{Nova: k.Nova, Antiga: k.Antiga, Destino: k.Destino}), k.HTML)
	}
}

func TestAtualizacoesD(t *testing.T) {
	var l []struct {
		casoD
		Estado         EstadoAtualizacao `json:"estado"`
		Notas          []NotaVersao      `json:"notas"`
		Cfg            ConfigAtualizacao `json:"cfg"`
		Rodando        int               `json:"rodando"`
		Inicializador  bool              `json:"inicializador"`
		Historico      []banco.Registro  `json:"historico"`
		Base           *EstadoBase       `json:"base"`
		BaseAutomatica bool              `json:"baseAutomatica"`
		SemVersao      bool              `json:"semVersao"`
	}
	jsD(t, "atualizacoes", &l)
	antes := Atualizacao()
	versao := Versao
	defer func() {
		MudarAtualizacao(func(e *EstadoAtualizacao) { *e = antes })
		Versao = versao
	}()
	for i, k := range l {
		e := k.Estado
		e.Notas = k.Notas
		MudarAtualizacao(func(x *EstadoAtualizacao) { *x = e })
		if k.SemVersao {
			Versao.Numero, Versao.Data = "", ""
		}
		html := TelaAtualizacoes(k.ctx(), OpcoesAtualizacoes{Estado: e, Config: k.Cfg, Rodando: k.Rodando, Inicializador: k.Inicializador, Historico: k.Historico,
			Usuarios: D.Usuarios, Base: k.Base, BaseAutomatica: k.BaseAutomatica})
		Versao = versao
		html = strings.Replace(html, linkVerFalhas(), "", 1) // a tela da base é nova na Sonda 2
		esperado := k.HTML
		if k.SemVersao { // o JavaScript guarda o rodapé ao carregar; o Go lê a versão na hora
			esperado = strings.Replace(esperado, "versão 1.45.0 ·", "versão  ·", 1)
		}
		texto(t, "atualizacoes "+itoa(i), html, esperado)
	}
	var at []string
	jsD(t, "atualizando", &at)
	texto(t, "atualizando", TelaAtualizando(Ctx{}, "fedcba9876543210"), at[0])
	texto(t, "atualizando sem sha", TelaAtualizando(Ctx{}, ""), at[1])
}
