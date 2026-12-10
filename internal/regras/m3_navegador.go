package regras

import (
	"encoding/json"
	"regexp"
	"sync"
)

// ---------- Navegador sem janela (navegador.json): onde achar o Edge/Chrome, como abrir e os scripts injetados ----------

// CaminhoNavegador: um lugar onde o navegador costuma estar. Com Variavel, o caminho é relativo à pasta
// que a variável de ambiente indica (ex.: ProgramFiles); sem ela, é absoluto.
type CaminhoNavegador struct {
	Variavel string `json:"variavel,omitempty"`
	Caminho  string `json:"caminho"`
}

type TemposNavegador struct {
	AbrirTentativas    int `json:"abrirTentativas"`      // vezes que procura o arquivo da porta de depuração
	AbrirIntervaloMs   int `json:"abrirIntervaloMs"`     // espera entre uma procura e outra
	ComandoMs          int `json:"comandoMs"`            // o navegador tem de responder um comando em até
	CargaMs            int `json:"cargaMs"`              // espera máxima da página carregar
	DepoisDeAbrirMs    int `json:"depoisDeAbrirMs"`      // as chamadas de API que a tela faz logo depois de abrir
	FecharMs           int `json:"fecharMs"`             // espera o processo sair antes de apagar o perfil
	PerfilEsquecido    int `json:"perfilEsquecidoHoras"` // perfil temporário mais velho que isso é de uma Sonda que caiu: apaga
	LoginEtapaMs       int `json:"loginEtapaMs"`         // telas que montam o formulário por JavaScript
	LoginCargaMs       int `json:"loginCargaMs"`         // espera da próxima etapa do login
	LoginEtapasMax     int `json:"loginEtapasMax"`       // etapas até desistir
	LoginRepeticoesMax int `json:"loginRepeticoesMax"`   // vezes na mesma página até concluir que parou
}

type RegrasNavegador struct {
	VariavelAmbiente string                        `json:"variavelAmbiente"` // caminho escolhido pelo administrador
	Caminhos         map[string][]CaminhoNavegador `json:"caminhos"`         // por sistema (GOOS); "padrao" para os demais
	SPA              string                        `json:"spa"`              // sinais de página montada por JavaScript
	Argumentos       []string                      `json:"argumentos"`       // {perfil} = pasta temporária do perfil
	SemSandbox       struct {
		Sistemas   []string `json:"sistemas"`   // onde tenta de novo sem a sandbox, se não abrir com ela
		Argumentos []string `json:"argumentos"` // o que acrescenta nessa segunda tentativa
	} `json:"semSandbox"`
	ArquivoPorta        string          `json:"arquivoPorta"`        // arquivo que o navegador grava no perfil com a porta
	PrefixoPerfil       string          `json:"prefixoPerfil"`       // nome da pasta temporária do perfil
	BloqueadasNavegando []string        `json:"bloqueadasNavegando"` // endereços que o navegador não abre (sair, apagar)
	TiposChamada        []string        `json:"tiposChamada"`        // tipos de requisição que contam como chamada de API
	MaxChamadas         int             `json:"maxChamadas"`
	Tempos              TemposNavegador `json:"tempos"`
	ScriptPagina        string          `json:"scriptPagina"`     // devolve JSON {l: links, h: HTML montado, u: endereço}
	ScriptEtapaLogin    string          `json:"scriptEtapaLogin"` // devolve JSON {u, senha, codigo, usuario, titulo}
	ScriptPreencher     string          `json:"scriptPreencher"`  // {{valores}} = objeto JSON {usuario, senha, codigo}

	spa *regexp.Regexp
}

// ReSPA: a expressão de SPA já compilada.
func (r *RegrasNavegador) ReSPA() *regexp.Regexp { return r.spa }

// CaminhosPara: a lista do sistema, ou a "padrao".
func (r *RegrasNavegador) CaminhosPara(sistema string) []CaminhoNavegador {
	if l, ok := r.Caminhos[sistema]; ok {
		return l
	}
	return r.Caminhos["padrao"]
}

var (
	navegadorUma sync.Once
	navegador    RegrasNavegador
)

// Navegador: lido uma vez do arquivo embutido.
func Navegador() *RegrasNavegador {
	navegadorUma.Do(func() {
		b, err := padrao.ReadFile("padrao/navegador.json")
		if err == nil {
			err = json.Unmarshal(b, &navegador)
		}
		if err == nil {
			navegador.spa, err = regexp.Compile(navegador.SPA)
		}
		if err != nil {
			panic("navegador.json inválido: " + err.Error())
		}
	})
	return &navegador
}
