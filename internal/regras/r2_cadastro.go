package regras

import (
	"encoding/json"
	"sync"
)

// ---------- Cadastro (cadastro.json): sufixos de domínio e locatários abertos da Microsoft ----------

type Cadastro struct {
	SegundoNivel struct {
		Rotulos []string `json:"rotulos"`
	} `json:"segundoNivel"`
	TenantsMicrosoftAbertos struct {
		Nomes []string `json:"nomes"`
	} `json:"tenantsMicrosoftAbertos"`
}

var (
	cadastroUma sync.Once
	cadastro    Cadastro
)

// RegrasCadastro: lido uma vez do arquivo embutido.
func RegrasCadastro() *Cadastro {
	cadastroUma.Do(func() {
		b, err := padrao.ReadFile("padrao/cadastro.json")
		if err == nil {
			err = json.Unmarshal(b, &cadastro)
		}
		if err != nil {
			panic("cadastro.json inválido: " + err.Error())
		}
	})
	return &cadastro
}
