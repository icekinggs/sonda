package regras

// ---------- Cadastro (cadastro.json): sufixos de domínio e locatários abertos da Microsoft ----------

type Cadastro struct {
	SegundoNivel struct {
		Rotulos []string `json:"rotulos"`
	} `json:"segundoNivel"`
	TenantsMicrosoftAbertos struct {
		Nomes []string `json:"nomes"`
	} `json:"tenantsMicrosoftAbertos"`
}

// RegrasCadastro: cadastro.json das regras em uso (embutido ou do pacote instalado).
func RegrasCadastro() *Cadastro { return demais().cadastro }
