package regras

// ---------- Integrações (integracoes.json): formatos dos canais de aviso e dos sistemas de chamados ----------

type AvisosTeams struct {
	HostsAceitos  []string `json:"hostsAceitos"` // sufixos de domínio aceitos no webhook
	EsquemaCartao string   `json:"esquemaCartao"`
	VersaoCartao  string   `json:"versaoCartao"`
	TipoAnexo     string   `json:"tipoAnexo"`
}

type AvisosSlack struct {
	Host                string `json:"host"`
	Caminho             string `json:"caminho"` // expressão regular do caminho do webhook
	MaxTexto            int    `json:"maxTexto"`
	ErrosWebhookApagado string `json:"errosWebhookApagado"` // expressão regular das respostas de webhook apagado
}

type AvisosTelegram struct {
	Envio    string   `json:"envio"` // caminho do envio, com {token}
	Token    string   `json:"token"`
	Chat     []string `json:"chat"` // formatos aceitos do chat (basta casar um)
	MaxTexto int      `json:"maxTexto"`
}

// SistemaChamados: caminhos e formatos de um sistema de chamados. Cada sistema usa só os seus campos.
type SistemaChamados struct {
	Nome           string         `json:"nome"`
	ItemPadrao     string         `json:"itemPadrao,omitempty"`
	Projeto        string         `json:"projeto,omitempty"`
	FimEndereco    string         `json:"fimEndereco,omitempty"`
	IniciarSessao  string         `json:"iniciarSessao,omitempty"`
	EncerrarSessao string         `json:"encerrarSessao,omitempty"`
	Testar         string         `json:"testar,omitempty"`
	Criar          string         `json:"criar"`
	Link           string         `json:"link"`
	Comentar       string         `json:"comentar"`
	Etiqueta       string         `json:"etiqueta,omitempty"`
	Urgencia       map[string]int `json:"urgencia,omitempty"`
	UrgenciaPadrao int            `json:"urgenciaPadrao,omitempty"`
	TipoCorpoCriar string         `json:"tipoCorpoCriar,omitempty"`
	CampoTitulo    string         `json:"campoTitulo,omitempty"`
	CampoTexto     string         `json:"campoTexto,omitempty"`
	CampoTextoBug  string         `json:"campoTextoBug,omitempty"`
	CampoEtiquetas string         `json:"campoEtiquetas,omitempty"`
}

type Integracoes struct {
	Avisos struct {
		Teams    AvisosTeams    `json:"teams"`
		Slack    AvisosSlack    `json:"slack"`
		Telegram AvisosTelegram `json:"telegram"`
	} `json:"avisos"`
	Chamados map[string]SistemaChamados `json:"chamados"`
	TipoItem string                     `json:"tipoItem"`
	Sarif    FormatoSarif               `json:"sarif"`
}

// FormatoSarif: o relatório SARIF (lido pelo GitHub, Azure DevOps e GitLab). Nivel e Nota levam a gravidade da
// Sonda para o "level" e a "security-severity" do formato; gravidade que não está na tabela usa o Padrao.
type FormatoSarif struct {
	Esquema     string            `json:"esquema"`
	Versao      string            `json:"versao"`
	Nivel       map[string]string `json:"nivel"`
	NivelPadrao string            `json:"nivelPadrao"`
	Nota        map[string]string `json:"nota"`
	NotaPadrao  string            `json:"notaPadrao"`
}

// FormatosIntegracoes: integracoes.json das regras em uso (embutido ou do pacote instalado).
func FormatosIntegracoes() *Integracoes { return demais().integracoes }
