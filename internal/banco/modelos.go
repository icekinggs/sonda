package banco

import "encoding/json"

// Tipos gravados nos arquivos JSON. Os nomes dos campos são os mesmos da versão em JavaScript.
// Campo opcional usa ponteiro ou omitempty, para gravar igual (ausente quando não existe).
// Cada tipo guarda em Resto o que não conhece (ver resto.go).

// ---------- usuarios.json ----------

type DuasEtapas struct {
	Ativo       bool     `json:"ativo"`
	Segredo     string   `json:"segredo"` // cifrado com o Cofre
	Desde       string   `json:"desde,omitempty"`
	Ultimo      int64    `json:"ultimo,omitempty"` // último passo TOTP usado
	Recuperacao []string `json:"recuperacao,omitempty"`
	Resto       Resto    `json:"-"`
}

type Usuario struct {
	ID                string      `json:"id"`
	Nome              string      `json:"nome"`
	Login             string      `json:"login"`
	Email             string      `json:"email,omitempty"`
	Papel             string      `json:"papel"` // admin | analista
	Ativo             bool        `json:"ativo"`
	TrocarSenha       bool        `json:"trocarSenha"`
	NotasVistas       *string     `json:"notasVistas,omitempty"`
	CriadoEm          string      `json:"criadoEm,omitempty"`
	Sal               string      `json:"sal"`
	Hash              string      `json:"hash"`
	UltimoAcesso      string      `json:"ultimoAcesso,omitempty"`
	SenhaProvisoriaEm string      `json:"senhaProvisoriaEm,omitempty"`
	DuasEtapas        *DuasEtapas `json:"duasEtapas,omitempty"`
	Resto             Resto       `json:"-"`
}

// ---------- sistemas.json ----------

type LoginSistema struct {
	URL       string `json:"url,omitempty"`
	Usuario   string `json:"usuario"`
	Senha     string `json:"senha"`          // cifrada
	Totp      string `json:"totp,omitempty"` // cifrado
	Navegador bool   `json:"navegador,omitempty"`
	Resto     Resto  `json:"-"`
}

type Agenda struct {
	Freq   string `json:"freq"` // diaria | semanal | mensal
	Hora   string `json:"hora"`
	Dia    *int   `json:"dia,omitempty"`
	Max    int    `json:"max"`
	Post   bool   `json:"post"`
	Desde  string `json:"desde,omitempty"`
	Ultima string `json:"ultima,omitempty"`
	Resto  Resto  `json:"-"`
}

type Faixa struct {
	De  string `json:"de"`
	Ate string `json:"ate"`
}

type Manutencao struct {
	De     string `json:"de"`
	Ate    string `json:"ate"`
	Motivo string `json:"motivo,omitempty"`
}

// AvisoResponsavel: como foi o último aviso por e-mail ao responsável.
type AvisoResponsavel struct {
	Em      string `json:"em"`
	OK      bool   `json:"ok"`
	Detalhe string `json:"detalhe,omitempty"`
}

type Responsavel struct {
	Nome   string            `json:"nome"`
	Emails []string          `json:"emails"`
	Ultimo *AvisoResponsavel `json:"ultimo,omitempty"`
	Resto  Resto             `json:"-"`
}

type Sistema struct {
	ID          string        `json:"id"`
	Nome        string        `json:"nome"`
	URL         string        `json:"url"`
	Obs         string        `json:"obs"`
	Responsavel *Responsavel  `json:"responsavel"`
	Inseguro    bool          `json:"inseguro"`
	Login       *LoginSistema `json:"login"`
	Login2      *LoginSistema `json:"login2"`
	Agenda      *Agenda       `json:"agenda"`
	Bloqueio    *Faixa        `json:"bloqueio"`
	Manutencao  *Manutencao   `json:"manutencao"`
	OpenAPI     *string       `json:"openapi"`
	Navegador   bool          `json:"navegador"`
	Perfil      string        `json:"perfil,omitempty"`
	Rede        string        `json:"rede,omitempty"` // "" = descobre pelo IP; "interna" ou "externa"
	CriadoPor   string        `json:"criadoPor,omitempty"`
	CriadoEm    string        `json:"criadoEm,omitempty"`
	Resto       Resto         `json:"-"`
}

// ---------- varreduras/<id>.json ----------

type CVE struct {
	ID     string `json:"id"`
	Sev    string `json:"sev,omitempty"`
	Resumo string `json:"resumo,omitempty"`
	CVSS   any    `json:"cvss,omitempty"`
}

// Info: texto da falha quando não vem do catálogo (componentes, Nuclei).
type Info struct {
	Sev      string `json:"sev"`
	Titulo   string `json:"titulo"`
	Risco    string `json:"risco"`
	Correcao string `json:"correcao"`
	Tags     any    `json:"tags,omitempty"`
	CVEs     []CVE  `json:"cves,omitempty"`
	CWEs     []int  `json:"cwes,omitempty"`
	Resto    Resto  `json:"-"`
}

type Achado struct {
	ID        string          `json:"id"`
	URL       string          `json:"url"`
	Evidencia string          `json:"evidencia"`
	Info      *Info           `json:"info,omitempty"`
	Ponto     json.RawMessage `json:"ponto,omitempty"`
	Apagado   bool            `json:"apagado,omitempty"`
	Certeza   string          `json:"certeza,omitempty"` // confirmada | provavel | indicio ("" = relatório anterior à 2.1)
	Resto     Resto           `json:"-"`
}

// OpiniaoIA: a segunda opinião da IA sobre uma falha (veredito real | falso_positivo | incerto).
type OpiniaoIA struct {
	Veredito string `json:"veredito"`
	Motivo   string `json:"motivo"`
	Modelo   string `json:"modelo"`
	Em       string `json:"em"`
	// Descartada: a IA julgou alarme falso com o filtro ligado; a falha sai das contas até alguém manter.
	Descartada bool   `json:"descartada,omitempty"`
	MantidaPor string `json:"mantidaPor,omitempty"`
	MantidaEm  string `json:"mantidaEm,omitempty"`
	Resto      Resto  `json:"-"`
}

// TextoIA: um texto escrito pela IA (explicação de uma falha ou resumo da varredura).
type TextoIA struct {
	Texto  string `json:"texto"`
	Modelo string `json:"modelo"`
	Em     string `json:"em"`
	Por    string `json:"por,omitempty"` // login de quem pediu
	Resto  Resto  `json:"-"`
}

// AnaliseIA: o que a IA disse sobre a varredura. Chaves dos mapas: id da falha.
type AnaliseIA struct {
	Triagem     map[string]*OpiniaoIA `json:"triagem,omitempty"`
	Explicacoes map[string]*TextoIA   `json:"explicacoes,omitempty"`
	Resumo      *TextoIA              `json:"resumo,omitempty"`
	Analises    map[string]*TextoIA   `json:"analises,omitempty"`  // análises prontas e próprias, por id
	Perguntas   []PerguntaIA          `json:"perguntas,omitempty"` // perguntas livres, na ordem
	Erro        string                `json:"erro,omitempty"`      // a última tentativa automática que falhou
	Resto       Resto                 `json:"-"`
}

// PerguntaIA: uma pergunta livre sobre a varredura e a resposta da IA.
type PerguntaIA struct {
	Pergunta string `json:"pergunta"`
	Texto    string `json:"texto"`
	Modelo   string `json:"modelo"`
	Em       string `json:"em"`
	Por      string `json:"por,omitempty"`
	Resto    Resto  `json:"-"`
}

// AnaliseIAPropria: uma análise criada pelo administrador (mesmo formato das prontas do servicos.json).
type AnaliseIAPropria struct {
	ID         string `json:"id"`
	Titulo     string `json:"titulo"`
	Instrucoes string `json:"instrucoes"`
	Resto      Resto  `json:"-"`
}

// ConfigIA: a inteligência artificial (preferencias.ia). Chave cifrada no cofre.
type ConfigIA struct {
	Provedor string   `json:"provedor,omitempty"` // id em servicos.json ia.provedores ("" = anthropic)
	Endereco string   `json:"endereco,omitempty"` // URL da API (provedor "outro" ou endereço trocado)
	Chave    string   `json:"chave"`
	Modelo   string   `json:"modelo"`
	Modelos  []string `json:"modelos,omitempty"` // os que o provedor listou no último teste (sugestões do campo)
	Triagem  bool     `json:"triagem,omitempty"` // revisão pela IA no fim de cada varredura
	Filtrar  bool     `json:"filtrar,omitempty"` // tirar das contas o que a revisão julgar alarme falso
	// Automaticas: ids das análises (prontas ou próprias) que rodam no fim de toda varredura.
	Automaticas []string           `json:"automaticas,omitempty"`
	Proprias    []AnaliseIAPropria `json:"proprias,omitempty"`
	Por         string             `json:"por,omitempty"`
	Em          string             `json:"em,omitempty"`
	Resto       Resto              `json:"-"`
}

// Precisao: o que a varredura fez para não errar (testes de ataque enviados, barrados e alarmes descartados).
type Precisao struct {
	Enviados    int    `json:"enviados"`
	Bloqueados  int    `json:"bloqueados"`
	Descartados int    `json:"descartados"`
	Firewall    string `json:"firewall,omitempty"`
	Resto       Resto  `json:"-"`
}

type Varredura struct {
	ID         string                     `json:"id"`
	Sistema    string                     `json:"sistema"`
	SistemaID  string                     `json:"sistemaId"`
	Alvo       string                     `json:"alvo"`
	UsuarioID  string                     `json:"usuarioId"`
	Inicio     string                     `json:"inicio"`
	Fim        string                     `json:"fim,omitempty"`
	Situacao   string                     `json:"situacao"` // rodando | concluída | cancelada | erro | interrompida
	Fase       string                     `json:"fase,omitempty"`
	Achados    []Achado                   `json:"achados"`
	Logado     bool                       `json:"logado"`
	Perfil     string                     `json:"perfil,omitempty"`
	Agendada   bool                       `json:"agendada,omitempty"`
	Erro       string                     `json:"erro,omitempty"`
	Motivo     string                     `json:"motivo,omitempty"`
	Paginas    json.RawMessage            `json:"paginas,omitempty"`
	Parametros json.RawMessage            `json:"parametros,omitempty"`
	Navegador  json.RawMessage            `json:"navegador,omitempty"`
	API        json.RawMessage            `json:"api,omitempty"`
	Sessao     json.RawMessage            `json:"sessao,omitempty"`
	Sessao2    json.RawMessage            `json:"sessao2,omitempty"`    // login do usuário comum (controle de acesso entre perfis)
	UsouNuclei *bool                      `json:"usouNuclei,omitempty"` // nil = não se sabe (perfil sem Nuclei); false = não instalado
	Retestes   map[string]json.RawMessage `json:"retestes,omitempty"`
	Enxugada   string                     `json:"enxugada,omitempty"` // ISO de quando o prazo de guarda apagou os detalhes
	Precisao   *Precisao                  `json:"precisao,omitempty"`
	Superficie []string                   `json:"superficie,omitempty"` // mapa do sistema (método, caminho, nomes dos parâmetros)
	IA         *AnaliseIA                 `json:"ia,omitempty"`
	Resto      Resto                      `json:"-"`
}

// ---------- tratamentos.json: { sistemaId: { idDaFalha: Tratamento } } ----------

type Chamado struct {
	Tipo       string `json:"tipo"`
	Chave      string `json:"chave"`
	URL        string `json:"url,omitempty"`
	Automatico bool   `json:"automatico,omitempty"`
	SumiuEm    string `json:"sumiuEm,omitempty"`
	Resto      Resto  `json:"-"`
}

type Tratamento struct {
	Estado  string   `json:"estado"` // em_correcao | risco_aceito | falso_positivo
	Nota    string   `json:"nota"`
	Por     string   `json:"por"`
	Nome    string   `json:"nome"`
	Em      string   `json:"em"`
	Chamado *Chamado `json:"chamado,omitempty"`
	Resto   Resto    `json:"-"`
}

type Tratamentos map[string]map[string]*Tratamento

// ---------- config.json (do instalador) ----------

type HTTPSConfig struct {
	Cert  string `json:"cert,omitempty"`
	Key   string `json:"key,omitempty"`
	Pfx   string `json:"pfx,omitempty"`
	Senha string `json:"senha,omitempty"`
	Resto Resto  `json:"-"`
}

type Config struct {
	Host           string       `json:"host"`
	Porta          int          `json:"porta"`
	HTTPS          *HTTPSConfig `json:"https"`
	MaxSimultaneas int          `json:"maxSimultaneas"`
	PortaAnterior  int          `json:"portaAnterior,omitempty"`
	SoCloudflare   bool         `json:"soCloudflare,omitempty"`
	Resto          Resto        `json:"-"`
}

// ---------- preferencias.json (o que o admin muda pela tela) ----------
// Os blocos de cada recurso (avisos, chamados, sso, backup...) ganham tipo quando o recurso for portado;
// até lá ficam no Resto e são gravados de volta como estavam.

var PrazosPadrao = map[string]int{"crítica": 7, "alta": 30, "média": 90, "baixa": 180}

type Retencao struct {
	Meses  int    `json:"meses"`
	Ultima string `json:"ultima,omitempty"` // última conferência (ISO)
}

// UltimoBackup: como foi o último backup automático.
type UltimoBackup struct {
	Em      string `json:"em"`
	OK      bool   `json:"ok"`
	Nome    string `json:"nome,omitempty"`
	Tamanho int64  `json:"tamanho,omitempty"`
	Detalhe string `json:"detalhe,omitempty"`
}

// Backup: o backup automático (preferencias.backup). A senha fica cifrada com o Cofre.
type Backup struct {
	Ativo           bool          `json:"ativo"`
	Hora            string        `json:"hora,omitempty"`
	Manter          int           `json:"manter,omitempty"`
	Senha           string        `json:"senha,omitempty"`
	Desde           string        `json:"desde,omitempty"`
	UltimaTentativa string        `json:"ultimaTentativa,omitempty"`
	Ultimo          *UltimoBackup `json:"ultimo,omitempty"`
	Resto           Resto         `json:"-"`
}

func (x *Backup) UnmarshalJSON(b []byte) error { type a Backup; return lerComRestoEm[a](b, (*a)(x)) }
func (x Backup) MarshalJSON() ([]byte, error)  { type a Backup; return gravarComResto(a(x), x.Resto) }

type BaseFalhas struct {
	Desligada bool `json:"desligada,omitempty"`
}

type Preferencias struct {
	Empresa          string          `json:"empresa"`
	Prazos           map[string]int  `json:"prazos"`
	Fuso             string          `json:"fuso,omitempty"`
	ExigirDuasEtapas bool            `json:"exigirDuasEtapas,omitempty"`
	Retencao         *Retencao       `json:"retencao,omitempty"`
	BaseFalhas       *BaseFalhas     `json:"baseFalhas,omitempty"`
	Avisos           *Avisos         `json:"avisos,omitempty"`
	Chamados         *ConfigChamados `json:"chamados,omitempty"`
	IA               *ConfigIA       `json:"ia,omitempty"`
	Integracoes      []Integracao    `json:"integracoes,omitempty"`
	Compartilhados   []Compartilhado `json:"compartilhados,omitempty"`
	Descoberta       *Descoberta     `json:"descoberta,omitempty"`
	Backup           *Backup         `json:"backup,omitempty"`
	Resto            Resto           `json:"-"`
}

// ---------- preferencias.json: avisos, chamados, integrações, links e descoberta ----------

// CanalAviso: um canal de aviso (email, teams, telegram, slack, webhook). Cada canal usa só os seus campos.
// Senha, URL, token e segredo ficam cifrados com o Cofre.
type CanalAviso struct {
	Ativo     bool   `json:"ativo"`
	Servidor  string `json:"servidor,omitempty"`  // email
	Porta     int    `json:"porta,omitempty"`     // email
	Seguranca string `json:"seguranca,omitempty"` // email: starttls | tls | nenhuma
	Usuario   string `json:"usuario,omitempty"`   // email
	De        string `json:"de,omitempty"`        // email
	Para      string `json:"para,omitempty"`      // email: "a@x, b@x"
	Inseguro  bool   `json:"inseguro,omitempty"`  // email
	Senha     string `json:"senha,omitempty"`     // email
	URL       string `json:"url,omitempty"`       // teams, slack, webhook
	Token     string `json:"token,omitempty"`     // telegram
	Chat      string `json:"chat,omitempty"`      // telegram
	Segredo   string `json:"segredo,omitempty"`   // webhook
	Resto     Resto  `json:"-"`
}

// EstadoCanal: como foi o último envio do canal.
type EstadoCanal struct {
	Em      string `json:"em"`
	Ok      bool   `json:"ok"`
	Detalhe string `json:"detalhe,omitempty"`
}

type Avisos struct {
	Minimo       string                  `json:"minimo,omitempty"`
	Manuais      bool                    `json:"manuais"`
	Atrasadas    *bool                   `json:"atrasadas,omitempty"` // ausente = ligado
	Executivo    bool                    `json:"executivo"`
	Certificados *bool                   `json:"certificados,omitempty"` // ausente = ligado
	Endereco     string                  `json:"endereco"`
	Email        *CanalAviso             `json:"email,omitempty"`
	Teams        *CanalAviso             `json:"teams,omitempty"`
	Telegram     *CanalAviso             `json:"telegram,omitempty"`
	Slack        *CanalAviso             `json:"slack,omitempty"`
	Webhook      *CanalAviso             `json:"webhook,omitempty"`
	Desde        string                  `json:"desde,omitempty"`
	Estado       map[string]*EstadoCanal `json:"estado,omitempty"`
	// Controle dos avisos periódicos: último resumo semanal das atrasadas, último resumo executivo do mês,
	// dia (AAAA-MM-DD) da última conferência dos certificados e a faixa já avisada de cada certificado.
	UltimoResumo          string                  `json:"ultimoResumo,omitempty"`
	UltimoExecutivo       string                  `json:"ultimoExecutivo,omitempty"`
	UltimaConferenciaCert string                  `json:"ultimaConferenciaCert,omitempty"`
	CertAvisados          map[string]*CertAvisado `json:"certAvisados,omitempty"`
	Resto                 Resto                   `json:"-"`
}

// CertAvisado: a faixa de dias (30, 15, 7, 1, 0) já avisada para um certificado e a validade dele (ISO).
type CertAvisado struct {
	Faixa int    `json:"faixa"`
	Vence string `json:"vence"`
}

type AutoChamados struct {
	Ativo    bool   `json:"ativo"`
	Minimo   string `json:"minimo"`
	Comentar bool   `json:"comentar"`
}

// ConfigChamados: o sistema de chamados (jira | glpi | azure). Token e appToken cifrados.
type ConfigChamados struct {
	Tipo     string        `json:"tipo"`
	URL      string        `json:"url"`
	Projeto  string        `json:"projeto"`
	TipoItem string        `json:"tipoItem"`
	Usuario  string        `json:"usuario"`
	Token    string        `json:"token"`
	AppToken string        `json:"appToken,omitempty"`
	Inseguro bool          `json:"inseguro"`
	Por      string        `json:"por,omitempty"`
	Em       string        `json:"em,omitempty"`
	Auto     *AutoChamados `json:"auto,omitempty"`
	Resto    Resto         `json:"-"`
}

// Integracao: chave de pipeline (só o hash fica guardado).
type Integracao struct {
	ID        string `json:"id"`
	Nome      string `json:"nome"`
	SistemaID string `json:"sistemaId,omitempty"`
	Hash      string `json:"hash"`
	CriadoEm  string `json:"criadoEm"`
	Por       string `json:"por"`
	UltimoUso string `json:"ultimoUso,omitempty"`
	Resto     Resto  `json:"-"`
}

// Compartilhado: link de relatório (só o hash do token fica guardado).
type Compartilhado struct {
	ID           string `json:"id"`
	Hash         string `json:"hash"`
	VarreduraID  string `json:"varreduraId"`
	Expira       string `json:"expira"`
	SemEvidencia bool   `json:"semEvidencia"`
	Por          string `json:"por"`
	CriadoEm     string `json:"criadoEm"`
	Acessos      int    `json:"acessos,omitempty"`
	UltimoAcesso string `json:"ultimoAcesso,omitempty"`
	Resto        Resto  `json:"-"`
}

// Tomada: o nome aponta para um serviço de nuvem que não existe mais.
type Tomada struct {
	Alvo     string `json:"alvo"`
	Provedor string `json:"provedor"`
	Sev      string `json:"sev"`
	Motivo   string `json:"motivo"`
}

// NomeDescoberto: um nome do domínio achado nos certificados públicos.
type NomeDescoberto struct {
	Nome     string  `json:"nome"`
	Primeiro string  `json:"primeiro,omitempty"` // AAAA-MM-DD
	Ultimo   string  `json:"ultimo,omitempty"`
	IP       string  `json:"ip,omitempty"` // vazio = não responde no DNS
	Atencao  bool    `json:"atencao,omitempty"`
	Novo     bool    `json:"novo,omitempty"`
	Tomada   *Tomada `json:"tomada,omitempty"`
	Resto    Resto   `json:"-"`
}

// Descoberta: a última busca de nomes do domínio.
type Descoberta struct {
	Dominio string           `json:"dominio,omitempty"`
	Avisar  bool             `json:"avisar,omitempty"`
	Em      string           `json:"em,omitempty"`
	Nomes   []NomeDescoberto `json:"nomes,omitempty"`
	Erro    string           `json:"erro,omitempty"`
	ErroEm  string           `json:"erroEm,omitempty"`
	Resto   Resto            `json:"-"`
}

// ---------- (Un)Marshal com Resto ----------
// Cada tipo usa um apelido sem métodos para não entrar em recursão.

func (x *DuasEtapas) UnmarshalJSON(b []byte) error {
	type a DuasEtapas
	return lerComRestoEm[a](b, (*a)(x))
}
func (x DuasEtapas) MarshalJSON() ([]byte, error) {
	type a DuasEtapas
	return gravarComResto(a(x), x.Resto)
}
func (x *Usuario) UnmarshalJSON(b []byte) error { type a Usuario; return lerComRestoEm[a](b, (*a)(x)) }
func (x Usuario) MarshalJSON() ([]byte, error)  { type a Usuario; return gravarComResto(a(x), x.Resto) }
func (x *LoginSistema) UnmarshalJSON(b []byte) error {
	type a LoginSistema
	return lerComRestoEm[a](b, (*a)(x))
}
func (x LoginSistema) MarshalJSON() ([]byte, error) {
	type a LoginSistema
	return gravarComResto(a(x), x.Resto)
}
func (x *Agenda) UnmarshalJSON(b []byte) error { type a Agenda; return lerComRestoEm[a](b, (*a)(x)) }
func (x Agenda) MarshalJSON() ([]byte, error)  { type a Agenda; return gravarComResto(a(x), x.Resto) }
func (x *Responsavel) UnmarshalJSON(b []byte) error {
	type a Responsavel
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Responsavel) MarshalJSON() ([]byte, error) {
	type a Responsavel
	return gravarComResto(a(x), x.Resto)
}
func (x *Sistema) UnmarshalJSON(b []byte) error { type a Sistema; return lerComRestoEm[a](b, (*a)(x)) }
func (x Sistema) MarshalJSON() ([]byte, error)  { type a Sistema; return gravarComResto(a(x), x.Resto) }
func (x *Info) UnmarshalJSON(b []byte) error    { type a Info; return lerComRestoEm[a](b, (*a)(x)) }
func (x Info) MarshalJSON() ([]byte, error)     { type a Info; return gravarComResto(a(x), x.Resto) }
func (x *Achado) UnmarshalJSON(b []byte) error  { type a Achado; return lerComRestoEm[a](b, (*a)(x)) }
func (x Achado) MarshalJSON() ([]byte, error)   { type a Achado; return gravarComResto(a(x), x.Resto) }
func (x *OpiniaoIA) UnmarshalJSON(b []byte) error {
	type a OpiniaoIA
	return lerComRestoEm[a](b, (*a)(x))
}
func (x OpiniaoIA) MarshalJSON() ([]byte, error) {
	type a OpiniaoIA
	return gravarComResto(a(x), x.Resto)
}
func (x *TextoIA) UnmarshalJSON(b []byte) error { type a TextoIA; return lerComRestoEm[a](b, (*a)(x)) }
func (x TextoIA) MarshalJSON() ([]byte, error)  { type a TextoIA; return gravarComResto(a(x), x.Resto) }
func (x *AnaliseIA) UnmarshalJSON(b []byte) error {
	type a AnaliseIA
	return lerComRestoEm[a](b, (*a)(x))
}
func (x AnaliseIA) MarshalJSON() ([]byte, error) {
	type a AnaliseIA
	return gravarComResto(a(x), x.Resto)
}
func (x *ConfigIA) UnmarshalJSON(b []byte) error {
	type a ConfigIA
	return lerComRestoEm[a](b, (*a)(x))
}
func (x ConfigIA) MarshalJSON() ([]byte, error) {
	type a ConfigIA
	return gravarComResto(a(x), x.Resto)
}
func (x *PerguntaIA) UnmarshalJSON(b []byte) error {
	type a PerguntaIA
	return lerComRestoEm[a](b, (*a)(x))
}
func (x PerguntaIA) MarshalJSON() ([]byte, error) {
	type a PerguntaIA
	return gravarComResto(a(x), x.Resto)
}
func (x *AnaliseIAPropria) UnmarshalJSON(b []byte) error {
	type a AnaliseIAPropria
	return lerComRestoEm[a](b, (*a)(x))
}
func (x AnaliseIAPropria) MarshalJSON() ([]byte, error) {
	type a AnaliseIAPropria
	return gravarComResto(a(x), x.Resto)
}
func (x *Precisao) UnmarshalJSON(b []byte) error {
	type a Precisao
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Precisao) MarshalJSON() ([]byte, error) {
	type a Precisao
	return gravarComResto(a(x), x.Resto)
}
func (x *Varredura) UnmarshalJSON(b []byte) error {
	type a Varredura
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Varredura) MarshalJSON() ([]byte, error) {
	type a Varredura
	return gravarComResto(a(x), x.Resto)
}
func (x *Chamado) UnmarshalJSON(b []byte) error { type a Chamado; return lerComRestoEm[a](b, (*a)(x)) }
func (x Chamado) MarshalJSON() ([]byte, error)  { type a Chamado; return gravarComResto(a(x), x.Resto) }
func (x *Tratamento) UnmarshalJSON(b []byte) error {
	type a Tratamento
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Tratamento) MarshalJSON() ([]byte, error) {
	type a Tratamento
	return gravarComResto(a(x), x.Resto)
}
func (x *HTTPSConfig) UnmarshalJSON(b []byte) error {
	type a HTTPSConfig
	return lerComRestoEm[a](b, (*a)(x))
}
func (x HTTPSConfig) MarshalJSON() ([]byte, error) {
	type a HTTPSConfig
	return gravarComResto(a(x), x.Resto)
}
func (x *Config) UnmarshalJSON(b []byte) error { type a Config; return lerComRestoEm[a](b, (*a)(x)) }
func (x Config) MarshalJSON() ([]byte, error)  { type a Config; return gravarComResto(a(x), x.Resto) }
func (x *Preferencias) UnmarshalJSON(b []byte) error {
	type a Preferencias
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Preferencias) MarshalJSON() ([]byte, error) {
	type a Preferencias
	return gravarComResto(a(x), x.Resto)
}

func lerComRestoEm[T any](b []byte, v *T) error { return lerComResto(b, v) }

func (x *CanalAviso) UnmarshalJSON(b []byte) error {
	type a CanalAviso
	return lerComRestoEm[a](b, (*a)(x))
}
func (x CanalAviso) MarshalJSON() ([]byte, error) {
	type a CanalAviso
	return gravarComResto(a(x), x.Resto)
}
func (x *Avisos) UnmarshalJSON(b []byte) error { type a Avisos; return lerComRestoEm[a](b, (*a)(x)) }
func (x Avisos) MarshalJSON() ([]byte, error)  { type a Avisos; return gravarComResto(a(x), x.Resto) }
func (x *ConfigChamados) UnmarshalJSON(b []byte) error {
	type a ConfigChamados
	return lerComRestoEm[a](b, (*a)(x))
}
func (x ConfigChamados) MarshalJSON() ([]byte, error) {
	type a ConfigChamados
	return gravarComResto(a(x), x.Resto)
}
func (x *Integracao) UnmarshalJSON(b []byte) error {
	type a Integracao
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Integracao) MarshalJSON() ([]byte, error) {
	type a Integracao
	return gravarComResto(a(x), x.Resto)
}
func (x *Compartilhado) UnmarshalJSON(b []byte) error {
	type a Compartilhado
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Compartilhado) MarshalJSON() ([]byte, error) {
	type a Compartilhado
	return gravarComResto(a(x), x.Resto)
}
func (x *NomeDescoberto) UnmarshalJSON(b []byte) error {
	type a NomeDescoberto
	return lerComRestoEm[a](b, (*a)(x))
}
func (x NomeDescoberto) MarshalJSON() ([]byte, error) {
	type a NomeDescoberto
	return gravarComResto(a(x), x.Resto)
}
func (x *Descoberta) UnmarshalJSON(b []byte) error {
	type a Descoberta
	return lerComRestoEm[a](b, (*a)(x))
}
func (x Descoberta) MarshalJSON() ([]byte, error) {
	type a Descoberta
	return gravarComResto(a(x), x.Resto)
}
