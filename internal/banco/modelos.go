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

type Responsavel struct {
	Nome   string   `json:"nome"`
	Emails []string `json:"emails"`
	Ultimo string   `json:"ultimo,omitempty"`
	Resto  Resto    `json:"-"`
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
	Resto     Resto           `json:"-"`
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
	UsouNuclei bool                       `json:"usouNuclei,omitempty"`
	Retestes   map[string]json.RawMessage `json:"retestes,omitempty"`
	Enxugada   bool                       `json:"enxugada,omitempty"`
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
	Chave string `json:"chave,omitempty"`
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
	Meses int `json:"meses"`
}

type BaseFalhas struct {
	Desligada bool `json:"desligada,omitempty"`
}

type Preferencias struct {
	Empresa          string         `json:"empresa"`
	Prazos           map[string]int `json:"prazos"`
	Fuso             string         `json:"fuso,omitempty"`
	ExigirDuasEtapas bool           `json:"exigirDuasEtapas,omitempty"`
	Retencao         *Retencao      `json:"retencao,omitempty"`
	BaseFalhas       *BaseFalhas    `json:"baseFalhas,omitempty"`
	Resto            Resto          `json:"-"`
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
