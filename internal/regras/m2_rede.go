package regras

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ---------- Rede (rede.json): cliente HTTP do motor, TLS, Nuclei, OpenAPI, descoberta, portas, tomada e e-mail ----------
// Gerado a partir do scanner.js por ferramentas/exportar-regras-rede.mjs. As expressões são compiladas uma vez
// ao carregar; expressão inválida no arquivo derruba o carregamento (melhor falhar cedo que testar errado).

type ClienteRede struct {
	Agente         string `json:"agente"`
	Aceitar        string `json:"aceitar"`
	Idioma         string `json:"idioma"`
	TipoFormulario string `json:"tipoFormulario"`
	TempoMs        int    `json:"tempoMs"`
	MaxCorpo       int    `json:"maxCorpo"`
}

type RegrasFormularios struct {
	NomeUsuario        string `json:"nomeUsuario"`
	NomeCodigo         string `json:"nomeCodigo"`
	NaoCodigo          string `json:"naoCodigo"`
	AutocompleteCodigo string `json:"autocompleteCodigo"`
	ValorMarcado       string `json:"valorMarcado"`
	ValorEmail         string `json:"valorEmail"`
	ValorNumero        string `json:"valorNumero"`
	ValorTexto         string `json:"valorTexto"`

	ReUsuario, ReCodigo, ReNaoCodigo, ReAutocomplete *regexp.Regexp `json:"-"`
}

type PrazoTls struct {
	Dias int    `json:"dias"`
	Sev  string `json:"sev"`
}

type CifraTls struct {
	Nome   string `json:"nome"`   // nome do OpenSSL (o que o relatório mostra)
	Codigo string `json:"codigo"` // código IANA em hex (2 bytes)

	Bytes []byte `json:"-"`
}

type ExtensaoTls struct {
	Tipo  string `json:"tipo"`  // 2 bytes em hex
	Dados string `json:"dados"` // conteúdo em hex (sem o tamanho da extensão, que o motor calcula)

	BytesTipo, BytesDados []byte `json:"-"`
}

// SondaTls: um ClientHello montado à mão. O servidor "aceita" se responder ServerHello numa das versões aceitas
// com uma das cifras oferecidas.
type SondaTls struct {
	VersaoRegistro string        `json:"versaoRegistro"`
	VersaoHello    string        `json:"versaoHello"`
	VersoesAceitas []string      `json:"versoesAceitas"`
	Cifras         []CifraTls    `json:"cifras"`
	Extensoes      []ExtensaoTls `json:"extensoes"`

	BytesRegistro, BytesHello []byte   `json:"-"`
	Aceitas                   [][]byte `json:"-"`
}

type RegrasTls struct {
	Prazo   []PrazoTls          `json:"prazo"` // do menor para o maior: a primeira faixa que couber vale
	TempoMs int                 `json:"tempoMs"`
	AIA     AiaTls              `json:"aia"`
	Sondas  map[string]SondaTls `json:"sondas"` // antigo, cifraFraca, semPfs
}

// AiaTls: busca do certificado intermediário que o servidor não mandou (como os navegadores fazem).
type AiaTls struct {
	TempoMs  int `json:"tempoMs"`
	MaxBytes int `json:"maxBytes"`
	Niveis   int `json:"niveis"`
}

type RegrasNuclei struct {
	Executavel         string            `json:"executavel"`
	Variavel           string            `json:"variavel"`
	Pasta              string            `json:"pasta"`
	Argumentos         []string          `json:"argumentos"` // {alvo}
	ArgumentoTemplate  string            `json:"argumentoTemplate"`
	ArgumentoCabecalho string            `json:"argumentoCabecalho"`
	Gravidades         map[string]string `json:"gravidades"`
	RiscoPadrao        string            `json:"riscoPadrao"`
	CorrecaoPadrao     string            `json:"correcaoPadrao"` // {id}
}

type RegrasApi struct {
	Caminhos        []string          `json:"caminhos"`
	Metodos         []string          `json:"metodos"`
	ExemplosFormato map[string]string `json:"exemplosFormato"`
	ValorTexto      string            `json:"valorTexto"`
	MaxRotas        int               `json:"maxRotas"`
	MaxPropriedades int               `json:"maxPropriedades"`
}

type RegrasDescoberta struct {
	DominioOk struct {
		Expressao string `json:"expressao"`
		Min       int    `json:"min"`
		Max       int    `json:"max"`
	} `json:"dominioOk"`
	NomeEsquecido   string `json:"nomeEsquecido"`
	PrefixoConsulta string `json:"prefixoConsulta"`
	Consulta        string `json:"consulta"` // {q}
	MaxNomes        int    `json:"maxNomes"`
	MaxResposta     int    `json:"maxResposta"`
	TempoMs         int    `json:"tempoMs"`
	DnsPorVez       int    `json:"dnsPorVez"`
	DnsTempoMs      int    `json:"dnsTempoMs"`

	ReDominio, ReEsquecido *regexp.Regexp `json:"-"`
}

type TesteHTTPPorta struct {
	Caminho string `json:"caminho"`
	Espera  string `json:"espera"`

	Re *regexp.Regexp `json:"-"`
}

type PortaServico struct {
	Porta int             `json:"porta"`
	Nome  string          `json:"nome"`
	Teste string          `json:"teste,omitempty"` // chave de semSenha
	HTTP  *TesteHTTPPorta `json:"http,omitempty"`
}

type TesteSemSenha struct {
	Envio  string `json:"envio"`
	Espera string `json:"espera"`
	Diz    string `json:"diz"`

	Re *regexp.Regexp `json:"-"`
}

type RegrasPortas struct {
	Lista          []PortaServico           `json:"lista"`
	SemSenha       map[string]TesteSemSenha `json:"semSenha"`
	EnderecoLocal  string                   `json:"enderecoLocal"`
	SevRedeInterna string                   `json:"sevRedeInterna"` // porta aberta num sistema da rede interna
	TempoMs        int                      `json:"tempoMs"`
	MaxDados       int                      `json:"maxDados"`

	ReLocal *regexp.Regexp `json:"-"`
}

type ProvedorTomada struct {
	Nome     string `json:"nome"`
	Provedor string `json:"provedor"`
	Pagina   string `json:"pagina,omitempty"`

	ReNome, RePagina *regexp.Regexp `json:"-"`
}

type RegrasTomada struct {
	Provedores    []ProvedorTomada `json:"provedores"`
	MaxSaltos     int              `json:"maxSaltos"`
	DnsTempoMs    int              `json:"dnsTempoMs"`
	PaginaTempoMs int              `json:"paginaTempoMs"`
	Agente        string           `json:"agente"`
	MaxPagina     int              `json:"maxPagina"`
}

type RegrasEmail struct {
	SegundoNivel  []string `json:"segundoNivel"` // além dos rótulos de cadastro.json
	Internos      []string `json:"internos"`
	Spf           string   `json:"spf"`
	SpfTodos      string   `json:"spfTodos"`
	SpfRedirect   string   `json:"spfRedirect"`
	Dmarc         string   `json:"dmarc"`
	DmarcPolitica string   `json:"dmarcPolitica"`
	DnsTempoMs    int      `json:"dnsTempoMs"`

	// Rotulos: segundoNivel + os de cadastro.json.
	Rotulos                                                    map[string]bool `json:"-"`
	ReSpf, ReSpfTodos, ReSpfRedirect, ReDmarc, ReDmarcPolitica *regexp.Regexp  `json:"-"`
}

type RegrasRede struct {
	Cliente     ClienteRede       `json:"cliente"`
	Formularios RegrasFormularios `json:"formularios"`
	JWT         struct {
		Segredos []string `json:"segredos"`
	} `json:"jwt"`
	TLS        RegrasTls        `json:"tls"`
	Nuclei     RegrasNuclei     `json:"nuclei"`
	API        RegrasApi        `json:"api"`
	Descoberta RegrasDescoberta `json:"descoberta"`
	Portas     RegrasPortas     `json:"portas"`
	Tomada     RegrasTomada     `json:"tomada"`
	Email      RegrasEmail      `json:"email"`
}

// Rede: rede.json das regras em uso (embutido ou do pacote instalado), já compilado.
func Rede() *RegrasRede { return demais().rede }

// LerRede decodifica e prepara (expressões e bytes do TLS) um rede.json.
// Os rótulos de segundo nível do e-mail somam os de cadastro.json das regras em uso.
func LerRede(b []byte) (*RegrasRede, error) { return lerRede(b, RegrasCadastro()) }

func lerRede(b []byte, cad *Cadastro) (*RegrasRede, error) {
	r := &RegrasRede{}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, err
	}
	var erro error
	re := func(onde, expr string) *regexp.Regexp {
		x, err := regexp.Compile(expr)
		if err != nil && erro == nil {
			erro = fmt.Errorf("%s: %w", onde, err)
		}
		return x
	}
	hx := func(onde, s string, tam int) []byte {
		x, err := hex.DecodeString(s)
		if (err != nil || (tam > 0 && len(x) != tam)) && erro == nil {
			erro = fmt.Errorf("%s: hex inválido %q", onde, s)
		}
		return x
	}
	f := &r.Formularios
	f.ReUsuario, f.ReCodigo = re("formularios.nomeUsuario", f.NomeUsuario), re("formularios.nomeCodigo", f.NomeCodigo)
	f.ReNaoCodigo, f.ReAutocomplete = re("formularios.naoCodigo", f.NaoCodigo), re("formularios.autocompleteCodigo", f.AutocompleteCodigo)

	for nome, s := range r.TLS.Sondas {
		onde := "tls.sondas." + nome
		s.BytesRegistro, s.BytesHello = hx(onde, s.VersaoRegistro, 2), hx(onde, s.VersaoHello, 2)
		s.Aceitas = nil
		for _, v := range s.VersoesAceitas {
			s.Aceitas = append(s.Aceitas, hx(onde, v, 2))
		}
		for i := range s.Cifras {
			s.Cifras[i].Bytes = hx(onde+".cifras", s.Cifras[i].Codigo, 2)
		}
		for i := range s.Extensoes {
			s.Extensoes[i].BytesTipo = hx(onde+".extensoes", s.Extensoes[i].Tipo, 2)
			s.Extensoes[i].BytesDados = hx(onde+".extensoes", s.Extensoes[i].Dados, 0)
		}
		r.TLS.Sondas[nome] = s
	}

	d := &r.Descoberta
	d.ReDominio, d.ReEsquecido = re("descoberta.dominioOk", d.DominioOk.Expressao), re("descoberta.nomeEsquecido", d.NomeEsquecido)

	p := &r.Portas
	p.ReLocal = re("portas.enderecoLocal", p.EnderecoLocal)
	for k, t := range p.SemSenha {
		t.Re = re("portas.semSenha."+k, t.Espera)
		p.SemSenha[k] = t
	}
	for _, x := range p.Lista {
		if x.HTTP != nil {
			x.HTTP.Re = re(fmt.Sprintf("portas.lista[%d].http", x.Porta), x.HTTP.Espera)
		}
		if _, ok := p.SemSenha[x.Teste]; x.Teste != "" && !ok && erro == nil {
			erro = fmt.Errorf("portas.lista[%d]: teste %q não existe em semSenha", x.Porta, x.Teste)
		}
	}

	for i := range r.Tomada.Provedores {
		x := &r.Tomada.Provedores[i]
		x.ReNome = re("tomada.provedores."+x.Provedor, x.Nome)
		if x.Pagina != "" {
			x.RePagina = re("tomada.provedores."+x.Provedor, x.Pagina)
		}
	}

	e := &r.Email
	e.Rotulos = map[string]bool{}
	for _, x := range append(append([]string{}, cad.SegundoNivel.Rotulos...), e.SegundoNivel...) {
		e.Rotulos[strings.ToLower(x)] = true
	}
	e.ReSpf, e.ReSpfTodos, e.ReSpfRedirect = re("email.spf", e.Spf), re("email.spfTodos", e.SpfTodos), re("email.spfRedirect", e.SpfRedirect)
	e.ReDmarc, e.ReDmarcPolitica = re("email.dmarc", e.Dmarc), re("email.dmarcPolitica", e.DmarcPolitica)
	if erro != nil {
		return nil, erro
	}
	return r, nil
}

// SondaTls: a sonda pelo nome (antigo, cifraFraca, semPfs).
func (r *RegrasRede) SondaTls(nome string) (SondaTls, bool) {
	s, ok := r.TLS.Sondas[nome]
	return s, ok
}
