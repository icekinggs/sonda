// Package regras carrega o conhecimento da Sonda (textos das falhas, normas, perfis de varredura) de arquivos JSON,
// e não do código. O conjunto padrão vem embutido no executável (padrao/); uma pasta de regras pode substituir
// arquivos inteiros (atualização automática ou regras próprias).
package regras

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

//go:embed padrao/*.json
var padrao embed.FS

type Falha struct {
	Sev      string `json:"sev"`
	Titulo   string `json:"titulo"`
	Risco    string `json:"risco"`
	Correcao string `json:"correcao"`
	Certeza  string `json:"certeza,omitempty"` // "" = confirmada
}

// Certeza: nome e explicação de um nível de certeza (confirmada, provavel, indicio).
type Certeza struct {
	Nome    string `json:"nome"`
	Explica string `json:"explica"`
}

// Níveis de certeza de uma falha, da mais forte para a mais fraca.
const (
	CertezaConfirmada = "confirmada"
	CertezaProvavel   = "provavel"
	CertezaIndicio    = "indicio"
)

// OrdemCertezas: da mais forte para a mais fraca.
var OrdemCertezas = []string{CertezaConfirmada, CertezaProvavel, CertezaIndicio}

// Categoria do OWASP Top 10: nome e se a Sonda testa ("testado") ou só em parte.
type CategoriaOwasp struct {
	Nome    string `json:"nome"`
	Alcance string `json:"alcance"`
	Nota    string `json:"nota,omitempty"` // o que a varredura cobre ou não da categoria (mapa de conformidade)
}

type Norma struct {
	Owasp string   `json:"owasp"`
	PCI   []string `json:"pci"`
	Dados bool     `json:"dados"`
}

type TagNuclei struct {
	Expressao string `json:"expressao"`
	Norma
	re *regexp.Regexp
}

type Perfil struct {
	Nome       string `json:"nome"`
	Descricao  string `json:"descricao"`
	Max        int    `json:"max,omitempty"`
	Navegador  *bool  `json:"navegador,omitempty"`
	Nuclei     *bool  `json:"nuclei,omitempty"`
	Post       *bool  `json:"post,omitempty"`
	Parametros *bool  `json:"parametros,omitempty"`
	Forca      *bool  `json:"forca,omitempty"`
}

// Conjunto: tudo carregado. Os mapas têm também a ordem das chaves como estão no arquivo.
type Conjunto struct {
	Gravidades  []string
	Catalogo    map[string]Falha
	OrdemFalhas []string
	Certezas    map[string]Certeza // nome e explicação de cada nível
	CertezaPref map[string]string  // prefixo de id (componente:, nuclei:) → nível
	Owasp       map[string]CategoriaOwasp
	OrdemOwasp  []string
	PCI         map[string]string
	OrdemPCI    []string
	LGPD        map[string]string
	OrdemLGPD   []string
	PorFalha    map[string]Norma
	TagsNuclei  []TagNuclei
	CWE         map[string]int
	CWENomes    map[string]string
	Perfis      map[string]Perfil
	OrdemPerfis []string

	// Os demais arquivos vêm da mesma fonte (embutido ou pacote instalado) e trocam junto em Usar.
	servicos    *Servicos
	cadastro    *Cadastro
	integracoes *Integracoes
	rede        *RegrasRede
	navegador   *RegrasNavegador
	dominio     *Dominio
}

var (
	mu    sync.RWMutex
	atual *Conjunto
)

// Atual devolve as regras em uso (carrega as embutidas na primeira chamada).
func Atual() *Conjunto {
	mu.RLock()
	c := atual
	mu.RUnlock()
	if c != nil {
		return c
	}
	c, err := Carregar("")
	if err != nil {
		panic("regras embutidas inválidas: " + err.Error())
	}
	mu.Lock()
	atual = c
	mu.Unlock()
	return c
}

// CertezaDe: o nível de certeza padrão de uma falha (catálogo, depois prefixo do id; sem nada = confirmada).
func (c *Conjunto) CertezaDe(id string) string {
	if f, ok := c.Catalogo[id]; ok && f.Certeza != "" {
		return f.Certeza
	}
	for p, n := range c.CertezaPref {
		if strings.HasPrefix(id, p) {
			return n
		}
	}
	return CertezaConfirmada
}

// ForcaCerteza: 0 = confirmada (mais forte); nível desconhecido ou vazio fica depois de todos.
func ForcaCerteza(n string) int {
	for i, x := range OrdemCertezas {
		if x == n {
			return i
		}
	}
	return len(OrdemCertezas)
}

// Usar troca as regras em uso (depois de carregar de uma pasta).
func Usar(c *Conjunto) { mu.Lock(); atual = c; mu.Unlock() }

// Carregar lê as regras embutidas e, se pasta não for vazia, os arquivos de mesmo nome que existirem nela.
func Carregar(pasta string) (*Conjunto, error) {
	ler := func(nome string) ([]byte, error) {
		if pasta != "" {
			if b, err := os.ReadFile(filepath.Join(pasta, nome)); err == nil {
				return b, nil
			}
		}
		return padrao.ReadFile("padrao/" + nome)
	}
	c := &Conjunto{}
	var falhas struct {
		Gravidades  []string           `json:"gravidades"`
		Catalogo    json.RawMessage    `json:"catalogo"`
		Certezas    map[string]Certeza `json:"certezas"`
		CertezaPref map[string]string  `json:"certezaPrefixo"`
	}
	b, err := ler("falhas.json")
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &falhas); err != nil {
		return nil, fmt.Errorf("falhas.json: %w", err)
	}
	c.Gravidades = falhas.Gravidades
	c.Certezas, c.CertezaPref = falhas.Certezas, falhas.CertezaPref
	if c.Catalogo, c.OrdemFalhas, err = mapaOrdenado[Falha](falhas.Catalogo); err != nil {
		return nil, fmt.Errorf("falhas.json: %w", err)
	}

	var normas struct {
		Owasp, PCI, LGPD json.RawMessage
		PorFalha         map[string]Norma  `json:"porFalha"`
		TagsNuclei       []TagNuclei       `json:"tagsNuclei"`
		CWE              map[string]int    `json:"cwe"`
		CWENomes         map[string]string `json:"cweNomes"`
	}
	if b, err = ler("normas.json"); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &normas); err != nil {
		return nil, fmt.Errorf("normas.json: %w", err)
	}
	if c.Owasp, c.OrdemOwasp, err = mapaOrdenado[CategoriaOwasp](normas.Owasp); err != nil {
		return nil, err
	}
	if c.PCI, c.OrdemPCI, err = mapaOrdenado[string](normas.PCI); err != nil {
		return nil, err
	}
	if c.LGPD, c.OrdemLGPD, err = mapaOrdenado[string](normas.LGPD); err != nil {
		return nil, err
	}
	c.PorFalha, c.CWE, c.CWENomes = normas.PorFalha, normas.CWE, normas.CWENomes
	for _, t := range normas.TagsNuclei {
		if t.re, err = regexp.Compile(t.Expressao); err != nil {
			return nil, fmt.Errorf("normas.json, tag do Nuclei %q: %w", t.Expressao, err)
		}
		c.TagsNuclei = append(c.TagsNuclei, t)
	}

	var perfis struct {
		Perfis json.RawMessage `json:"perfis"`
	}
	if b, err = ler("perfis.json"); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &perfis); err != nil {
		return nil, fmt.Errorf("perfis.json: %w", err)
	}
	if c.Perfis, c.OrdemPerfis, err = mapaOrdenado[Perfil](perfis.Perfis); err != nil {
		return nil, err
	}
	if err := carregarDemais(c, ler); err != nil {
		return nil, err
	}
	return c, nil
}

// carregarDemais: servicos, cadastro, integracoes, rede, navegador e dominio. Qualquer um que não carregue
// (ou que não tenha o que o código usa) derruba o carregamento inteiro: nada é trocado pela metade.
func carregarDemais(c *Conjunto, ler func(string) ([]byte, error)) error {
	json1 := func(nome string, destino any) error {
		b, err := ler(nome)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, destino); err != nil {
			return fmt.Errorf("%s: %w", nome, err)
		}
		return nil
	}
	c.servicos, c.cadastro, c.integracoes, c.dominio = &Servicos{}, &Cadastro{}, &Integracoes{}, &Dominio{}
	for nome, destino := range map[string]any{"servicos.json": c.servicos, "cadastro.json": c.cadastro, "integracoes.json": c.integracoes, "dominio.json": c.dominio} {
		if err := json1(nome, destino); err != nil {
			return err
		}
	}
	b, err := ler("rede.json")
	if err != nil {
		return err
	}
	if c.rede, err = lerRede(b, c.cadastro); err != nil {
		return fmt.Errorf("rede.json: %w", err)
	}
	if b, err = ler("navegador.json"); err != nil {
		return err
	}
	if c.navegador, err = lerNavegador(b); err != nil {
		return fmt.Errorf("navegador.json: %w", err)
	}
	return validarDemais(c)
}

// validarDemais: o que o código pede pelo nome tem de existir (um pacote sem um endereço derrubaria a Sonda).
func validarDemais(c *Conjunto) error {
	var base struct {
		Enderecos map[string]json.RawMessage `json:"enderecos"`
	}
	b, _ := padrao.ReadFile("padrao/servicos.json")
	if err := json.Unmarshal(b, &base); err != nil {
		return fmt.Errorf("servicos.json embutido: %w", err)
	}
	for k := range base.Enderecos {
		if _, ok := c.servicos.Enderecos[k]; !ok {
			return fmt.Errorf("servicos.json: falta o endereço %q", k)
		}
	}
	p, l := c.servicos.Projeto, c.servicos.Links
	for nome, v := range map[string]string{"projeto.repositorio": p.Repositorio, "projeto.ramo": p.Ramo, "projeto.pagina": p.Pagina,
		"projeto.commit": p.Commit, "links.cve": l.CVE, "links.cwe": l.CWE} {
		if v == "" {
			return fmt.Errorf("servicos.json: falta %s", nome)
		}
	}
	var chamados struct {
		Chamados map[string]json.RawMessage `json:"chamados"`
	}
	b, _ = padrao.ReadFile("padrao/integracoes.json")
	if err := json.Unmarshal(b, &chamados); err != nil {
		return fmt.Errorf("integracoes.json embutido: %w", err)
	}
	for k := range chamados.Chamados {
		if _, ok := c.integracoes.Chamados[k]; !ok {
			return fmt.Errorf("integracoes.json: falta o sistema de chamados %q", k)
		}
	}
	if c.integracoes.Sarif.Esquema == "" || c.integracoes.Sarif.Versao == "" {
		return fmt.Errorf("integracoes.json: falta o esquema do SARIF")
	}
	return nil
}

var (
	embutidoUma sync.Once
	embutido    *Conjunto
)

// demais: as regras em uso; um Conjunto montado sem Carregar (só em teste) cai nas embutidas.
func demais() *Conjunto {
	if c := Atual(); c.servicos != nil {
		return c
	}
	embutidoUma.Do(func() {
		var err error
		if embutido, err = Carregar(""); err != nil {
			panic("regras embutidas inválidas: " + err.Error())
		}
	})
	return embutido
}

// mapaOrdenado decodifica um objeto JSON guardando a ordem das chaves.
func mapaOrdenado[T any](b json.RawMessage) (map[string]T, []string, error) {
	m := map[string]T{}
	var ordem []string
	if len(b) == 0 {
		return m, nil, nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, fmt.Errorf("esperava um objeto")
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, nil, err
		}
		k := t.(string)
		var v T
		if err := d.Decode(&v); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", k, err)
		}
		if _, ja := m[k]; !ja {
			ordem = append(ordem, k)
		}
		m[k] = v
	}
	return m, ordem, nil
}

// ---------- Consultas ----------

// InfoDe: texto da falha (catálogo), ou um texto genérico se o id não existe.
func (c *Conjunto) InfoDe(id string) Falha {
	if f, ok := c.Catalogo[id]; ok {
		return f
	}
	return Falha{Sev: "info", Titulo: id}
}

// NormasDe: OWASP/PCI/LGPD da falha. Componentes contam como biblioteca desatualizada; Nuclei vai pela etiqueta.
func (c *Conjunto) NormasDe(id string, tags []string) *Norma {
	if n, ok := c.PorFalha[id]; ok {
		return &n
	}
	if strings.HasPrefix(id, "componente:") {
		if n, ok := c.PorFalha["lib_desatualizada"]; ok {
			return &n
		}
	}
	if !strings.HasPrefix(id, "nuclei:") {
		return nil
	}
	junto := strings.ToLower(strings.Join(tags, ","))
	for _, t := range c.TagsNuclei {
		if t.re.MatchString(junto) {
			n := t.Norma
			return &n
		}
	}
	return nil
}

type CVE struct {
	ID     string
	Sev    string
	Resumo string
	CVSS   any
}

var (
	reCVE        = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	reLinhaCVE   = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d{4,7}) \(([^)]+)\): (.+)$`)
	reCaracterID = regexp.MustCompile(`^(componente|nuclei):`)
)

// ReferenciasDe: CVEs (da info e, em componentes/Nuclei, também das evidências) e CWEs da falha.
func (c *Conjunto) ReferenciasDe(id string, cves []CVE, cwes []int, evidencias []string) ([]CVE, []int) {
	var ordem []string
	por := map[string]CVE{}
	pôr := func(x CVE) {
		x.ID = strings.ToUpper(x.ID)
		if _, ja := por[x.ID]; !ja {
			ordem = append(ordem, x.ID)
			por[x.ID] = x
		}
	}
	for _, x := range cves {
		if x.ID != "" {
			por[strings.ToUpper(x.ID)] = CVE{} // a info manda: substitui abaixo
			delete(por, strings.ToUpper(x.ID))
			pôr(x)
		}
	}
	if reCaracterID.MatchString(id) {
		for _, ev := range append([]string{id}, evidencias...) {
			for _, linha := range strings.Split(ev, "\n") {
				if m := reLinhaCVE.FindStringSubmatch(strings.TrimSpace(linha)); m != nil {
					pôr(CVE{ID: m[1], Sev: m[2], Resumo: m[3]})
					continue
				}
				for _, m := range reCVE.FindAllString(linha, -1) {
					pôr(CVE{ID: m})
				}
			}
		}
	}
	out := make([]CVE, 0, len(ordem))
	for _, k := range ordem {
		out = append(out, por[k])
	}
	vistos := map[int]bool{}
	var cw []int
	extra := c.CWE[id]
	if extra == 0 && strings.HasPrefix(id, "componente:") {
		extra = 1395
	}
	for _, n := range append(append([]int{}, cwes...), extra) {
		if n != 0 && !vistos[n] {
			vistos[n] = true
			cw = append(cw, n)
		}
	}
	return out, cw
}

// ---------- Serviços externos (servicos.json) ----------

type Servicos struct {
	Enderecos map[string]struct {
		URL      string `json:"url"`
		Variavel string `json:"variavel"`
	} `json:"enderecos"`
	EmissoresLogin map[string]string `json:"emissoresLogin"`
	Cloudflare     struct {
		IPv4 []string `json:"ipv4"`
		IPv6 []string `json:"ipv6"`
	} `json:"cloudflare"`
	// Projeto: o repositório da Sonda (atualizações, página do projeto no SARIF e links das mudanças).
	Projeto struct {
		Repositorio string `json:"repositorio"` // dono/nome
		Ramo        string `json:"ramo"`
		Pagina      string `json:"pagina"`
		Commit      string `json:"commit"` // {repositorio}, {sha}
	} `json:"projeto"`
	// IA: modelos, limites e instruções da inteligência artificial (Claude). Ver internal/ia.
	IA ServicoIA `json:"ia"`
	// Links: páginas públicas de referência abertas pelo relatório.
	Links struct {
		CVE string `json:"cve"` // {id}
		CWE string `json:"cwe"` // {numero}
	} `json:"links"`
}

// ModeloIA: um modelo que o administrador pode escolher. Reserva: aceita o modelo reserva do servidor quando
// o pedido é recusado pela política de uso (fallbacks "default" da API).
type ModeloIA struct {
	ID      string `json:"id"`
	Nome    string `json:"nome"`
	Reserva bool   `json:"reserva"`
}

// AnaliseProntaIA: um pedido pronto à IA sobre a varredura (botão no relatório; pode rodar em toda varredura).
type AnaliseProntaIA struct {
	ID         string `json:"id"`
	Titulo     string `json:"titulo"`
	Descricao  string `json:"descricao"`
	Instrucoes string `json:"instrucoes"`
}

// ProvedorIA: um serviço de IA que o administrador pode escolher. Protocolo "anthropic" (biblioteca oficial)
// ou "openai" (padrão /chat/completions). URL vazia: anthropic usa enderecos.anthropic; livre exige a URL na tela.
type ProvedorIA struct {
	ID        string `json:"id"`
	Nome      string `json:"nome"`
	Protocolo string `json:"protocolo"`
	URL       string `json:"url"`
	SemChave  bool   `json:"semChave,omitempty"`
	Livre     bool   `json:"livre,omitempty"`
	Chave     string `json:"chave"`  // onde criar a chave (dica da tela)
	Modelo    string `json:"modelo"` // exemplo mostrado no campo
}

// Protocolos de IA.
const (
	ProtocoloAnthropic = "anthropic"
	ProtocoloOpenAI    = "openai"
)

// ServicoIA: o bloco "ia" do servicos.json.
type ServicoIA struct {
	Provedores     []ProvedorIA      `json:"provedores"`
	Modelos        []ModeloIA        `json:"modelos"`
	Padrao         string            `json:"padrao"`
	MaxTriagem     int               `json:"maxTriagem"`
	MaxLocais      int               `json:"maxLocais"`
	MaxEvidencia   int               `json:"maxEvidencia"`
	TokensResposta int64             `json:"tokensResposta"`
	Esforco        string            `json:"esforco"`
	Analises       []AnaliseProntaIA `json:"analises"`
	Instrucoes     struct {
		Analise  string `json:"analise"` // contexto comum das análises prontas e da pergunta livre
		Triagem  string `json:"triagem"`
		Explicar string `json:"explicar"`
		Resumo   string `json:"resumo"`
	} `json:"instrucoes"`
}

// ProvedorIADe: o provedor com esse id ("" = anthropic, das configurações anteriores à 2.3).
func (s ServicoIA) ProvedorIADe(id string) (ProvedorIA, bool) {
	if id == "" {
		id = ProtocoloAnthropic
	}
	for _, p := range s.Provedores {
		if p.ID == id {
			return p, true
		}
	}
	return ProvedorIA{}, false
}

// ModeloIADe: o modelo com esse id (ok=false se não está na lista).
func (s ServicoIA) ModeloIADe(id string) (ModeloIA, bool) {
	for _, m := range s.Modelos {
		if m.ID == id {
			return m, true
		}
	}
	return ModeloIA{}, false
}

// ServicosExternos: servicos.json das regras em uso (embutido ou do pacote instalado).
func ServicosExternos() *Servicos { return demais().servicos }

// Endereco: a variável de ambiente do serviço, se definida; senão, o endereço do arquivo.
func Endereco(nome string) string {
	e, ok := ServicosExternos().Enderecos[nome]
	if !ok {
		panic("serviço desconhecido: " + nome)
	}
	if e.Variavel != "" {
		if v := os.Getenv(e.Variavel); v != "" {
			return v
		}
	}
	return e.URL
}
