package dominio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Estado e tarefas (o que a tela Endereço e HTTPS usa) ----------
// dados/dominio.json guarda a configuração; segredos (token da Cloudflare, chave TSIG, conta ACME) vão cifrados.
// O certificado em uso fica em dados/tls-sonda/ (cert.pem e chave.pem) e tem prioridade sobre o "https"
// do config.json do instalador. Nomes e formatos iguais aos da versão em JavaScript.

const (
	arquivoConf = "dominio.json"
	pastaTLS    = "tls-sonda"
)

// Certificado: o certificado em uso (conf.certificado).
type Certificado struct {
	Ativo        bool     `json:"ativo"`
	Tipo         string   `json:"tipo"`
	Emissor      string   `json:"emissor"`
	Nomes        []string `json:"nomes"`
	ValidoDe     string   `json:"validoDe"`
	ValidoAte    string   `json:"validoAte"`
	Autoassinado bool     `json:"autoassinado"`
	Em           string   `json:"em"`
}

// Conf: o dominio.json.
type Conf struct {
	Nome        string            `json:"nome,omitempty"`
	IP          string            `json:"ip,omitempty"`
	IPAuto      *bool             `json:"ipAuto,omitempty"`
	CfToken     string            `json:"cfToken,omitempty"` // cifrado
	DNS         *telas.DNSDominio `json:"dns,omitempty"`     // tsigSegredo cifrado
	Cert        *telas.CertPedido `json:"cert,omitempty"`
	Apontado    *telas.Apontado   `json:"apontado,omitempty"`
	Certificado *Certificado      `json:"certificado,omitempty"`
	ContaAcme   string            `json:"contaAcme,omitempty"` // chave da conta ACME, cifrada
}

// Configuracao: o que veio da tela (mesmos campos do servidor.DadosEndereco). Segredo "" mantém o salvo.
type Configuracao struct {
	Nome        string
	IP          string
	IPAuto      bool
	DNSTipo     string
	DNSServidor string
	DNSPorta    int
	DNSZona     string
	TsigNome    string
	TsigSegredo string
	TsigAlg     string
	CfToken     string
	CertTipo    string
	Email       string
	Validacao   string
	Teste       bool
}

// Opcoes: de onde o módulo lê e para onde escreve.
type Opcoes struct {
	Dir     string
	Cofre   *banco.Cofre
	Auditar func(quem, acao, detalhe string) // nil = não registra
	Local   func() *time.Location            // fuso das datas nas mensagens; nil = o da máquina
}

// Modulo: o dominio.js de uma pasta de dados.
type Modulo struct {
	o        Opcoes
	mu       sync.Mutex
	conf     Conf
	tarefa   tarefa
	aoTrocar func(cert, chave []byte)
}

// tarefa em andamento (apontar, gerar, renovar): a tela mostra a fase e se atualiza sozinha.
type tarefa struct {
	rodando, aguardando bool
	fase, erro, ok      string
	registros           []RegistroTXT
	pedido              *Pedido
}

// Abrir lê o dominio.json (se não existir ou não abrir, começa vazio, como o JS).
func Abrir(o Opcoes) *Modulo {
	if o.Auditar == nil {
		o.Auditar = func(string, string, string) {}
	}
	if o.Local == nil {
		o.Local = func() *time.Location { return time.Local }
	}
	m := &Modulo{o: o}
	if banco.LerJSON(filepath.Join(o.Dir, arquivoConf), &m.conf) != nil {
		m.conf = Conf{}
	}
	return m
}

// Conf: cópia rasa do que está salvo.
func (m *Modulo) Conf() Conf {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conf
}

func (m *Modulo) salvar() error {
	b, err := banco.JSONRecuado(m.conf)
	if err != nil {
		return err
	}
	return banco.GravarBytes(filepath.Join(m.o.Dir, arquivoConf), b, 0o600)
}

func (m *Modulo) cifrar(s string) string { return m.o.Cofre.Cifrar(s) }

func (m *Modulo) decifrar(s string) (string, error) { return m.o.Cofre.Decifrar(s) }

// PortasProxyCloudflare: as portas que o proxy da Cloudflare repassa.
func PortasProxyCloudflare() []int { return regras.RegrasDominio().PortasProxyCloudflare }

// Estado: o conf, a tarefa e as portas do proxy, no formato da tela.
func (m *Modulo) Estado() telas.EstadoDominio {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.conf
	tc := telas.ConfDominio{Nome: c.Nome, IP: c.IP, IPAuto: c.IPAuto, Apontado: c.Apontado, DNS: c.DNS, Cert: c.Cert, CfToken: c.CfToken}
	if c.Certificado != nil {
		tc.Certificado = &telas.CertInstalado{Ativo: c.Certificado.Ativo, Tipo: c.Certificado.Tipo, Emissor: c.Certificado.Emissor,
			ValidoAte: c.Certificado.ValidoAte, Nomes: c.Certificado.Nomes}
	}
	t := m.tarefa
	tt := telas.TarefaDominio{Rodando: t.rodando, Aguardando: t.aguardando, Fase: t.fase, Erro: t.erro, Ok: t.ok}
	for _, r := range t.registros {
		tt.Registros = append(tt.Registros, telas.RegistroTXT{Nome: r.Nome, Valor: r.Valor})
	}
	return telas.EstadoDominio{Conf: tc, Tarefa: tt, PortasProxyCloudflare: PortasProxyCloudflare()}
}

// TLSAtual: o certificado próprio do domínio em PEM, se houver um ativo.
func (m *Modulo) TLSAtual() (cert, chave []byte, ok bool) {
	m.mu.Lock()
	ativo := m.conf.Certificado != nil && m.conf.Certificado.Ativo
	m.mu.Unlock()
	if !ativo {
		return nil, nil, false
	}
	cert, err1 := os.ReadFile(filepath.Join(m.o.Dir, pastaTLS, "cert.pem"))
	chave, err2 := os.ReadFile(filepath.Join(m.o.Dir, pastaTLS, "chave.pem"))
	if err1 != nil || err2 != nil {
		return nil, nil, false
	}
	return cert, chave, true
}

// QuandoTrocarCertificado: chamado com o certificado novo assim que ele é instalado.
func (m *Modulo) QuandoTrocarCertificado(fn func(cert, chave []byte)) {
	m.mu.Lock()
	m.aoTrocar = fn
	m.mu.Unlock()
}

var nomesTipo = map[string]string{"proprio": "Próprio", "gratuito": "Let's Encrypt", "cloudflare": "Próprio, atrás do proxy da Cloudflare"}

func (m *Modulo) instalarCertificado(cert, chave, tipo, quem string) error {
	info, err := LerCertificado(cert)
	if err != nil {
		return err
	}
	pasta := filepath.Join(m.o.Dir, pastaTLS)
	if err := os.MkdirAll(pasta, 0o700); err != nil {
		return err
	}
	if err := banco.GravarBytes(filepath.Join(pasta, "chave.pem"), []byte(chave), 0o600); err != nil {
		return err
	}
	if err := banco.GravarBytes(filepath.Join(pasta, "cert.pem"), []byte(cert), 0o600); err != nil {
		return err
	}
	m.mu.Lock()
	m.conf.Certificado = &Certificado{Ativo: true, Tipo: tipo, Emissor: info.Emissor, Nomes: info.Nomes, ValidoDe: info.ValidoDe,
		ValidoAte: info.ValidoAte, Autoassinado: info.Autoassinado, Em: banco.AgoraISO()}
	err = m.salvar()
	aoTrocar := m.aoTrocar
	m.mu.Unlock()
	if err != nil {
		return err
	}
	m.o.Auditar(quem, "certificado_instalado", nomesTipo[tipo]+": "+strings.Join(info.Nomes, ", ")+" (vale até "+info.ValidoAte[:10]+")")
	if aoTrocar != nil {
		aoTrocar([]byte(cert), []byte(chave))
	}
	return nil
}

// provedor: onde criar o registro (nil = manual).
func (m *Modulo) provedor(tipo string) (Provedor, error) {
	m.mu.Lock()
	c := m.conf
	m.mu.Unlock()
	switch tipo {
	case "cloudflare":
		if c.CfToken == "" {
			return nil, errors.New("Informe o token da Cloudflare.")
		}
		t, err := m.decifrar(c.CfToken)
		if err != nil {
			return nil, err
		}
		return &Cloudflare{Token: t}, nil
	case "empresa":
		d := telas.DNSDominio{}
		if c.DNS != nil {
			d = *c.DNS
		}
		e := &DNSEmpresa{Servidor: d.Servidor, Porta: d.Porta, Zona: d.Zona}
		if e.Porta == 0 {
			e.Porta = 53
		}
		if d.TsigNome != "" {
			s, err := m.decifrar(d.TsigSegredo)
			if err != nil {
				return nil, err
			}
			e.Tsig = &Tsig{Nome: d.TsigNome, Segredo: s, Algoritmo: d.TsigAlg}
		}
		return e, nil
	}
	return nil, nil // manual
}

// IPEscolhido: o IP para onde o nome aponta (o primeiro da máquina, no automático).
func (m *Modulo) IPEscolhido() string {
	m.mu.Lock()
	auto, ip := m.conf.IPAuto != nil && *m.conf.IPAuto, m.conf.IP
	m.mu.Unlock()
	if auto {
		if l := IPsDaMaquina(); len(l) > 0 {
			return l[0].IP
		}
	}
	return ip
}

// Configurar salva o que veio da tela (sem executar nada).
func (m *Modulo) Configurar(n Configuracao) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	segredo := func(v, atual string) string {
		if v != "" {
			return m.cifrar(v)
		}
		return atual
	}
	c := &m.conf
	c.Nome, c.IP = n.Nome, n.IP
	auto := n.IPAuto
	c.IPAuto = &auto
	c.CfToken = segredo(n.CfToken, c.CfToken)
	porta := n.DNSPorta
	if porta == 0 {
		porta = 53
	}
	dns := &telas.DNSDominio{Tipo: n.DNSTipo, Servidor: n.DNSServidor, Porta: porta, Zona: n.DNSZona, TsigNome: n.TsigNome, TsigAlg: n.TsigAlg}
	if n.TsigNome != "" {
		atual := ""
		if c.DNS != nil {
			atual = c.DNS.TsigSegredo
		}
		dns.TsigSegredo = segredo(n.TsigSegredo, atual)
	}
	c.DNS = dns
	c.Cert = &telas.CertPedido{Tipo: n.CertTipo, Email: n.Email, Validacao: n.Validacao, Teste: n.Teste}
	return m.salvar()
}

// emSegundoPlano: uma tarefa por vez; a tela acompanha a fase.
func (m *Modulo) emSegundoPlano(nome string, fn func(f func(string)) (string, error)) error {
	m.mu.Lock()
	if m.tarefa.rodando {
		m.mu.Unlock()
		return errors.New("Já existe uma tarefa em andamento. Espere terminar.")
	}
	m.tarefa.rodando, m.tarefa.fase, m.tarefa.erro, m.tarefa.ok, m.tarefa.registros = true, nome, "", "", nil
	m.mu.Unlock()
	go func() {
		ok, err := fn(func(fase string) { m.mu.Lock(); m.tarefa.fase = fase; m.mu.Unlock() })
		m.mu.Lock()
		if err != nil {
			m.tarefa.erro = err.Error()
		} else {
			m.tarefa.ok = ok
		}
		m.tarefa.rodando, m.tarefa.fase = false, ""
		m.mu.Unlock()
	}()
	return nil
}

// ApontarAgora cria ou atualiza o registro A do nome apontando para o IP desta máquina.
func (m *Modulo) ApontarAgora(ctx context.Context, quem string) (string, error) {
	ip := m.IPEscolhido()
	m.mu.Lock()
	c := m.conf
	m.mu.Unlock()
	tipo := ""
	if c.DNS != nil {
		tipo = c.DNS.Tipo
	}
	p, err := m.provedor(tipo)
	if err != nil {
		return "", err
	}
	if p == nil {
		return "", errors.New("No modo manual, quem cria o registro é você. Depois use Conferir.")
	}
	proxy := c.Cert != nil && c.Cert.Tipo == "cloudflare"
	if err := p.Apontar(ctx, c.Nome, ip, proxy); err != nil {
		return "", err
	}
	m.mu.Lock()
	m.conf.Apontado = &telas.Apontado{IP: ip, Em: banco.AgoraISO(), Proxy: proxy}
	err = m.salvar()
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	extra, fim := "", ""
	if proxy {
		extra, fim = ", proxy da Cloudflare ligado", " pelo proxy da Cloudflare"
	}
	m.o.Auditar(quem, "dns_apontado", c.Nome+" → "+ip+" ("+p.Descricao()+extra+")")
	return c.Nome + " agora aponta para " + ip + fim + ".", nil
}

// Apontar: o ApontarAgora em segundo plano.
func (m *Modulo) Apontar(quem string) error {
	nome := m.Conf().Nome
	return m.emSegundoPlano("Atualizando o DNS", func(f func(string)) (string, error) {
		f("Criando o registro de " + nome)
		return m.ApontarAgora(context.Background(), quem)
	})
}

// Conferir: o que os servidores DNS respondem hoje para o nome.
func (m *Modulo) Conferir(ctx context.Context) telas.ConferenciaDNS {
	c := m.Conf()
	var empresa []string
	if c.DNS != nil && c.DNS.Servidor != "" {
		empresa = Consultar(ctx, []string{c.DNS.Servidor}, c.Nome, "A")
	}
	return telas.ConferenciaDNS{Empresa: empresa, Publico: Consultar(ctx, DNSPublicos(), c.Nome, "A"), Esperado: m.IPEscolhido()}
}

func (m *Modulo) nomesCertificado() []string {
	host, _ := os.Hostname()
	vistos := map[string]bool{}
	out := []string{}
	for _, n := range []string{m.Conf().Nome, strings.ToLower(host), "localhost", m.IPEscolhido()} {
		if n == "" || vistos[n] {
			continue
		}
		vistos[n] = true
		if ehIPv4(n) || NomeValido(n) || n == "localhost" {
			out = append(out, n)
		}
	}
	return out
}

func (m *Modulo) fluxoProprio(tipo, quem string, f func(string)) (string, error) {
	f("Gerando o certificado próprio")
	cert, chave, err := Autoassinado(m.nomesCertificado(), 0)
	if err != nil {
		return "", err
	}
	if err := m.instalarCertificado(cert, chave, tipo, quem); err != nil {
		return "", err
	}
	if tipo == "cloudflare" {
		f("Ligando o proxy da Cloudflare")
		if _, err := m.ApontarAgora(context.Background(), quem); err != nil {
			return "", err
		}
		return `Certificado próprio instalado e proxy da Cloudflare ligado. Na Cloudflare, deixe o modo SSL/TLS em "Full".`, nil
	}
	return "Certificado próprio instalado. O navegador vai avisar que ele não é reconhecido: é esperado.", nil
}

// contaAcme: a chave da conta ACME (criada na primeira vez, guardada cifrada).
func (m *Modulo) contaAcme() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.conf.ContaAcme == "" {
		m.conf.ContaAcme = m.cifrar(ChavePem(NovaChave()))
		if err := m.salvar(); err != nil {
			return "", err
		}
	}
	return m.decifrar(m.conf.ContaAcme)
}

// DiretorioAcme: SONDA_ACME (testes) ou o de produção/teste do servicos.json.
func (m *Modulo) DiretorioAcme() string {
	if v := os.Getenv("SONDA_ACME"); v != "" {
		return v
	}
	if c := m.Conf().Cert; c != nil && c.Teste {
		return regras.Endereco("acmeTeste")
	}
	return regras.Endereco("acmeProducao")
}

// servidoresValidacao: onde conferir se o TXT já apareceu (SONDA_DNS_VALIDACAO, separados por vírgula, nos testes).
func servidoresValidacao() []string {
	var l []string
	for _, s := range strings.Split(os.Getenv("SONDA_DNS_VALIDACAO"), ",") {
		if s != "" {
			l = append(l, s)
		}
	}
	if len(l) == 0 {
		return DNSPublicos()
	}
	return l
}

// fluxoGratuito: Let's Encrypt validado pelo DNS. Com Cloudflare ou DNS da empresa, vai sozinho até o fim;
// no manual, para em "aguardando" mostrando os TXT, e segue com ContinuarGratuito.
func (m *Modulo) fluxoGratuito(quem string, f func(string)) (string, error) {
	f("Pedindo o certificado ao Let's Encrypt")
	conta, err := m.contaAcme()
	if err != nil {
		return "", err
	}
	c := m.Conf()
	email, validacao := "", ""
	if c.Cert != nil {
		email, validacao = c.Cert.Email, c.Cert.Validacao
	}
	pedido, err := PedirCertificado(context.Background(), m.DiretorioAcme(), email, conta, []string{c.Nome})
	if err != nil {
		return "", err
	}
	p, err := m.provedor(validacao)
	if err != nil {
		return "", err
	}
	if p == nil {
		m.mu.Lock()
		m.tarefa.pedido, m.tarefa.registros, m.tarefa.aguardando = pedido, pedido.Registros, true
		m.mu.Unlock()
		return "", nil
	}
	return m.concluirPedido(pedido, p, f, quem)
}

func (m *Modulo) concluirPedido(pedido *Pedido, p Provedor, f func(string), quem string) (msg string, err error) {
	ctx := context.Background()
	type criado struct{ nome, id string }
	var criados []criado
	defer func() {
		for _, c := range criados {
			p.RemoverTxt(ctx, c.nome, c.id)
		}
	}()
	defer func() {
		if err != nil {
			m.o.Auditar(quem, "certificado_falhou", cortar(err.Error(), 200))
		}
	}()
	if p != nil {
		for _, r := range pedido.Registros {
			f("Criando o TXT " + r.Nome)
			id, err := p.IncluirTxt(ctx, r.Nome, r.Valor)
			if err != nil {
				return "", err
			}
			criados = append(criados, criado{r.Nome, id})
		}
	}
	limite := 120 * time.Second
	if p != nil {
		limite = 300 * time.Second
	}
	if len(pedido.Registros) > 0 && !EsperarTxt(ctx, servidoresValidacao(), pedido.Registros, f, limite) {
		dica := "Confira se ele foi criado no DNS público do domínio e tente de novo em alguns minutos."
		if p != nil {
			dica = "Confira se a zona é a pública."
		}
		return "", errors.New("O registro TXT " + pedido.Registros[0].Nome + " ainda não aparece no DNS público. " + dica)
	}
	cert, chave, err := pedido.Concluir(ctx, f)
	if err != nil {
		return "", err
	}
	if err := m.instalarCertificado(cert, chave, "gratuito", quem); err != nil {
		return "", err
	}
	ate := ""
	if t, err := time.Parse(time.RFC3339, m.Conf().Certificado.ValidoAte); err == nil {
		ate = t.In(m.o.Local()).Format("02/01/2006")
	}
	fim := ""
	if p == nil {
		fim = " (no modo manual, a Sonda avisa quando for a hora de renovar)"
	}
	return "Certificado do Let's Encrypt instalado. Vale até " + ate + " e é renovado sozinho" + fim + ".", nil
}

func cortar(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func (m *Modulo) gerar(quem string, f func(string)) (string, error) {
	c := m.Conf()
	tipo := "proprio"
	if c.Cert != nil && c.Cert.Tipo != "" {
		tipo = c.Cert.Tipo
	}
	if tipo == "gratuito" {
		return m.fluxoGratuito(quem, f)
	}
	return m.fluxoProprio(tipo, quem, f)
}

// AplicarTudo: aponta o nome (se o DNS for automático) e gera o certificado escolhido, em segundo plano.
func (m *Modulo) AplicarTudo(quem string) error {
	return m.emSegundoPlano("Aplicando", func(f func(string)) (string, error) {
		c := m.Conf()
		var msgs []string
		if (c.DNS == nil || c.DNS.Tipo != "manual") && (c.Cert == nil || c.Cert.Tipo != "cloudflare") {
			f("Apontando " + c.Nome)
			r, err := m.ApontarAgora(context.Background(), quem)
			if err != nil {
				return "", err
			}
			msgs = append(msgs, r)
		}
		r, err := m.gerar(quem, f)
		if err != nil {
			return "", err
		}
		if r != "" {
			msgs = append(msgs, r)
		}
		return strings.Join(msgs, " "), nil
	})
}

// GerarCertificado: só o certificado, em segundo plano.
func (m *Modulo) GerarCertificado(quem string) error {
	return m.emSegundoPlano("Gerando o certificado", func(f func(string)) (string, error) { return m.gerar(quem, f) })
}

// ContinuarGratuito: no modo manual, depois de criar o TXT, confere e pede o certificado.
func (m *Modulo) ContinuarGratuito(quem string) error {
	m.mu.Lock()
	pedido := m.tarefa.pedido
	if pedido == nil {
		m.mu.Unlock()
		return errors.New("O pedido expirou. Comece de novo.")
	}
	m.tarefa.aguardando, m.tarefa.pedido = false, nil
	m.mu.Unlock()
	return m.emSegundoPlano("Conferindo o TXT", func(f func(string)) (string, error) { return m.concluirPedido(pedido, nil, f, quem) })
}

// CancelarManual: desiste do pedido que esperava o TXT criado à mão.
func (m *Modulo) CancelarManual() {
	m.mu.Lock()
	m.tarefa.aguardando, m.tarefa.pedido, m.tarefa.registros = false, nil, nil
	m.mu.Unlock()
}

func diasAte(iso string) (float64, bool) {
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return 0, false
	}
	return time.Until(t).Hours() / 24, true
}

// Rotina: renova o gratuito perto do fim e reaponta o DNS se o IP da máquina mudou.
func (m *Modulo) Rotina() {
	m.mu.Lock()
	c, ocupado := m.conf, m.tarefa.rodando || m.tarefa.aguardando
	m.mu.Unlock()
	if ocupado || c.Nome == "" {
		return
	}
	if cc := c.Certificado; cc != nil && cc.Tipo == "gratuito" && (c.Cert == nil || c.Cert.Validacao != "manual") {
		if dias, ok := diasAte(cc.ValidoAte); ok && dias < float64(regras.RegrasDominio().DiasParaRenovar) {
			m.GerarCertificado("sonda")
			return
		}
	}
	if c.Apontado != nil && (c.DNS == nil || c.DNS.Tipo != "manual") && c.IPAuto != nil && *c.IPAuto {
		if ip := m.IPEscolhido(); ip != "" && ip != c.Apontado.IP {
			m.Apontar("sonda")
		}
	}
}

// RenovacaoManualPendente: o gratuito validado à mão está perto de vencer (a Sonda avisa o administrador).
func (m *Modulo) RenovacaoManualPendente() (validoAte string, pendente bool) {
	c := m.Conf()
	if c.Certificado == nil || c.Certificado.Tipo != "gratuito" || c.Cert == nil || c.Cert.Validacao != "manual" {
		return "", false
	}
	dias, ok := diasAte(c.Certificado.ValidoAte)
	if !ok || dias >= float64(regras.RegrasDominio().DiasParaRenovar) {
		return "", false
	}
	return c.Certificado.ValidoAte, true
}

// TemCertificadoProprioAtivo: há certificado do domínio instalado e ativo.
func (m *Modulo) TemCertificadoProprioAtivo() bool {
	_, err := os.Stat(filepath.Join(m.o.Dir, pastaTLS, "cert.pem"))
	c := m.Conf()
	return err == nil && c.Certificado != nil && c.Certificado.Ativo
}
