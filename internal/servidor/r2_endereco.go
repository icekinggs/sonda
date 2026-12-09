package servidor

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Endereço e HTTPS: nome no DNS, certificado, porta e acesso só pela Cloudflare ----------

func init() { registrar(rotaEndereco) }

var (
	r2ReZona       = regexp.MustCompile(`^[a-z0-9-]+$`)
	r2ReTsigNome   = regexp.MustCompile(`^[a-z0-9._-]{1,200}$`)
	r2ReTsigSeg    = regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`)
	r2ReCfToken    = regexp.MustCompile(`^[A-Za-z0-9_-]{20,200}$`)
	r2RePontoFinal = regexp.MustCompile(`\.$`)
)

func (s *Servidor) r2PortaFalhou() *telas.PortaFalhou {
	var x telas.PortaFalhou
	if banco.LerJSON(filepath.Join(s.D.Dir, "porta-falhou.json"), &x) != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(s.D.Dir, "porta-falhou.json")); err != nil {
		return nil
	}
	return &x
}

func rotaEndereco(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	caminho, f := p.Caminho, p.F
	if !strings.HasPrefix(caminho, "/endereco") {
		return false
	}
	D := ganchoDominio
	direto := enderecoDireto(p.Req)
	tela := func(c telas.Ctx, status int, conferencia *telas.ConferenciaDNS) {
		s.D.Mu.RLock()
		porta, so := s.D.Config.Porta, s.D.Config.SoCloudflare
		s.D.Mu.RUnlock()
		o := telas.OpcoesEndereco{Porta: porta, HTTPS: s.HTTPS, IPs: []telas.IPMaquina{}, Conferencia: conferencia, Linux: runtime.GOOS == "linux",
			PortaFalhou: s.r2PortaFalhou(), SoCloudflare: so, ViaCloudflare: daCloudflare(direto) || ipLocal(direto)}
		if D != nil {
			o.D, o.IPs = D.Estado(), D.IPsDaMaquina()
		}
		s.D.Mu.RLock()
		html := telas.TelaEndereco(c, o)
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	comErro := func(m string) telas.Ctx { c := p.C; c.Erro = m; return c }

	if caminho == "/endereco/so-cloudflare" && f != nil {
		ligar := f.Get("ligar") == "1"
		// Só liga quem está chegando pela Cloudflare (ou pelo próprio servidor): assim ninguém se tranca do lado de fora.
		if ligar && !daCloudflare(direto) && !ipLocal(direto) {
			tela(comErro("Abra a Sonda pelo nome que passa pela Cloudflare para ligar isto."), 409, nil)
			return true
		}
		s.D.Mu.Lock()
		s.D.Config.SoCloudflare = ligar
		s.D.Mu.Unlock()
		s.D.SalvarConfig()
		detalhe, aviso := "desligado", "Desligado: a Sonda volta a aceitar acesso direto."
		if ligar {
			detalhe, aviso = "ligado", "Pronto: a Sonda agora só aceita conexões que venham da Cloudflare."
		}
		s.D.Auditar(p.U.Login, "so_cloudflare", detalhe, p.IP)
		c := p.C
		c.Aviso = aviso
		tela(c, 200, nil)
		return true
	}
	if D == nil {
		tela(p.C, 200, nil)
		return true
	}
	if caminho == "/endereco" && f == nil {
		tela(p.C, 200, nil)
		return true
	}
	if f == nil {
		return false
	}
	falhou := func(err error) { tela(comErro(err.Error()), 409, nil) }
	switch caminho {
	case "/endereco":
		dados, msg := s.r2LerEndereco(D, f)
		if msg != "" {
			c := comErro(msg)
			c.Form = r2FormMapa(f)
			tela(c, 400, nil)
			return true
		}
		if err := D.Configurar(dados); err != nil {
			falhou(err)
			return true
		}
		s.D.Auditar(p.U.Login, "endereco_configurado", dados.Nome+" · DNS: "+dados.DNSTipo+" · certificado: "+dados.CertTipo, p.IP)
		D.AplicarTudo(p.U.Login)
		s.Ir(w, "/endereco?ok=endereco")
	case "/endereco/conferir":
		conf, err := D.Conferir(p.Req.Context())
		if err != nil {
			falhou(err)
			return true
		}
		tela(p.C, 200, conf)
	case "/endereco/certificado":
		if err := D.GerarCertificado(p.U.Login); err != nil {
			falhou(err)
			return true
		}
		s.Ir(w, "/endereco")
	case "/endereco/continuar":
		if err := D.ContinuarGratuito(p.U.Login); err != nil {
			falhou(err)
			return true
		}
		s.Ir(w, "/endereco?ok=continuando")
	case "/endereco/cancelar":
		if err := D.CancelarManual(); err != nil {
			falhou(err)
			return true
		}
		s.Ir(w, "/endereco")
	case "/endereco/porta":
		s.r2TrocarPorta(w, p, D, tela)
	default:
		return false
	}
	return true
}

// r2TrocarPorta testa a porta nova antes de trocar; grava, reinicia nela e manda o navegador para lá.
func (s *Servidor) r2TrocarPorta(w http.ResponseWriter, p *Pedido, D Dominio, tela func(telas.Ctx, int, *telas.ConferenciaDNS)) {
	erro := func(m string, status int) { c := p.C; c.Erro = m; tela(c, status, nil) }
	nova, ok := r2Inteiro(p.F.Get("porta"))
	if !ok || nova < 1 || nova > 65535 {
		erro("Porta inválida. Use um número de 1 a 65535, como 443.", 400)
		return
	}
	s.D.Mu.RLock()
	antiga, host := s.D.Config.Porta, s.D.Config.Host
	s.D.Mu.RUnlock()
	ns := strconv.Itoa(nova)
	if nova == antiga {
		erro("A Sonda já está na porta "+ns+".", 400)
		return
	}
	if s.r2Rodando() > 0 {
		erro("Há varreduras rodando. Espere terminar para mudar a porta.", 409)
		return
	}
	if ganchoAtualizador == nil || !ganchoAtualizador.RodandoComInicializador() {
		erro(`A Sonda não está rodando como serviço (iniciar.js): mude "porta" no config.json e reinicie à mão.`, 409)
		return
	}
	switch problema := r2TestarPorta(host, nova); problema {
	case "":
	case "EADDRINUSE":
		dica := ""
		if nova == 443 {
			dica = " (no Windows, costuma ser o IIS ou outro site)"
		}
		erro("A porta "+ns+" já está em uso por outro programa nesta máquina"+dica+". Libere a porta ou escolha outra.", 409)
		return
	case "EACCES":
		dica := "Confira se outro programa bloqueia essa porta."
		if runtime.GOOS == "linux" {
			dica = `No Linux, portas abaixo de 1024 precisam de uma permissão no serviço: rode uma vez, no servidor, "sudo ./instalar-linux.sh" na pasta da Sonda (versão 1.6.0 ou mais nova) e tente de novo.`
		}
		erro("Sem permissão para abrir a porta "+ns+". "+dica, 409)
		return
	default:
		erro("Não consegui abrir a porta "+ns+" ("+problema+").", 409)
		return
	}
	s.D.Mu.Lock()
	s.D.Config.Porta, s.D.Config.PortaAnterior = nova, antiga
	s.D.Mu.Unlock()
	s.D.SalvarConfig()
	os.Remove(filepath.Join(s.D.Dir, "porta-falhou.json"))
	s.D.Auditar(p.U.Login, "porta_alterada", strconv.Itoa(antiga)+" → "+ns, p.IP)
	nome := r2ReHostPorta.ReplaceAllString(p.Req.Host, "")
	if !r2ReHostValido.MatchString(nome) {
		nome = "localhost"
		if est := D.Estado(); est != nil && est.Conf.Nome != "" {
			nome = est.Conf.Nome
		}
	}
	esquema, padrao := "http", 80
	if s.HTTPS {
		esquema, padrao = "https", 443
	}
	destino := esquema + "://" + nome
	if nova != padrao {
		destino += ":" + ns
	}
	destino += "/endereco"
	s.Responder(w, 200, telas.TelaMudandoPorta(p.C, telas.OpcoesMudandoPorta{Nova: nova, Antiga: antiga, Destino: destino}))
	if s.Sair != nil {
		time.AfterFunc(800*time.Millisecond, func() { s.Sair(Reiniciar) })
	}
}

// r2TestarPorta: "" se a porta abre; senão o código do erro (EADDRINUSE, EACCES ou a mensagem).
func r2TestarPorta(host string, porta int) string {
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(porta)))
	if err == nil {
		ln.Close()
		return ""
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch {
		case errno == syscall.EADDRINUSE || errno == 10048: // 10048: WSAEADDRINUSE no Windows
			return "EADDRINUSE"
		case errno == syscall.EACCES || errno == 10013: // 10013: WSAEACCES no Windows
			return "EACCES"
		}
	}
	return err.Error()
}

// r2LerEndereco: campos da tela Endereço e HTTPS → configuração validada, ou a mensagem de erro.
func (s *Servidor) r2LerEndereco(D Dominio, f *Form) (DadosEndereco, string) {
	var x DadosEndereco
	est := D.Estado()
	conf := telas.ConfDominio{}
	var portasProxy []int
	if est != nil {
		conf, portasProxy = est.Conf, est.PortasProxyCloudflare
	}
	ipv4 := func(t string) bool { a, err := netip.ParseAddr(t); return err == nil && a.Is4() }
	nome := r2RePontoFinal.ReplaceAllString(strings.ToLower(strings.TrimSpace(f.Get("nome"))), "")
	if !D.NomeValido(nome) {
		return x, "Informe um nome completo, como sonda.empresa.com.br."
	}
	ipCampo := f.Get("ip")
	if ipCampo == "" {
		ipCampo = "auto"
	}
	ipAuto := ipCampo == "auto"
	ipDado := ipCampo
	if ipCampo == "outro" {
		ipDado = strings.TrimSpace(f.Get("ipOutro"))
	}
	if !ipAuto && !ipv4(ipDado) {
		return x, "Informe o IP desta máquina (IPv4, como 192.168.0.50)."
	}
	dnsTipo := f.Get("dnsTipo")
	if dnsTipo != "empresa" && dnsTipo != "cloudflare" && dnsTipo != "manual" {
		dnsTipo = "manual"
	}
	dnsServidor := strings.TrimSpace(f.Get("dnsServidor"))
	portaTexto := f.Get("dnsPorta")
	if portaTexto == "" {
		portaTexto = "53"
	}
	dnsPorta, portaOK := r2Inteiro(portaTexto)
	if (dnsTipo == "empresa" || dnsServidor != "") && !ipv4(dnsServidor) {
		return x, "Informe o IP do servidor DNS (IPv4, como 192.168.0.10)."
	}
	if !portaOK || dnsPorta < 1 || dnsPorta > 65535 {
		return x, "Porta do servidor DNS inválida."
	}
	dnsZona := r2RePontoFinal.ReplaceAllString(strings.ToLower(strings.TrimSpace(f.Get("dnsZona"))), "")
	if dnsZona != "" && !(D.NomeValido(dnsZona) || r2ReZona.MatchString(dnsZona)) {
		return x, "Zona inválida. Exemplo: empresa.com.br"
	}
	if dnsZona != "" && nome != dnsZona && !strings.HasSuffix(nome, "."+dnsZona) {
		return x, "O nome " + nome + " não fica dentro da zona " + dnsZona + "."
	}
	tsigNome := strings.ToLower(strings.TrimSpace(f.Get("tsigNome")))
	tsigSegredo := strings.TrimSpace(f.Get("tsigSegredo"))
	tsigAlg := f.Get("tsigAlg")
	if tsigAlg != "hmac-sha256" && tsigAlg != "hmac-sha512" && tsigAlg != "hmac-sha1" {
		tsigAlg = "hmac-sha256"
	}
	if tsigNome != "" && !r2ReTsigNome.MatchString(tsigNome) {
		return x, "Nome da chave TSIG inválido."
	}
	if tsigSegredo != "" && !r2ReTsigSeg.MatchString(tsigSegredo) {
		return x, "O segredo da chave TSIG precisa estar em base64, como no arquivo da chave."
	}
	if tsigNome != "" && tsigSegredo == "" && (conf.DNS == nil || conf.DNS.TsigSegredo == "") {
		return x, "Informe o segredo da chave TSIG."
	}
	certTipo := f.Get("certTipo")
	if certTipo != "proprio" && certTipo != "gratuito" && certTipo != "cloudflare" {
		certTipo = "proprio"
	}
	validacao := f.Get("validacao")
	if validacao != "cloudflare" && validacao != "empresa" && validacao != "manual" {
		validacao = "manual"
	}
	email := cortarJS(strings.TrimSpace(f.Get("email")), 120)
	if email != "" && !r2ReEmailSimples.MatchString(email) {
		return x, "E-mail inválido."
	}
	if certTipo == "gratuito" && D.SoInterno(nome) {
		return x, "O Let's Encrypt só emite para domínios públicos. " + nome + " é um nome interno: use o certificado próprio."
	}
	if certTipo == "gratuito" && validacao == "empresa" && dnsTipo != "empresa" {
		return x, `Para validar pelo DNS da empresa, escolha também "Servidor DNS da empresa" em onde criar o registro.`
	}
	if certTipo == "cloudflare" && dnsTipo != "cloudflare" {
		return x, "O proxy da Cloudflare só funciona com o registro criado na Cloudflare. Escolha Cloudflare em onde criar o registro."
	}
	s.D.Mu.RLock()
	porta := s.D.Config.Porta
	s.D.Mu.RUnlock()
	if certTipo == "cloudflare" && !r2ContemInt(portasProxy, porta) {
		lista := make([]string, len(portasProxy))
		for i, n := range portasProxy {
			lista[i] = strconv.Itoa(n)
		}
		return x, "O proxy da Cloudflare só repassa as portas " + strings.Join(lista, ", ") + ". A Sonda está na porta " + strconv.Itoa(porta) + "."
	}
	cfToken := ""
	for _, t := range f.Campos["cfToken"] {
		if t = strings.TrimSpace(t); t != "" {
			cfToken = t
			break
		}
	}
	if cfToken != "" && !r2ReCfToken.MatchString(cfToken) {
		return x, "Token da Cloudflare inválido."
	}
	usaCf := dnsTipo == "cloudflare" || certTipo == "cloudflare" || (certTipo == "gratuito" && validacao == "cloudflare")
	if usaCf && cfToken == "" && conf.CfToken == "" {
		return x, "Informe o token de API da Cloudflare."
	}
	ip := ""
	if !ipAuto {
		ip = ipDado
	}
	return DadosEndereco{Nome: nome, IP: ip, IPAuto: ipAuto, DNSTipo: dnsTipo, DNSServidor: dnsServidor, DNSPorta: dnsPorta, DNSZona: dnsZona,
		TsigNome: tsigNome, TsigSegredo: tsigSegredo, TsigAlg: tsigAlg, CfToken: cfToken, CertTipo: certTipo, Email: email,
		Validacao: validacao, Teste: f.Get("teste") == "1"}, ""
}

func r2ContemInt(l []int, n int) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}
