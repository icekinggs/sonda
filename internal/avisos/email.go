package avisos

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Email: o servidor SMTP e os destinatários (Para: "a@x, b@x"). Senha já decifrada.
type Email struct {
	Servidor  string
	Porta     int
	Seguranca string // starttls | tls | nenhuma
	Usuario   string
	Senha     string
	De        string
	Para      string
	Inseguro  bool // aceita certificado interno (não confere)
}

var (
	reSeparaEmails = regexp.MustCompile(`[,;` + espacoJS + `]+`)
	reFimResposta  = regexp.MustCompile(`^\d{3}(?: |$)`)
	reStarttls     = regexp.MustCompile(`(?im)^STARTTLS\b`)
	reAuth         = regexp.MustCompile(`(?im)^AUTH[ =](.*)$`)
	rePlain        = regexp.MustCompile(`(?i)\bPLAIN\b`)
	reLogin        = regexp.MustCompile(`(?i)\bLOGIN\b`)
	reCertificado  = regexp.MustCompile(`(?i)certificate|self.signed|unable to verify|altnames|x509`)
	reVersaoTLS    = regexp.MustCompile(`(?i)wrong version number|packet length|first record does not look like a TLS handshake|record overflow`)
	reASCII        = regexp.MustCompile(`^[\x20-\x7e]*$`)
)

// SepararEmails: "a@x, b@x; c@x" → lista, sem vazios.
func SepararEmails(t string) []string {
	var out []string
	for _, p := range reSeparaEmails.Split(t, -1) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

type resposta struct {
	codigo int
	texto  string
}

// conexaoSmtp: lê as respostas do servidor (uma resposta pode ter várias linhas: "250-..." e a última "250 ...").
type conexaoSmtp struct {
	c net.Conn
	r *bufio.Reader
}

func (s *conexaoSmtp) proxima() (resposta, error) {
	var linhas []string
	total := 0
	for {
		s.c.SetReadDeadline(time.Now().Add(20 * time.Second))
		l, err := s.r.ReadString('\n')
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return resposta{}, &erroRede{"ETIMEDOUT", err}
			}
			if strings.Contains(err.Error(), "EOF") {
				return resposta{}, errors.New("O servidor de e-mail fechou a conexão.")
			}
			return resposta{}, err
		}
		total += len(l)
		if total > 1e6 {
			return resposta{}, errors.New("Resposta grande demais do servidor de e-mail.")
		}
		if !strings.HasSuffix(l, "\r\n") {
			continue // linha sem \r\n: o JavaScript também só separa por \r\n
		}
		l = strings.TrimSuffix(l, "\r\n")
		linhas = append(linhas, l)
		if reFimResposta.MatchString(l) {
			break
		}
	}
	cod, _ := strconv.Atoi(linhas[len(linhas)-1][:3])
	textos := make([]string, len(linhas))
	for i, l := range linhas {
		if len(l) > 4 {
			textos[i] = l[4:]
		}
	}
	return resposta{cod, strings.Join(textos, "\n")}, nil
}

type erroRede struct {
	codigo string
	err    error
}

func (e *erroRede) Error() string { return e.err.Error() }
func (e *erroRede) Unwrap() error { return e.err }

func explicarSmtp(err error, cfg Email) string {
	onde := cfg.Servidor + ":" + strconv.Itoa(cfg.Porta)
	codigo := ""
	var er *erroRede
	if errors.As(err, &er) {
		codigo = er.codigo
	} else {
		var op *net.OpError
		var dns *net.DNSError
		if errors.As(err, &dns) || errors.As(err, &op) {
			codigo = CodigoRede(err)
		}
	}
	switch codigo {
	case "ENOTFOUND":
		return `Não achei o servidor de e-mail "` + cfg.Servidor + `" no DNS.`
	case "ECONNREFUSED":
		return "O servidor " + onde + " recusou a conexão. Confira o endereço e a porta."
	case "ETIMEDOUT", "TimeoutError", "ECONNRESET":
		return "O servidor " + onde + " não respondeu. Confira a porta e se o firewall libera a saída da Sonda para ele."
	}
	m := err.Error()
	if reCertificado.MatchString(m) {
		return "O certificado do servidor de e-mail não foi aceito (" + m + `). Se ele usa certificado interno da empresa, marque "Aceitar certificado interno".`
	}
	if reVersaoTLS.MatchString(m) {
		return "A criptografia escolhida não bate com a porta. Normalmente: porta 587 = STARTTLS; porta 465 = TLS direto."
	}
	return m
}

func b64(t string) string { return base64.StdEncoding.EncodeToString([]byte(t)) }

func cabecalhoUtf8(t string) string {
	if reASCII.MatchString(t) {
		return t
	}
	return "=?UTF-8?B?" + b64(t) + "?="
}

// EnviarEmail manda a mensagem por SMTP (STARTTLS, TLS direto ou sem criptografia, com ou sem login).
func EnviarEmail(cfg Email, m Mensagem) (erro error) {
	para := SepararEmails(cfg.Para)
	if len(para) == 0 {
		return errors.New("Informe pelo menos um destinatário.")
	}
	for _, e := range append([]string{cfg.De}, para...) {
		if !EmailValido(e) {
			return errors.New("E-mail inválido: " + e)
		}
	}
	if cfg.Usuario != "" && cfg.Seguranca == "nenhuma" {
		return errors.New("Sem criptografia, a senha do e-mail iria aberta pela rede. Use STARTTLS ou TLS.")
	}
	nomeServidor := cfg.Servidor
	cfgTLS := &tls.Config{ServerName: nomeServidor, InsecureSkipVerify: cfg.Inseguro}
	endereco := net.JoinHostPort(cfg.Servidor, strconv.Itoa(cfg.Porta))
	discador := &net.Dialer{Timeout: 20 * time.Second}
	var c net.Conn
	var err error
	if cfg.Seguranca == "tls" {
		c, err = tls.DialWithDialer(discador, "tcp", endereco, cfgTLS)
	} else {
		c, err = discador.Dial("tcp", endereco)
	}
	if err != nil {
		return errors.New(explicarSmtp(err, cfg))
	}
	s := &conexaoSmtp{c: c, r: bufio.NewReader(c)}
	defer func() { s.c.Close() }()
	// nome: o que aparece no erro. Nunca o comando inteiro (no login ele leva a senha).
	enviar := func(linha *string, codigos []int, nome string) (resposta, error) {
		if linha != nil {
			s.c.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if _, err := s.c.Write([]byte(*linha + "\r\n")); err != nil {
				return resposta{}, err
			}
		}
		r, err := s.proxima()
		if err != nil {
			return r, err
		}
		for _, c := range codigos {
			if r.codigo == c {
				return r, nil
			}
		}
		comando := nome
		if comando == "" {
			if linha == nil {
				comando = "conexão"
			} else {
				comando = regexp.MustCompile(`[ :]`).Split(*linha, 2)[0]
			}
		}
		primeira := strings.SplitN(r.texto, "\n", 2)[0]
		if r.codigo == 535 || (comando == "login" && r.codigo >= 500) {
			return r, fmt.Errorf(`O servidor de e-mail recusou o usuário ou a senha (%d %s). No Microsoft 365, a conta precisa ter o "SMTP autenticado" ligado.`, r.codigo, primeira)
		}
		return r, fmt.Errorf("O servidor de e-mail respondeu %d ao %s: %s", r.codigo, comando, primeira)
	}
	cmd := func(t string) *string { return &t }
	err = func() error {
		if _, err := enviar(nil, []int{220}, ""); err != nil {
			return err
		}
		ehlo, err := enviar(cmd("EHLO sonda"), []int{250}, "")
		if err != nil {
			return err
		}
		if cfg.Seguranca == "starttls" {
			if !reStarttls.MatchString(ehlo.texto) {
				return errors.New("O servidor de e-mail não oferece STARTTLS nesta porta. Tente TLS direto (porta 465).")
			}
			if _, err := enviar(cmd("STARTTLS"), []int{220}, ""); err != nil {
				return err
			}
			t := tls.Client(s.c, cfgTLS)
			t.SetDeadline(time.Now().Add(20 * time.Second))
			if err := t.Handshake(); err != nil {
				return err
			}
			t.SetDeadline(time.Time{})
			s.c, s.r = t, bufio.NewReader(t)
			if ehlo, err = enviar(cmd("EHLO sonda"), []int{250}, ""); err != nil {
				return err
			}
		}
		if cfg.Usuario != "" {
			auth := ""
			if x := reAuth.FindStringSubmatch(ehlo.texto); x != nil {
				auth = x[1]
			}
			if rePlain.MatchString(auth) || !reLogin.MatchString(auth) {
				if _, err := enviar(cmd("AUTH PLAIN "+b64("\x00"+cfg.Usuario+"\x00"+cfg.Senha)), []int{235}, "login"); err != nil {
					return err
				}
			} else {
				for _, p := range []struct {
					l string
					c int
				}{{"AUTH LOGIN", 334}, {b64(cfg.Usuario), 334}, {b64(cfg.Senha), 235}} {
					if _, err := enviar(cmd(p.l), []int{p.c}, "login"); err != nil {
						return err
					}
				}
			}
		}
		if _, err := enviar(cmd("MAIL FROM:<"+cfg.De+">"), []int{250}, ""); err != nil {
			return err
		}
		for _, p := range para {
			if _, err := enviar(cmd("RCPT TO:<"+p+">"), []int{250, 251}, ""); err != nil {
				return err
			}
		}
		if _, err := enviar(cmd("DATA"), []int{354}, ""); err != nil {
			return err
		}
		b := b64(TextoSimples(m))
		var corpo strings.Builder
		for len(b) > 0 {
			n := min(76, len(b))
			corpo.WriteString(b[:n] + "\r\n")
			b = b[n:]
		}
		id := make([]byte, 12)
		rand.Read(id)
		dominio := cfg.De[strings.LastIndex(cfg.De, "@")+1:]
		dados := strings.Join([]string{
			"From: Sonda <" + cfg.De + ">", "To: " + strings.Join(para, ", "), "Subject: " + cabecalhoUtf8(m.Titulo), "Date: " + time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"),
			"Message-ID: <" + hex.EncodeToString(id) + "@" + dominio + ">", "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8",
			"Content-Transfer-Encoding: base64", "Auto-Submitted: auto-generated", "", corpo.String() + ".",
		}, "\r\n")
		if _, err := enviar(&dados, []int{250}, "envio da mensagem"); err != nil {
			return err
		}
		s.c.Write([]byte("QUIT\r\n"))
		s.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		s.r.ReadString('\n')
		return nil
	}()
	if err != nil {
		return errors.New(explicarSmtp(err, cfg))
	}
	return nil
}
