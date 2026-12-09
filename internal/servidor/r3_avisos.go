package servidor

import (
	"context"
	"crypto/tls"
	"errors"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/avisos"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Avisos: e-mail, Teams, Telegram, Slack e webhook ----------

// r3Canais: os canais, na ordem em que são mandados, com o nome que aparece nas telas e na auditoria.
var r3Canais = [][2]string{{"email", "E-mail"}, {"teams", "Teams"}, {"telegram", "Telegram"}, {"slack", "Slack"}, {"webhook", "Webhook"}}

func r3NomeCanal(k string) string {
	for _, c := range r3Canais {
		if c[0] == k {
			return c[1]
		}
	}
	return ""
}

func r3Canal(av *banco.Avisos, k string) *banco.CanalAviso {
	if av == nil {
		return nil
	}
	switch k {
	case "email":
		return av.Email
	case "teams":
		return av.Teams
	case "telegram":
		return av.Telegram
	case "slack":
		return av.Slack
	case "webhook":
		return av.Webhook
	}
	return nil
}

func init() {
	registrar(rotaAvisos)
	aoTerminarVarredura = append(aoTerminarVarredura, r3AvisarFim)
	ganchoAvisar = func(s *Servidor, titulo string, linhas []string, link string) {
		s.r3Avisar(avisos.Mensagem{Titulo: titulo, Linhas: linhas, Link: link}, "")
	}
	avisoAgendaNaoComecou = func(s *Servidor, sis *banco.Sistema, titulo string, linhas []string) {
		m := avisos.Mensagem{Titulo: titulo, Linhas: linhas}
		go s.r3AvisarResponsavel(sis, m)
		s.r3Avisar(m, "")
	}
	// Resumos, certificados e backup automático: na mesma cadência da agenda.
	rotinasExtras = append(rotinasExtras, func(ctx context.Context, s *Servidor) {
		t := time.NewTicker(r3Intervalo())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				agora := time.Now()
				s.r3ResumoSemanal(agora)
				s.r3ResumoMensal(agora)
				go s.r3ConferirCertificados(agora)
				go s.r3BackupAutomatico(agora, false)
			}
		}
	})
}

func r3Intervalo() time.Duration {
	if n, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv("SONDA_AGENDA_INTERVALO")), 64); err == nil && n > 0 {
		return time.Duration(n * float64(time.Millisecond))
	}
	return 30 * time.Second
}

func (s *Servidor) r3Decifrar(t string) (string, error) {
	if t == "" {
		return "", avisos.ErroConfiguracao
	}
	return s.D.Cofre.Decifrar(t)
}

// r3Envio: prepara o envio por um canal (com os segredos abertos). Erro = canal sem configuração completa.
func (s *Servidor) r3Envio(av *banco.Avisos, canal string) (func(avisos.Mensagem) error, error) {
	c := r3Canal(av, canal)
	if c == nil {
		return nil, avisos.ErroConfiguracao
	}
	switch canal {
	case "email":
		senha := ""
		if c.Senha != "" {
			x, err := s.D.Cofre.Decifrar(c.Senha)
			if err != nil {
				return nil, err
			}
			senha = x
		}
		cfg := avisos.Email{Servidor: c.Servidor, Porta: c.Porta, Seguranca: c.Seguranca, Usuario: c.Usuario, Senha: senha, De: c.De, Para: c.Para, Inseguro: c.Inseguro}
		return func(m avisos.Mensagem) error { return avisos.EnviarEmail(cfg, m) }, nil
	case "teams", "slack":
		u, err := s.r3Decifrar(c.URL)
		if err != nil {
			return nil, err
		}
		if canal == "teams" {
			return func(m avisos.Mensagem) error { return avisos.EnviarTeams(u, m) }, nil
		}
		return func(m avisos.Mensagem) error { return avisos.EnviarSlack(u, m) }, nil
	case "telegram":
		tk, err := s.r3Decifrar(c.Token)
		if err != nil {
			return nil, err
		}
		chat := c.Chat
		return func(m avisos.Mensagem) error { return avisos.EnviarTelegram(tk, chat, m) }, nil
	case "webhook":
		u, err := s.r3Decifrar(c.URL)
		if err != nil {
			return nil, err
		}
		seg := ""
		if c.Segredo != "" {
			if seg, err = s.D.Cofre.Decifrar(c.Segredo); err != nil {
				return nil, err
			}
		}
		return func(m avisos.Mensagem) error { return avisos.EnviarWebhook(u, seg, m) }, nil
	}
	return nil, avisos.ErroConfiguracao
}

// r3Avisar manda a mensagem pelos canais ligados (ou só pelo canal "so", no teste). Guarda o resultado de cada canal.
func (s *Servidor) r3Avisar(m avisos.Mensagem, so string) {
	d := s.D
	type envio struct {
		canal string
		f     func(avisos.Mensagem) error
		err   error
	}
	var envios []envio
	d.Mu.Lock()
	av := d.Preferencias.Avisos
	if av == nil {
		d.Mu.Unlock()
		return
	}
	if av.Estado == nil {
		av.Estado = map[string]*banco.EstadoCanal{}
	}
	for _, c := range r3Canais {
		k := c[0]
		cv := r3Canal(av, k)
		if so != "" && so != k || so == "" && (cv == nil || !cv.Ativo) {
			continue
		}
		if k == "email" && so == "" && cv.Para == "" { // e-mail ligado só para os responsáveis dos sistemas
			continue
		}
		f, err := s.r3Envio(av, k)
		envios = append(envios, envio{k, f, err})
	}
	d.Mu.Unlock()
	for _, e := range envios {
		em := banco.AgoraISO()
		err := e.err
		if err == nil {
			err = e.f(m)
		}
		est := &banco.EstadoCanal{Em: em, Ok: true}
		if err != nil {
			det := err.Error()
			if errors.Is(err, avisos.ErroConfiguracao) {
				det = avisos.ErroConfiguracao.Error()
			}
			det = cortarJS(det, 300)
			est = &banco.EstadoCanal{Em: em, Ok: false, Detalhe: det}
			if so == "" {
				d.Auditar("sonda", "aviso_falhou", r3NomeCanal(e.canal)+": "+det, "")
			}
		}
		d.Mu.Lock()
		if av := d.Preferencias.Avisos; av != nil {
			if av.Estado == nil {
				av.Estado = map[string]*banco.EstadoCanal{}
			}
			av.Estado[e.canal] = est
		}
		d.Mu.Unlock()
	}
	d.SalvarPreferencias()
}

// r3AvisarResponsavel: o responsável pelo sistema recebe por e-mail só o que é daquele sistema, pelo servidor de
// e-mail da tela Avisos. Quem já está nos destinatários gerais não recebe duas vezes.
func (s *Servidor) r3AvisarResponsavel(sis *banco.Sistema, m avisos.Mensagem) {
	d := s.D
	d.Mu.RLock()
	av := d.Preferencias.Avisos
	if sis == nil || av == nil || av.Email == nil || !av.Email.Ativo || sis.Responsavel == nil || len(sis.Responsavel.Emails) == 0 || telas.EmManutencao(sis, time.Now()) {
		d.Mu.RUnlock()
		return
	}
	gerais := map[string]bool{}
	for _, e := range avisos.SepararEmails(av.Email.Para) {
		gerais[strings.ToLower(e)] = true
	}
	var para []string
	for _, e := range sis.Responsavel.Emails {
		if !gerais[strings.ToLower(e)] {
			para = append(para, e)
		}
	}
	f, errCfg := s.r3EnvioEmailPara(av.Email, strings.Join(para, ", "))
	nome := sis.Nome
	d.Mu.RUnlock()
	if len(para) == 0 {
		return
	}
	em := banco.AgoraISO()
	err := errCfg
	if err == nil {
		err = f(m)
	}
	ult := &banco.AvisoResponsavel{Em: em, OK: true}
	if err != nil {
		det := err.Error()
		if errors.Is(err, avisos.ErroConfiguracao) {
			det = "E-mail sem configuração completa."
		}
		det = cortarJS(det, 300)
		ult = &banco.AvisoResponsavel{Em: em, OK: false, Detalhe: det}
		d.Auditar("sonda", "aviso_falhou", "Responsável por "+nome+": "+det, "")
	}
	d.Mu.Lock()
	if sis.Responsavel != nil {
		sis.Responsavel.Ultimo = ult
	}
	d.Mu.Unlock()
	d.SalvarSistemas()
}

func (s *Servidor) r3EnvioEmailPara(c *banco.CanalAviso, para string) (func(avisos.Mensagem) error, error) {
	senha := ""
	if c.Senha != "" {
		x, err := s.D.Cofre.Decifrar(c.Senha)
		if err != nil {
			return nil, err
		}
		senha = x
	}
	cfg := avisos.Email{Servidor: c.Servidor, Porta: c.Porta, Seguranca: c.Seguranca, Usuario: c.Usuario, Senha: senha, De: c.De, Para: para, Inseguro: c.Inseguro}
	return func(m avisos.Mensagem) error { return avisos.EnviarEmail(cfg, m) }, nil
}

// r3AvisarFim: fim de uma varredura: falhas novas (agendadas, ou todas se o admin quis) e agendada que não deu certo.
func r3AvisarFim(s *Servidor, v *banco.Varredura) {
	d := s.D
	loc := s.r3Local()
	d.Mu.RLock()
	av := d.Preferencias.Avisos
	if av == nil {
		d.Mu.RUnlock()
		return
	}
	link := ""
	if av.Endereco != "" {
		link = av.Endereco + "/varreduras/" + v.ID
	}
	tipo := "manual"
	if v.Agendada {
		tipo = "agendada"
	}
	quando := "Varredura " + tipo + " de " + r3DataHora(v.Inicio, loc) + "."
	var m *avisos.Mensagem
	if v.Agendada && (v.Situacao == "falhou" || v.Situacao == "concluída" && strings.TrimSpace(string(v.Paginas)) == "0") {
		motivo := "Nenhuma página respondeu. O sistema pode estar fora do ar ou bloqueando a Sonda."
		if v.Erro != "" {
			motivo = "Motivo: " + v.Erro
		}
		m = &avisos.Mensagem{Titulo: v.Sistema + ": a varredura agendada não conseguiu testar", Linhas: []string{motivo, quando}, Link: link}
	} else if v.Situacao == "concluída" && (v.Agendada || av.Manuais) {
		minimo := av.Minimo
		if minimo == "" {
			minimo = "alta"
		}
		novas := telas.NovasDaVarredura(v, minimo)
		if len(novas) > 0 {
			var linhas []string
			for i, n := range novas {
				if i >= 15 {
					break
				}
				extra := ""
				if n.Paginas > 1 {
					extra = " (" + strconv.Itoa(n.Paginas) + " páginas)"
				}
				linhas = append(linhas, "• ["+n.Sev+"] "+n.Titulo+extra)
			}
			if len(novas) > 15 {
				linhas = append(linhas, "… e mais "+strconv.Itoa(len(novas)-15)+".")
			}
			m = &avisos.Mensagem{Titulo: v.Sistema + ": " + r3Plural(len(novas), "falha nova", "falhas novas"), Linhas: append(linhas, quando), Link: link}
		}
	}
	sis := r3Sistema(d, v.SistemaID)
	manut := telas.EmManutencao(sis, time.Now())
	d.Mu.RUnlock()
	if m != nil && !manut {
		go s.r3AvisarResponsavel(sis, *m)
		s.r3Avisar(*m, "")
	}
}

// ---------- Resumos periódicos ----------

var (
	r3Resumo = &banco.Agenda{Freq: "semanal", Dia: new(1), Hora: "08:00"}
	r3Mensal = &banco.Agenda{Freq: "mensal", Dia: new(1), Hora: "08:00"}
)

func r3Atrasada(i telas.Atrasada) string {
	return "• [" + i.Sev + "] " + i.Titulo + " (atrasada há " + strconv.Itoa(i.Dias) + " " + map[bool]string{true: "dia", false: "dias"}[i.Dias == 1] + ")"
}

// r3ResumoSemanal: as falhas atrasadas, toda segunda às 8h.
func (s *Servidor) r3ResumoSemanal(agora time.Time) {
	d := s.D
	d.Mu.Lock()
	av := d.Preferencias.Avisos
	if av == nil || av.Atrasadas == nil || !*av.Atrasadas || av.Desde == "" {
		d.Mu.Unlock()
		return
	}
	base := av.UltimoResumo
	if base == "" {
		base = av.Desde
	}
	if telas.ProximaExecucao(r3Resumo, r3LerISO(base)).After(agora) {
		d.Mu.Unlock()
		return
	}
	av.UltimoResumo = banco.ISO(agora)
	var sistemas []*banco.Sistema
	for _, x := range d.Sistemas {
		if !telas.EmManutencao(x, agora) {
			sistemas = append(sistemas, x)
		}
	}
	lista := telas.AtrasadasPorSistema(sistemas, agora)
	endereco := av.Endereco
	type paraResp struct {
		sis *banco.Sistema
		m   avisos.Mensagem
	}
	var resp []paraResp
	var m avisos.Mensagem
	if len(lista) > 0 {
		total := 0
		var linhas []string
		for _, x := range lista {
			total += len(x.Itens)
			linhas = append(linhas, x.Sistema+":")
			for i, it := range x.Itens {
				if i >= 10 {
					break
				}
				linhas = append(linhas, r3Atrasada(it))
			}
		}
		link := ""
		if endereco != "" {
			link = endereco + "/"
		}
		m = avisos.Mensagem{Titulo: "Falhas atrasadas: " + strconv.Itoa(total) + " em " + r3Plural(len(lista), "sistema", "sistemas"), Linhas: linhas, Link: link}
		for _, x := range lista {
			sis := r3Sistema(d, x.SistemaID)
			if sis == nil || sis.Responsavel == nil {
				continue
			}
			var ls []string
			for i, it := range x.Itens {
				if i >= 15 {
					break
				}
				ls = append(ls, r3Atrasada(it))
			}
			if len(x.Itens) > 15 {
				ls = append(ls, "… e mais "+strconv.Itoa(len(x.Itens)-15)+".")
			}
			ls = append(ls, "Estas falhas passaram do prazo de correção combinado.")
			l := ""
			if endereco != "" {
				l = endereco + "/varreduras/" + x.Varredura
			}
			resp = append(resp, paraResp{sis, avisos.Mensagem{Titulo: sis.Nome + ": " + r3Plural(len(x.Itens), "falha atrasada", "falhas atrasadas"), Linhas: ls, Link: l}})
		}
	}
	d.Mu.Unlock()
	d.SalvarPreferencias()
	if len(lista) == 0 {
		return
	}
	go s.r3Avisar(m, "")
	for _, r := range resp {
		go s.r3AvisarResponsavel(r.sis, r.m)
	}
}

// r3ResumoMensal: o resumo executivo, dia 1 de cada mês às 8h, com os últimos 30 dias.
func (s *Servidor) r3ResumoMensal(agora time.Time) {
	d := s.D
	d.Mu.Lock()
	av := d.Preferencias.Avisos
	if av == nil || !av.Executivo || av.Desde == "" {
		d.Mu.Unlock()
		return
	}
	base := av.UltimoExecutivo
	if base == "" {
		base = av.Desde
	}
	if telas.ProximaExecucao(r3Mensal, r3LerISO(base)).After(agora) {
		d.Mu.Unlock()
		return
	}
	av.UltimoExecutivo = banco.ISO(agora)
	d.Mu.Unlock()
	d.SalvarPreferencias()
	todas := d.ListaVarreduras()
	d.Mu.RLock()
	endereco := d.Preferencias.Avisos.Endereco
	r := telas.ResumoExecutivo(d.Sistemas, todas, 30, agora)
	if len(r.Com) == 0 {
		d.Mu.RUnlock()
		return
	}
	t := telas.TextoExecutivo(r)
	link := ""
	if endereco != "" {
		link = endereco + "/executivo"
	}
	geral := avisos.Mensagem{Titulo: t.Titulo, Linhas: t.Linhas, Link: link}
	type paraResp struct {
		sis *banco.Sistema
		m   avisos.Mensagem
	}
	var resp []paraResp
	for _, sis := range d.Sistemas {
		if sis.Responsavel == nil {
			continue
		}
		rs := telas.ResumoExecutivo([]*banco.Sistema{sis}, todas, 30, agora)
		if len(rs.Com) == 0 {
			continue
		}
		ts := telas.TextoExecutivo(rs, sis.Nome)
		resp = append(resp, paraResp{sis, avisos.Mensagem{Titulo: ts.Titulo, Linhas: ts.Linhas, Link: r3LinkEvolucao(endereco, sis)}})
	}
	d.Mu.RUnlock()
	go s.r3Avisar(geral, "")
	for _, x := range resp {
		go s.r3AvisarResponsavel(x.sis, x.m)
	}
}

func r3LinkEvolucao(endereco string, sis *banco.Sistema) string {
	if endereco == "" {
		return ""
	}
	return endereco + "/evolucao/" + sis.ID
}

// ---------- Certificados HTTPS perto de vencer ----------
// Uma vez por dia (a partir das 8h) confere os sistemas cadastrados e a própria Sonda. Avisa ao entrar em cada
// faixa (30, 15, 7 e 1 dia, e vencido), uma vez por faixa. Certificado renovado zera a contagem.

var (
	r3FaixasCert   = []int{30, 15, 7, 1, 0}
	r3ConferindoMu sync.Mutex
	r3Conferindo   = map[*Servidor]bool{}
)

// r3Certificado: validade do certificado de um endereço HTTPS (sem conferir se é confiável).
type r3Certificado struct {
	Dias     int
	Vence    string // dd/mm/aaaa
	VenceIso string
}

// r3CertificadoDe: nil se não conectou ou não veio certificado (fora do ar agora: tenta amanhã, sem alarme).
var r3CertificadoDe = func(origem string, loc *time.Location) *r3Certificado {
	u, err := url.Parse(origem)
	if err != nil || u.Scheme != "https" {
		return nil
	}
	host := strings.Trim(u.Hostname(), "[]")
	porta := u.Port()
	if porta == "" {
		porta = "443"
	}
	cfg := &tls.Config{InsecureSkipVerify: true}
	if net.ParseIP(host) == nil {
		cfg.ServerName = host // SNI: sem ele muitos servidores derrubam a conexão
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", net.JoinHostPort(host, porta), cfg)
	if err != nil {
		return nil
	}
	defer c.Close()
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil
	}
	fim := certs[0].NotAfter
	dias := int(math.Floor(float64(fim.UnixMilli()-time.Now().UnixMilli()) / 864e5))
	return &r3Certificado{Dias: dias, Vence: fim.In(loc).Format("02/01/2006"), VenceIso: banco.ISO(fim)}
}

// r3HoraCert: a hora do dia a partir da qual confere (SONDA_CERT_HORA nos testes). NaN = sempre.
func r3HoraCert() float64 {
	v, ok := os.LookupEnv("SONDA_CERT_HORA")
	if !ok {
		return 8
	}
	return r3Num(v)
}

// r3Origem: como URL.origin do JavaScript ("" se não for http(s)).
func r3Origem(endereco string) (string, string) {
	u, err := url.Parse(endereco)
	if err != nil || u.Host == "" {
		return "", ""
	}
	esq := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if esq == "https" && strings.HasSuffix(host, ":443") || esq == "http" && strings.HasSuffix(host, ":80") {
		host = host[:strings.LastIndex(host, ":")]
	}
	return esq + "://" + host, host
}

func (s *Servidor) r3ConferirCertificados(agora time.Time) {
	d := s.D
	loc := s.r3Local()
	r3ConferindoMu.Lock()
	if r3Conferindo[s] {
		r3ConferindoMu.Unlock()
		return
	}
	r3Conferindo[s] = true
	r3ConferindoMu.Unlock()
	defer func() { r3ConferindoMu.Lock(); delete(r3Conferindo, s); r3ConferindoMu.Unlock() }()

	hoje := agora.In(loc).Format("2006-01-02")
	d.Mu.Lock()
	av := d.Preferencias.Avisos
	if av == nil || av.Certificados != nil && !*av.Certificados || av.UltimaConferenciaCert == hoje || float64(agora.In(loc).Hour()) < r3HoraCert() {
		d.Mu.Unlock()
		return
	}
	av.UltimaConferenciaCert = hoje
	type alvo struct {
		origem, host, nome string
		sistemas           []*banco.Sistema
	}
	var alvos []*alvo
	pos := map[string]*alvo{}
	for _, x := range d.Sistemas {
		if telas.EmManutencao(x, agora) { // em manutenção: confere quando voltar
			continue
		}
		o, h := r3Origem(x.URL)
		if !strings.HasPrefix(o, "https://") {
			continue
		}
		if pos[o] == nil {
			pos[o] = &alvo{origem: o, host: h, nome: x.Nome}
			alvos = append(alvos, pos[o])
		}
		pos[o].sistemas = append(pos[o].sistemas, x)
	}
	if s.HTTPS {
		o := "https://127.0.0.1:" + strconv.Itoa(d.Config.Porta)
		if pos[o] == nil {
			pos[o] = &alvo{origem: o, host: "127.0.0.1:" + strconv.Itoa(d.Config.Porta)}
			alvos = append(alvos, pos[o])
		}
		pos[o].nome, pos[o].sistemas = "A própria Sonda", nil
	}
	d.Mu.Unlock()

	type paraResp struct {
		sis          *banco.Sistema
		quando, host string
	}
	var linhas []string
	var resp []paraResp
	for _, a := range alvos {
		c := r3CertificadoDe(a.origem, loc)
		if c == nil || c.VenceIso == "" {
			continue
		}
		faixa := -1
		for _, f := range r3FaixasCert {
			if c.Dias <= f {
				faixa = f
			}
		}
		d.Mu.Lock()
		av := d.Preferencias.Avisos
		if av == nil {
			d.Mu.Unlock()
			return
		}
		if av.CertAvisados == nil {
			av.CertAvisados = map[string]*banco.CertAvisado{}
		}
		if faixa < 0 {
			delete(av.CertAvisados, a.origem)
			d.Mu.Unlock()
			continue
		}
		if ant := av.CertAvisados[a.origem]; ant != nil && ant.Vence == c.VenceIso && ant.Faixa <= faixa {
			d.Mu.Unlock()
			continue
		}
		av.CertAvisados[a.origem] = &banco.CertAvisado{Faixa: faixa, Vence: c.VenceIso}
		d.Mu.Unlock()
		onde := a.nome + " (" + a.host + ")"
		if strings.HasPrefix(a.origem, "https://127.0.0.1") {
			onde = a.nome
		}
		var quando string
		switch {
		case c.Dias < 0:
			quando = "venceu em " + c.Vence
		case c.Dias == 0:
			quando = "vence hoje, " + c.Vence
		default:
			quando = "vence em " + r3Plural(c.Dias, "dia", "dias") + ", " + c.Vence
		}
		linhas = append(linhas, "• "+onde+": "+quando)
		for _, sis := range a.sistemas {
			if sis.Responsavel != nil {
				resp = append(resp, paraResp{sis, quando, a.host})
			}
		}
	}
	d.SalvarPreferencias()
	if len(linhas) == 0 {
		return
	}
	sem := make([]string, len(linhas))
	for i, l := range linhas {
		sem[i] = strings.TrimPrefix(l, "• ")
	}
	d.Auditar("sonda", "certificado_vencendo", cortarJS(strings.Join(sem, "; "), 500), "")
	d.Mu.RLock()
	endereco := ""
	if d.Preferencias.Avisos != nil {
		endereco = d.Preferencias.Avisos.Endereco
	}
	d.Mu.RUnlock()
	titulo := "Certificado HTTPS perto de vencer"
	if len(linhas) > 1 {
		titulo = strconv.Itoa(len(linhas)) + " certificados HTTPS perto de vencer"
	}
	link := ""
	if endereco != "" {
		link = endereco + "/sistemas"
	}
	renove := "Quando vence, o navegador bloqueia o site para os usuários. Renove antes."
	s.r3Avisar(avisos.Mensagem{Titulo: titulo, Linhas: append(linhas, renove), Link: link}, "")
	for _, r := range resp {
		s.r3AvisarResponsavel(r.sis, avisos.Mensagem{Titulo: r.sis.Nome + ": certificado HTTPS perto de vencer", Linhas: []string{"O certificado de " + r.host + " " + r.quando + ".", renove}, Link: r3LinkEvolucao(endereco, r.sis)})
	}
}

// ---------- Tela Avisos ----------

var (
	reHostSugestao = regexp.MustCompile(`(?i)^[a-z0-9.-]{1,253}(:\d{1,5})?$`)
	reServidorSmtp = regexp.MustCompile(`(?i)^[a-z0-9.-]{1,253}$`)
	r3CamposAvisos = []string{"minimo", "manuais", "atrasadas", "executivo", "certificados", "endereco", "emailAtivo", "smtpServidor", "smtpPorta", "smtpSeguranca", "smtpUsuario", "smtpDe", "smtpPara", "smtpInseguro", "teamsAtivo", "telegramAtivo", "telegramChat", "slackAtivo", "webhookAtivo"}
	r3Gravidades   = []string{"crítica", "alta", "média", "baixa"}
)

func r3Contem(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// r3EnderecoSonda: só o começo (origem) de um endereço http(s). ok=false se inválido.
func r3EnderecoSonda(t string) (string, bool) {
	u, err := url.Parse(t)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	esq := strings.ToLower(u.Scheme)
	if esq != "http" && esq != "https" || u.Path != "" && u.Path != "/" {
		return "", false
	}
	o, _ := r3Origem(t)
	return o, true
}

func rotaAvisos(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/avisos" {
		return false
	}
	d, f := s.D, p.F
	sugestao := ""
	if h := p.Req.Host; reHostSugestao.MatchString(h) {
		sugestao = "http://" + h
		if s.HTTPS {
			sugestao = "https://" + h
		}
	}
	tela := func(c telas.Ctx, status int) {
		s.r3Tela(w, status, func() string {
			n := 0
			for _, x := range d.Sistemas {
				if x.Responsavel != nil {
					n++
				}
			}
			return telas.TelaAvisos(c, telas.OpcoesAvisos{Av: d.Preferencias.Avisos, Sugestao: sugestao, Responsaveis: n})
		})
	}
	if f == nil {
		tela(p.C, 200)
		return true
	}
	form := map[string]string{}
	for _, k := range r3CamposAvisos {
		form[k] = umaLinha(f.Get(k), 1000)
	}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400); return true }
	testar := ""
	if r3NomeCanal(f.Get("testar")) != "" {
		testar = f.Get("testar")
	}
	d.Mu.RLock()
	ant := banco.Avisos{}
	if d.Preferencias.Avisos != nil {
		ant = *d.Preferencias.Avisos
	}
	temResponsavel := false
	for _, x := range d.Sistemas {
		temResponsavel = temResponsavel || x.Responsavel != nil
	}
	d.Mu.RUnlock()
	antCampo := func(c *banco.CanalAviso, campo func(*banco.CanalAviso) string) string {
		if c == nil {
			return ""
		}
		return campo(c)
	}
	minimo := f.Get("minimo")
	if !r3Contem(r3Gravidades, minimo) {
		return erro("Escolha a gravidade mínima das falhas novas.")
	}
	endereco := ""
	if form["endereco"] != "" {
		e, ok := r3EnderecoSonda(form["endereco"])
		if !ok {
			return erro("Endereço da Sonda inválido. Use só o começo, como https://sonda.empresa.com.br")
		}
		endereco = e
	}
	// E-mail
	portaN := r3Num(form["smtpPorta"])
	if form["smtpPorta"] == "" {
		portaN = 587
	}
	porta, portaOk := r3Inteiro(portaN)
	email := &banco.CanalAviso{Ativo: form["emailAtivo"] == "1", Servidor: cortarJS(form["smtpServidor"], 200), Porta: porta, Seguranca: form["smtpSeguranca"],
		Usuario: cortarJS(form["smtpUsuario"], 200), De: cortarJS(form["smtpDe"], 200), Para: strings.Join(avisos.SepararEmails(form["smtpPara"]), ", "), Inseguro: form["smtpInseguro"] == "1"}
	senhaEmail := f.Get("smtpSenha")
	if tamanhoJS(senhaEmail) > 200 {
		return erro("Senha do e-mail grande demais.")
	}
	if email.Usuario != "" {
		if senhaEmail != "" {
			email.Senha = d.Cofre.Cifrar(senhaEmail)
		} else {
			email.Senha = antCampo(ant.Email, func(c *banco.CanalAviso) string { return c.Senha })
		}
	}
	if email.Ativo || testar == "email" {
		if !reServidorSmtp.MatchString(email.Servidor) {
			return erro("Informe o servidor SMTP, como smtp.office365.com.")
		}
		if !portaOk || porta < 1 || porta > 65535 {
			return erro("Porta do e-mail inválida.")
		}
		if !r3Contem([]string{"starttls", "tls", "nenhuma"}, email.Seguranca) {
			return erro("Escolha a criptografia do e-mail.")
		}
		if email.Usuario != "" && email.Seguranca == "nenhuma" {
			return erro("Com usuário e senha, use STARTTLS ou TLS: sem criptografia a senha iria aberta pela rede.")
		}
		if email.Usuario != "" && email.Senha == "" {
			return erro("Informe a senha do e-mail.")
		}
		if !avisos.EmailValido(email.De) {
			return erro("Remetente inválido.")
		}
		para := avisos.SepararEmails(email.Para)
		if len(para) > 20 {
			return erro("Informe no máximo 20 destinatários.")
		}
		if len(para) == 0 && testar == "email" {
			return erro("Para o teste, informe pelo menos um destinatário.")
		}
		if len(para) == 0 && !temResponsavel {
			return erro("Informe pelo menos um destinatário. (Só pode ficar em branco se algum sistema tiver responsável.)")
		}
		for _, x := range para {
			if !avisos.EmailValido(x) {
				return erro("Destinatário inválido: " + x)
			}
		}
	}
	if !portaOk {
		email.Porta = 0
	}
	urlDe := func(c *banco.CanalAviso) string { return c.URL }
	// Teams
	urlTeams := strings.TrimSpace(f.Get("teamsUrl"))
	if urlTeams != "" && !avisos.URLTeamsValida(urlTeams) {
		return erro("Endereço do webhook do Teams inválido. Ele começa com https:// e é da Microsoft (logic.azure.com ou powerplatform.com).")
	}
	teams := &banco.CanalAviso{Ativo: form["teamsAtivo"] == "1", URL: antCampo(ant.Teams, urlDe)}
	if urlTeams != "" {
		teams.URL = d.Cofre.Cifrar(urlTeams)
	}
	if (teams.Ativo || testar == "teams") && teams.URL == "" {
		return erro("Cole o endereço do webhook do Teams.")
	}
	// Telegram
	tokenTg := strings.TrimSpace(f.Get("telegramToken"))
	if tokenTg != "" && !avisos.TokenTelegramValido(tokenTg) {
		return erro("Token do bot do Telegram inválido. Ele tem o formato 123456789:AAH...")
	}
	telegram := &banco.CanalAviso{Ativo: form["telegramAtivo"] == "1", Token: antCampo(ant.Telegram, func(c *banco.CanalAviso) string { return c.Token }), Chat: cortarJS(form["telegramChat"], 40)}
	if tokenTg != "" {
		telegram.Token = d.Cofre.Cifrar(tokenTg)
	}
	if telegram.Ativo || testar == "telegram" {
		if telegram.Token == "" {
			return erro("Informe o token do bot do Telegram.")
		}
		if !avisos.ChatTelegramValido(telegram.Chat) {
			return erro("Chat do Telegram inválido. Use o número (grupo começa com -) ou @nome_do_canal.")
		}
	}
	// Slack
	urlSlack := strings.TrimSpace(f.Get("slackUrl"))
	if urlSlack != "" && !avisos.URLSlackValida(urlSlack) {
		return erro("Endereço do webhook do Slack inválido. Ele começa com https://hooks.slack.com/services/.")
	}
	slack := &banco.CanalAviso{Ativo: form["slackAtivo"] == "1", URL: antCampo(ant.Slack, urlDe)}
	if urlSlack != "" {
		slack.URL = d.Cofre.Cifrar(urlSlack)
	}
	if (slack.Ativo || testar == "slack") && slack.URL == "" {
		return erro("Cole o endereço do webhook do Slack.")
	}
	// Webhook genérico
	urlHook, segredoHook := strings.TrimSpace(f.Get("webhookUrl")), f.Get("webhookSegredo")
	if urlHook != "" && !avisos.URLWebhookValida(urlHook) {
		return erro("Endereço do webhook inválido. Use http:// ou https://, sem usuário e senha no endereço.")
	}
	if tamanhoJS(segredoHook) > 200 {
		return erro("Segredo do webhook grande demais.")
	}
	webhook := &banco.CanalAviso{Ativo: form["webhookAtivo"] == "1", URL: antCampo(ant.Webhook, urlDe)}
	if urlHook != "" {
		webhook.URL = d.Cofre.Cifrar(urlHook)
	}
	switch {
	case f.Get("webhookSemSegredo") == "1":
	case segredoHook != "":
		webhook.Segredo = d.Cofre.Cifrar(segredoHook)
	default:
		webhook.Segredo = antCampo(ant.Webhook, func(c *banco.CanalAviso) string { return c.Segredo })
	}
	if (webhook.Ativo || testar == "webhook") && webhook.URL == "" {
		return erro("Informe o endereço do webhook.")
	}

	sim := func(k string) *bool { b := form[k] == "1"; return &b }
	novo := ant
	novo.Minimo, novo.Manuais, novo.Atrasadas, novo.Executivo, novo.Certificados, novo.Endereco = minimo, form["manuais"] == "1", sim("atrasadas"), form["executivo"] == "1", sim("certificados"), endereco
	novo.Email, novo.Teams, novo.Telegram, novo.Slack, novo.Webhook = email, teams, telegram, slack, webhook
	if novo.Desde == "" {
		novo.Desde = banco.AgoraISO()
	}
	if novo.Estado == nil {
		novo.Estado = map[string]*banco.EstadoCanal{}
	}
	d.Mu.Lock()
	d.Preferencias.Avisos = &novo
	d.Mu.Unlock()
	d.SalvarPreferencias()
	var ligados []string
	for _, c := range r3Canais {
		if x := r3Canal(&novo, c[0]); x != nil && x.Ativo {
			ligados = append(ligados, c[1])
		}
	}
	lig := strings.Join(ligados, ", ")
	if lig == "" {
		lig = "nenhum"
	}
	d.Auditar(p.U.Login, "avisos_configurados", "Canais: "+lig+"; falhas novas a partir de "+minimo, p.IP)
	if testar != "" {
		link := ""
		if endereco != "" {
			link = endereco + "/avisos"
		}
		s.r3Avisar(avisos.Mensagem{Titulo: "Sonda: aviso de teste", Linhas: []string{"Se esta mensagem chegou, os avisos da Sonda estão funcionando por aqui.", "Enviado por " + p.U.Nome + "."}, Link: link}, testar)
		d.Mu.RLock()
		r := banco.EstadoCanal{}
		if av := d.Preferencias.Avisos; av != nil && av.Estado[testar] != nil {
			r = *av.Estado[testar]
		}
		d.Mu.RUnlock()
		res := r.Detalhe
		if r.Ok {
			res = "enviado"
		}
		d.Auditar(p.U.Login, "aviso_teste", r3NomeCanal(testar)+": "+res, p.IP)
		if r.Ok {
			tela(r3Ctx(p, "Aviso de teste enviado por "+r3NomeCanal(testar)+". Confira se chegou.", "", nil), 200)
		} else {
			tela(r3Ctx(p, "", r3NomeCanal(testar)+": "+r.Detalhe, nil), 502)
		}
		return true
	}
	tela(r3Ctx(p, "Avisos salvos.", "", nil), 200)
	return true
}
