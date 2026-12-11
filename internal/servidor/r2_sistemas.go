package servidor

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Sistemas: o escopo do que pode ser testado ----------

func init() { registrar(rotaSistemas) }

var (
	r2ReSistema    = regexp.MustCompile(`^/sistemas(?:/([0-9a-f-]{36}))?(?:/(remover|testar))?$`)
	r2ReHora       = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
	r2ReDataCampo  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$`)
	r2ReSepEmails  = regexp.MustCompile(`[,;\s]+`)
	r2ReProtocolo  = regexp.MustCompile(`^https?://`)
	r2ReAposDomin  = regexp.MustCompile(`[/:].*$`)
	r2ReCuringa    = regexp.MustCompile(`^\*\.`)
	r2ReHostPorta  = regexp.MustCompile(`:\d+$`)
	r2ReHostValido = regexp.MustCompile(`(?i)^[a-z0-9.-]{1,253}$`)
)

func rotaSistemas(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	caminho := p.Caminho
	if caminho != "/sistemas/novo" && caminho != "/sistemas/descobrir" && !r2ReSistema.MatchString(caminho) {
		return false
	}
	// O mesmo que o c.navegadorServidor do JavaScript: mostrado no formulário do sistema.
	if ganchoAcharNavegador != nil {
		p.C.NavegadorServidor = ganchoAcharNavegador()
	}
	if caminho == "/sistemas/novo" {
		if p.F != nil {
			return false
		}
		q := p.Req.URL.Query()
		var rascunho *banco.Sistema
		if sugerido, ok := urlSistema(q.Get("url")); ok {
			rascunho = &banco.Sistema{URL: sugerido, Nome: umaLinha(q.Get("nome"), 80)}
		}
		s.D.Mu.RLock()
		html := telas.TelaSistemaForm(&p.C, rascunho)
		s.D.Mu.RUnlock()
		s.Responder(w, 200, html)
		return true
	}
	if caminho == "/sistemas/descobrir" {
		s.r2Descoberta(w, p)
		return true
	}
	m := r2ReSistema.FindStringSubmatch(caminho)
	var atual *banco.Sistema
	if m[1] != "" {
		atual = s.D.Sistema(m[1])
		if atual == nil {
			s.Ir(w, "/sistemas")
			return true
		}
	}
	tela := func(c telas.Ctx, status int) {
		s.D.Mu.RLock()
		html := telas.TelaSistemas(&c, s.D.Sistemas, r2Nomes(s.D), r2Lista(s.D))
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	if p.F == nil {
		if atual != nil {
			s.D.Mu.RLock()
			html := telas.TelaSistemaForm(&p.C, atual)
			s.D.Mu.RUnlock()
			s.Responder(w, 200, html)
		} else {
			tela(p.C, 200)
		}
		return true
	}
	if m[2] != "" && atual == nil { // remover/testar sem dizer qual sistema
		s.Ir(w, "/sistemas")
		return true
	}
	switch m[2] {
	case "remover":
		s.D.Mu.Lock()
		s.D.Sistemas = slices.DeleteFunc(s.D.Sistemas, func(x *banco.Sistema) bool { return x == atual })
		nome, endereco := atual.Nome, atual.URL
		s.D.Mu.Unlock()
		s.D.SalvarSistemas()
		s.D.Auditar(p.U.Login, "sistema_remove", nome+" ("+endereco+")", p.IP)
		s.Ir(w, "/sistemas?ok=removido")
		return true
	case "testar":
		s.r2TestarLogin(atual, p, tela)
		return true
	}
	s.r2SalvarSistema(w, p, atual)
	return true
}

// r2TestarLogin: o botão "Testar login" do sistema (usuário principal e, se houver, o usuário comum).
func (s *Servidor) r2TestarLogin(atual *banco.Sistema, p *Pedido, tela func(telas.Ctx, int)) {
	c := p.C
	s.D.Mu.RLock()
	nome, endereco, inseguro := atual.Nome, atual.URL, atual.Inseguro
	var login, login2 map[string]any
	if atual.Login != nil {
		login = s.r2LoginDe(atual)
		if atual.Login2 != nil {
			senha2, _ := s.D.Cofre.Decifrar(atual.Login2.Senha)
			login2 = map[string]any{"url": atual.Login.URL, "usuario": atual.Login2.Usuario, "senha": senha2}
		}
	}
	s.D.Mu.RUnlock()
	if login == nil {
		c.Erro = "Este sistema não tem login automático."
		tela(c, 200)
		return
	}
	testar := func(l map[string]any) (bool, string) {
		if ganchoTestarLogin == nil {
			return false, "esta versão ainda não testa o login automático"
		}
		return ganchoTestarLogin(p.Req.Context(), OpcoesVarredura{Alvo: endereco, Base: endereco, Login: l, Inseguro: inseguro})
	}
	ok, detalhe := testar(login)
	tem2, ok2, detalhe2 := false, false, ""
	if ok && login2 != nil {
		tem2 = true
		ok2, detalhe2 = testar(login2)
	}
	resultado := func(b bool) string {
		if b {
			return "ok"
		}
		return "falhou"
	}
	registro := nome + ": " + resultado(ok)
	if tem2 {
		registro += "; usuário comum: " + resultado(ok2)
	}
	s.D.Auditar(p.U.Login, "login_testado", registro, p.IP)
	switch {
	case !ok:
		c.Erro = nome + ": " + detalhe
	case tem2 && !ok2:
		c.Erro = nome + ": o usuário principal entrou, mas o usuário comum não: " + detalhe2
	default:
		c.Aviso = nome + ": " + detalhe
		if tem2 {
			c.Aviso += " Usuário comum: " + detalhe2
		}
	}
	tela(c, 200)
}

// r2LoginDe: o login automático com a senha e o segredo decifrados (o loginDe do JavaScript).
// Quem chama segura s.D.Mu.RLock().
func (s *Servidor) r2LoginDe(x *banco.Sistema) map[string]any {
	if x.Login == nil {
		return nil
	}
	senha, _ := s.D.Cofre.Decifrar(x.Login.Senha)
	var totp any
	if x.Login.Totp != "" {
		totp, _ = s.D.Cofre.Decifrar(x.Login.Totp)
	}
	return map[string]any{"url": x.Login.URL, "usuario": x.Login.Usuario, "senha": senha, "totp": totp, "navegador": x.Login.Navegador}
}

// r2SalvarSistema: cadastrar (atual nil) ou salvar as mudanças de um sistema.
func (s *Servidor) r2SalvarSistema(w http.ResponseWriter, p *Pedido, atual *banco.Sistema) {
	f := p.F
	agora := time.Now()
	endereco, enderecoOK := urlSistema(f.Get("url"))
	nome := cortarJS(strings.TrimSpace(f.Get("nome")), 80)
	loginURL := strings.TrimSpace(f.Get("loginUrl"))
	// Usuário e senha digitados sem a página de login: o login fica na entrada do sistema (antes eram jogados fora
	// sem aviso). Só com senha nova: apagar a página com o usuário ainda no campo continua desligando o login.
	if loginURL == "" && enderecoOK && strings.TrimSpace(f.Get("loginUsuario")) != "" && f.Get("loginSenha") != "" {
		loginURL = endereco
	}
	freq := f.Get("agendaFreq")
	perfilForm := f.Get("perfil")
	_, perfilOK := regras.Atual().Perfis[perfilForm]

	// Dia da agenda: Number() do campo (NaN fica como "sem dia").
	var diaAgenda *int
	diaValido := true
	if freq == "semanal" || freq == "mensal" {
		campo := "agendaDiaSemana"
		if freq == "mensal" {
			campo = "agendaDiaMes"
		}
		if n, ok := r2Inteiro(f.Get(campo)); ok {
			diaAgenda = &n
		} else {
			diaValido = false
		}
	}
	maxTexto := f.Get("agendaMax")
	if maxTexto == "" {
		maxTexto = "80"
	}
	maxAgenda, maxOK := r2Inteiro(maxTexto)
	respNome := umaLinha(f.Get("responsavelNome"), 80)
	var respEmails []string
	for _, e := range r2ReSepEmails.Split(umaLinha(f.Get("responsavelEmails"), 500), -1) {
		if e != "" {
			respEmails = append(respEmails, e)
		}
	}

	// Rascunho: o que foi digitado, para voltar ao formulário se houver erro.
	s.D.Mu.RLock()
	r := &banco.Sistema{}
	if atual != nil {
		*r = *atual
	}
	s.D.Mu.RUnlock()
	r.Responsavel = nil
	if respNome != "" || len(respEmails) > 0 {
		r.Responsavel = &banco.Responsavel{Nome: respNome, Emails: respEmails}
		if atual != nil && atual.Responsavel != nil {
			r.Responsavel.Ultimo = atual.Responsavel.Ultimo
		}
	}
	r.Nome, r.URL, r.Obs = nome, f.Get("url"), f.Get("obs")
	r.Inseguro = f.Get("inseguro") == "1"
	r.Login = nil
	if loginURL != "" {
		r.Login = &banco.LoginSistema{URL: loginURL, Usuario: f.Get("loginUsuario"), Navegador: f.Get("loginNavegador") == "1"}
		if atual != nil && atual.Login != nil {
			r.Login.Totp = atual.Login.Totp
		}
	}
	r.Login2 = nil
	if f.Get("login2Usuario") != "" {
		r.Login2 = &banco.LoginSistema{Usuario: f.Get("login2Usuario")}
	}
	r.Agenda = nil
	if freq != "" {
		r.Agenda = &banco.Agenda{Freq: freq, Hora: f.Get("agendaHora"), Dia: diaAgenda, Max: maxAgenda, Post: f.Get("agendaPost") == "1"}
	}
	r.OpenAPI = nil
	if f.Has("openapi") {
		o := f.Get("openapi")
		r.OpenAPI = &o
	}
	r.Navegador = f.Get("navegador") == "1"
	r.Perfil = "padrao"
	if perfilOK {
		r.Perfil = perfilForm
	}

	erro := func(msg string) {
		c := p.C
		c.Erro = msg
		s.D.Mu.RLock()
		html := telas.TelaSistemaForm(&c, r)
		s.D.Mu.RUnlock()
		s.Responder(w, 400, html)
	}
	if nome == "" {
		erro("Dê um nome ao sistema.")
		return
	}
	if !enderecoOK {
		erro("Endereço inválido. Use algo como https://homologacao.empresa.com.br/portal")
		return
	}
	s.D.Mu.RLock()
	repetido := slices.ContainsFunc(s.D.Sistemas, func(x *banco.Sistema) bool { return x.URL == endereco && x != atual })
	s.D.Mu.RUnlock()
	if repetido {
		erro("Já existe um sistema com esse endereço.")
		return
	}
	var responsavel *banco.Responsavel
	if respNome != "" || len(respEmails) > 0 {
		if len(respEmails) == 0 {
			erro("Informe o e-mail do responsável, ou apague o nome.")
			return
		}
		if len(respEmails) > 5 {
			erro("Informe no máximo 5 e-mails de responsável.")
			return
		}
		for _, e := range respEmails {
			if !r2EmailValido(e) {
				erro("E-mail do responsável inválido: " + e)
				return
			}
		}
		var unicos []string
		for _, e := range respEmails {
			if !slices.Contains(unicos, e) {
				unicos = append(unicos, e)
			}
		}
		responsavel = &banco.Responsavel{Nome: respNome, Emails: unicos}
		if atual != nil && atual.Responsavel != nil && strings.Join(atual.Responsavel.Emails, ",") == strings.Join(respEmails, ",") && atual.Responsavel.Ultimo != nil {
			responsavel.Ultimo = atual.Responsavel.Ultimo
		}
	}
	base, _ := url.Parse(endereco)
	var openapi *string
	if t := strings.TrimSpace(f.Get("openapi")); t != "" {
		u, err := url.Parse(t)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || r2Origem(u) != r2Origem(base) {
			erro("A especificação da API precisa ser um endereço http(s) do mesmo site do sistema.")
			return
		}
		u.Fragment, u.RawFragment = "", ""
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.TrimPrefix(r2Origem(u), u.Scheme+"://")
		if u.Path == "" {
			u.Path = "/"
		}
		h := u.String()
		openapi = &h
	}

	// Horário proibido.
	bDe, bAte := f.Get("bloqueioDe"), f.Get("bloqueioAte")
	var bloqueio *banco.Faixa
	r.Bloqueio = nil
	if bDe != "" || bAte != "" {
		r.Bloqueio = &banco.Faixa{De: bDe, Ate: bAte}
		if !r2ReHora.MatchString(bDe) || !r2ReHora.MatchString(bAte) {
			erro("Informe o começo e o fim do horário proibido, como 08:00 e 18:00, ou deixe os dois em branco.")
			return
		}
		if bDe == bAte {
			erro("O horário proibido precisa terminar numa hora diferente da que começa.")
			return
		}
		bloqueio = &banco.Faixa{De: bDe, Ate: bAte}
	}

	// Janela de manutenção: datas no fuso da Sonda (o mesmo do horário proibido e da agenda).
	local := s.D.Local()
	var manutencao *banco.Manutencao
	mDe, mAte := strings.TrimSpace(f.Get("manutencaoDe")), strings.TrimSpace(f.Get("manutencaoAte"))
	mMotivo := umaLinha(f.Get("manutencaoMotivo"), 120)
	r.Manutencao = nil
	if mDe != "" || mAte != "" {
		r.Manutencao = &banco.Manutencao{De: mDe, Ate: mAte, Motivo: mMotivo}
		if !r2ReDataCampo.MatchString(mAte) || (mDe != "" && !r2ReDataCampo.MatchString(mDe)) {
			erro("Informe quando a janela de manutenção termina (data e hora), ou deixe as duas datas em branco.")
			return
		}
		de, deOK := agora, true
		if mDe != "" {
			t, err := time.ParseInLocation("2006-01-02T15:04", mDe, local)
			de, deOK = t, err == nil
		}
		ate, err := time.ParseInLocation("2006-01-02T15:04", mAte, local)
		ateOK := err == nil
		if deOK && ateOK { // data inválida (dia 31 de fevereiro) é como o NaN do JavaScript: nada é gravado
			if !ate.After(de) {
				erro("A janela de manutenção precisa terminar depois de começar.")
				return
			}
			if ate.Sub(de) > 30*24*time.Hour {
				erro("A janela de manutenção pode ter no máximo 30 dias. Para tirar o sistema de vez, remova o cadastro.")
				return
			}
			if ate.After(agora) {
				manutencao = &banco.Manutencao{De: banco.ISO(de), Ate: banco.ISO(ate), Motivo: mMotivo}
			}
		}
	}

	// Agenda.
	var agenda *banco.Agenda
	if freq != "" {
		if freq != "diaria" && freq != "semanal" && freq != "mensal" {
			erro("Escolha de quanto em quanto tempo a varredura se repete.")
			return
		}
		hora := f.Get("agendaHora")
		if !r2ReHora.MatchString(hora) {
			erro("Informe o horário da varredura agendada, como 02:00.")
			return
		}
		if freq == "semanal" && !(diaValido && *diaAgenda >= 0 && *diaAgenda <= 6) {
			erro("Escolha o dia da semana.")
			return
		}
		if freq == "mensal" && !(diaValido && *diaAgenda >= 1 && *diaAgenda <= 28) {
			erro("O dia do mês precisa ser de 1 a 28.")
			return
		}
		if !maxOK || maxAgenda < 1 || maxAgenda > 500 {
			erro("Páginas da varredura agendada: de 1 a 500.")
			return
		}
		agenda = &banco.Agenda{Freq: freq, Hora: hora, Dia: diaAgenda, Max: maxAgenda, Post: f.Get("agendaPost") == "1"}
		ah, _ := strconv.Atoi(hora[:2])
		am, _ := strconv.Atoi(hora[3:])
		s.D.Mu.RLock()
		cai := bloqueio != nil && telas.BloqueadoEm(&banco.Sistema{Bloqueio: bloqueio}, time.Date(2000, 1, 1, ah, am, 0, 0, local))
		s.D.Mu.RUnlock()
		if cai {
			erro("O horário da agenda (" + agenda.Hora + ") cai dentro do horário proibido (" + bloqueio.De + " às " + bloqueio.Ate + "). Escolha outro.")
			return
		}
		// Mesmo horário: continua de onde estava. Horário novo: conta a partir de agora (não dispara na hora de salvar).
		var ant *banco.Agenda
		if atual != nil {
			ant = atual.Agenda
		}
		if ant != nil && ant.Freq == agenda.Freq && ant.Hora == agenda.Hora && r2MesmoDia(ant.Dia, agenda.Dia) {
			agenda.Desde, agenda.Ultima = ant.Desde, ant.Ultima
		} else {
			agenda.Desde = banco.ISO(agora)
		}
	}

	// Login automático.
	var login *banco.LoginSistema
	if loginURL != "" {
		lu, ok := urlSistema(loginURL)
		usuario := cortarJS(strings.TrimSpace(f.Get("loginUsuario")), 120)
		senha := f.Get("loginSenha")
		if ok {
			u, _ := url.Parse(lu)
			ok = r2Origem(u) == r2Origem(base)
		}
		if !ok {
			erro("A página de login precisa ser do mesmo endereço do sistema.")
			return
		}
		if usuario == "" {
			erro("Informe o usuário de teste do login automático.")
			return
		}
		if senha == "" && (atual == nil || atual.Login == nil) {
			erro("Informe a senha do usuário de teste.")
			return
		}
		totpTexto := strings.TrimSpace(f.Get("loginTotp"))
		totp := ""
		if totpTexto != "" {
			totp = segredoTotp(totpTexto)
			if totp == "" {
				erro("Segredo do código de verificação inválido. Cole a chave que o sistema mostra ao lado do QR code (letras A-Z e números 2-7) ou o endereço otpauth://.")
				return
			}
		}
		login = &banco.LoginSistema{URL: lu, Usuario: usuario, Navegador: f.Get("loginNavegador") == "1"}
		if senha != "" {
			login.Senha = s.D.Cofre.Cifrar(senha)
		} else {
			login.Senha = atual.Login.Senha
		}
		if totp != "" {
			login.Totp = s.D.Cofre.Cifrar(totp)
		} else if f.Get("loginTotpTirar") != "1" && atual != nil && atual.Login != nil {
			login.Totp = atual.Login.Totp
		}
	}
	var login2 *banco.LoginSistema
	usuario2 := cortarJS(strings.TrimSpace(f.Get("login2Usuario")), 120)
	senha2 := f.Get("login2Senha")
	if usuario2 != "" {
		if login == nil {
			erro("O segundo usuário usa a mesma página de login: preencha o login automático primeiro.")
			return
		}
		if strings.ToLower(usuario2) == strings.ToLower(login.Usuario) {
			erro("O segundo usuário precisa ser outro, com menos permissões que o principal.")
			return
		}
		senhaAntiga := ""
		if atual != nil && atual.Login2 != nil && atual.Login2.Usuario == usuario2 {
			senhaAntiga = atual.Login2.Senha
		}
		if senha2 == "" && senhaAntiga == "" {
			erro("Informe a senha do segundo usuário.")
			return
		}
		login2 = &banco.LoginSistema{Usuario: usuario2, Senha: senhaAntiga}
		if senha2 != "" {
			login2.Senha = s.D.Cofre.Cifrar(senha2)
		}
	}
	perfil := ""
	if perfilOK && perfilForm != "padrao" {
		perfil = perfilForm
	}
	obs := cortarJS(strings.TrimSpace(f.Get("obs")), 120)
	preencher := func(x *banco.Sistema) {
		x.Nome, x.URL, x.Obs, x.Responsavel, x.Inseguro = nome, endereco, obs, responsavel, f.Get("inseguro") == "1"
		x.Login, x.Login2, x.Agenda, x.Bloqueio, x.Manutencao = login, login2, agenda, bloqueio, manutencao
		x.OpenAPI, x.Navegador, x.Perfil = openapi, f.Get("navegador") == "1", perfil
		x.Rede = ""
		if r := f.Get("rede"); r == "interna" || r == "externa" {
			x.Rede = r
		}
	}
	s.D.Mu.Lock()
	if atual != nil {
		preencher(atual)
	} else {
		novo := &banco.Sistema{ID: banco.NovoID()}
		preencher(novo)
		novo.CriadoPor, novo.CriadoEm = p.U.ID, banco.ISO(agora)
		s.D.Sistemas = append(s.D.Sistemas, novo)
	}
	s.D.Mu.Unlock()
	s.D.SalvarSistemas()

	detalhe := nome + " (" + endereco + ")"
	if login != nil {
		detalhe += " com login automático"
		if login.Navegador {
			detalhe += " pelo navegador"
		}
		if login.Totp != "" {
			detalhe += " e código de verificação"
		}
	}
	if login2 != nil {
		detalhe += " e usuário comum"
	}
	if responsavel != nil {
		detalhe += ", responsável " + strings.Join(responsavel.Emails, " ")
	}
	s.D.Mu.RLock()
	if agenda != nil {
		detalhe += ", agendada " + telas.DescricaoAgenda(agenda)
	}
	if manutencao != nil {
		detalhe += ", manutenção até " + telas.FimManutencao(manutencao)
		if manutencao.Motivo != "" {
			detalhe += " (" + manutencao.Motivo + ")"
		}
	}
	s.D.Mu.RUnlock()
	acao := "sistema_add"
	if atual != nil {
		acao = "sistema_alterado"
	}
	s.D.Auditar(p.U.Login, acao, detalhe, p.IP)
	s.Ir(w, "/sistemas?ok=sistema")
}

func r2MesmoDia(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// ---------- Descobrir sistemas: nomes do domínio nos certificados públicos ----------

// A busca roda em segundo plano (pode levar minutos num domínio grande); uma de cada vez.
var r2Descobrindo struct {
	sync.Mutex
	atual *telas.DescobertaRodando
}

func (s *Servidor) r2Descoberta(w http.ResponseWriter, p *Pedido) {
	tela := func(c telas.Ctx, status int) {
		r2Descobrindo.Lock()
		var rodando *telas.DescobertaRodando
		if r2Descobrindo.atual != nil {
			x := *r2Descobrindo.atual
			rodando = &x
		}
		r2Descobrindo.Unlock()
		s.D.Mu.RLock()
		var d *banco.Descoberta
		if s.D.Preferencias.Descoberta != nil {
			x := *s.D.Preferencias.Descoberta
			d = &x
		}
		html := telas.TelaDescoberta(c, telas.OpcoesDescoberta{D: d, Rodando: rodando, Sugerido: r2DominioSugerido(s.D), Cadastrado: func(h string) bool { return r2HostCadastrado(s.D, h) }})
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	f := p.F
	if f == nil {
		tela(p.C, 200)
		return
	}
	dominio := strings.ToLower(strings.TrimSpace(f.Get("dominio")))
	dominio = r2ReCuringa.ReplaceAllString(r2ReAposDomin.ReplaceAllString(r2ReProtocolo.ReplaceAllString(dominio, ""), ""), "")
	if !r2DominioOK(dominio) {
		c := p.C
		c.Erro = "Domínio inválido. Use algo como empresa.com.br."
		c.Form = map[string]string{"dominio": dominio, "avisar": f.Get("avisar")}
		tela(c, 400)
		return
	}
	s.D.Mu.Lock()
	nova := &banco.Descoberta{}
	if ant := s.D.Preferencias.Descoberta; ant != nil && ant.Dominio == dominio {
		*nova = *ant
	}
	nova.Dominio, nova.Avisar = dominio, f.Get("avisar") == "1"
	s.D.Preferencias.Descoberta = nova
	s.D.Mu.Unlock()
	s.D.SalvarPreferencias()
	if f.Get("salvar") != "1" {
		go s.r2Descobrir(dominio, p.U.Login, p.IP)
	}
	s.Ir(w, "/sistemas/descobrir")
}

// r2Descobrir procura os nomes do domínio e guarda na descoberta. quem = "agenda" avisa os nomes novos.
func (s *Servidor) r2Descobrir(dominio, quem, ip string) {
	r2Descobrindo.Lock()
	if r2Descobrindo.atual != nil {
		r2Descobrindo.Unlock()
		return
	}
	r2Descobrindo.atual = &telas.DescobertaRodando{Dominio: dominio, Desde: banco.AgoraISO()}
	r2Descobrindo.Unlock()
	defer func() {
		r2Descobrindo.Lock()
		r2Descobrindo.atual = nil
		r2Descobrindo.Unlock()
		s.D.SalvarPreferencias()
	}()
	s.D.Mu.RLock()
	ant := banco.Descoberta{}
	if s.D.Preferencias.Descoberta != nil {
		ant = *s.D.Preferencias.Descoberta
	}
	s.D.Mu.RUnlock()

	var nomes []banco.NomeDescoberto
	var err error
	if ganchoDescobrirNomes == nil {
		err = errSemDescoberta
	} else {
		ctx, fim := context.WithTimeout(context.Background(), 30*time.Minute)
		nomes, err = ganchoDescobrirNomes(ctx, dominio)
		fim()
	}
	if err != nil {
		nova := ant
		nova.Dominio, nova.Erro, nova.ErroEm = dominio, err.Error(), banco.AgoraISO()
		s.D.Mu.Lock()
		s.D.Preferencias.Descoberta = &nova
		s.D.Mu.Unlock()
		return
	}
	var antes map[string]bool
	if ant.Dominio == dominio && ant.Nomes != nil {
		antes = map[string]bool{}
		for _, x := range ant.Nomes {
			antes[x.Nome] = true
		}
	}
	var novos []banco.NomeDescoberto
	if antes != nil {
		for i := range nomes {
			if !antes[nomes[i].Nome] {
				nomes[i].Novo = true
				novos = append(novos, nomes[i])
			}
		}
	}
	tomadasAntes := map[string]bool{}
	if ant.Dominio == dominio {
		for _, x := range ant.Nomes {
			if x.Tomada != nil {
				tomadasAntes[x.Nome] = true
			}
		}
	}
	var tomadasNovas []banco.NomeDescoberto
	for _, x := range nomes {
		if x.Tomada != nil && !tomadasAntes[x.Nome] {
			tomadasNovas = append(tomadasNovas, x)
		}
	}
	nova := ant
	nova.Dominio, nova.Em, nova.Nomes, nova.Erro = dominio, banco.AgoraISO(), nomes, ""
	s.D.Mu.Lock()
	s.D.Preferencias.Descoberta = &nova
	s.D.Mu.Unlock()
	detalhe := dominio + ": " + strconv.Itoa(len(nomes)) + " nomes"
	if antes != nil {
		detalhe += ", " + strconv.Itoa(len(novos)) + " novos"
	}
	s.D.Auditar(quem, "descoberta", detalhe, ip)
	if len(tomadasNovas) > 0 {
		lista := make([]string, len(tomadasNovas))
		for i, x := range tomadasNovas {
			lista[i] = x.Nome
		}
		s.D.Auditar(quem, "descoberta", dominio+": "+r2Plural(len(tomadasNovas), "nome pode ser tomado", "nomes podem ser tomados")+" ("+cortarJS(strings.Join(lista, ", "), 300)+")", ip)
	}
	if quem != "agenda" || ganchoAvisar == nil {
		return
	}
	link := ""
	s.D.Mu.RLock()
	if av := s.D.Preferencias.Avisos; av != nil && av.Endereco != "" {
		link = av.Endereco + "/sistemas/descobrir"
	}
	var naoCadastrados []banco.NomeDescoberto
	for _, x := range novos {
		if x.IP != "" && !r2HostCadastrado(s.D, x.Nome) {
			naoCadastrados = append(naoCadastrados, x)
		}
	}
	s.D.Mu.RUnlock()
	if len(tomadasNovas) > 0 {
		var linhas []string
		for _, x := range tomadasNovas[:min(15, len(tomadasNovas))] {
			linhas = append(linhas, "• "+x.Tomada.Motivo)
		}
		linhas = append(linhas, "Qualquer pessoa pode criar o serviço com esse nome e responder pela empresa. Apague o registro CNAME no DNS.")
		go ganchoAvisar(s, dominio+": "+r2Plural(len(tomadasNovas), "subdomínio pode ser tomado", "subdomínios podem ser tomados"), linhas, link)
	}
	if len(naoCadastrados) > 0 {
		var linhas []string
		for _, x := range naoCadastrados[:min(15, len(naoCadastrados))] {
			l := x.Nome + " (" + x.IP + ")"
			if x.Atencao {
				l += ": parece ambiente de teste ou administração"
			}
			linhas = append(linhas, l)
		}
		linhas = append(linhas, "Ganharam certificado HTTPS público e não estão cadastrados na Sonda. Confira se devem existir e cadastre para testar.")
		go ganchoAvisar(s, r2Plural(len(naoCadastrados), "nome novo", "nomes novos")+" em "+dominio, linhas, link)
	}
}

type r2Erro string

func (e r2Erro) Error() string { return string(e) }

const errSemDescoberta = r2Erro("esta versão ainda não procura os nomes do domínio")

func r2Plural(n int, um, varios string) string {
	if n == 1 {
		return "1 " + um
	}
	return strconv.Itoa(n) + " " + varios
}

// r2HostCadastrado: algum sistema usa este nome? Quem chama segura s.D.Mu.RLock().
func r2HostCadastrado(d *banco.Dados, h string) bool {
	for _, x := range d.Sistemas {
		if r2Hostname(x.URL) == h {
			return true
		}
	}
	return false
}

// r2DominioSugerido: o domínio mais usado nos sistemas cadastrados. Quem chama segura s.D.Mu.RLock().
func r2DominioSugerido(d *banco.Dados) string {
	conta := map[string]int{}
	var ordem []string
	segundo := regras.RegrasCadastro().SegundoNivel.Rotulos
	for _, x := range d.Sistemas {
		h := r2Hostname(x.URL)
		if h == "" || !strings.Contains(h, ".") {
			continue
		}
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			continue
		}
		p := strings.Split(h, ".")
		n := 2
		if len(p) >= 2 && slices.Contains(segundo, p[len(p)-2]) && len(p[len(p)-1]) == 2 {
			n = 3
		}
		d := strings.Join(p[max(0, len(p)-n):], ".")
		if _, ja := conta[d]; !ja {
			ordem = append(ordem, d)
		}
		conta[d]++
	}
	melhor := ""
	for _, d := range ordem { // empate: fica o primeiro (sort estável do JavaScript)
		if melhor == "" || conta[d] > conta[melhor] {
			melhor = d
		}
	}
	return melhor
}
