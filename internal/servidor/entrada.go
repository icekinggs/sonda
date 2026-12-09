package servidor

import (
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Restauração de backup na instalação (/instalar/restaurar): o recurso de backup preenche.
var restaurarNaInstalacao func(s *Servidor, w http.ResponseWriter, f *Form, ip string)

// instalar: primeiro acesso, cria o administrador com o código impresso no servidor.
func (s *Servidor) instalar(w http.ResponseWriter, req *http.Request, caminho, ip string) bool {
	s.instalacao.Lock()
	token := s.instalacao.token
	s.instalacao.Unlock()
	if token == "" {
		return false
	}
	arq := s.arqToken()
	if caminho == "/instalar/restaurar" && req.Method == http.MethodPost {
		f, err := lerForm(req, maxBackup())
		erro := func(m string, st int) { s.Responder(w, st, telas.TelaInstalar(telas.Ctx{ErroRestaurar: m}, arq)) }
		if err != nil {
			erro("O arquivo veio incompleto ou grande demais.", 413)
			return true
		}
		if s.tent.Bloqueado(ip) {
			erro("Muitas tentativas. Espere 15 minutos.", 429)
			return true
		}
		if !iguais(strings.TrimSpace(f.Get("token")), token) {
			s.tent.Errou(ip)
			erro("Código de instalação incorreto.", 400)
			return true
		}
		if restaurarNaInstalacao == nil {
			erro("Esta versão ainda não restaura backup na instalação.", 501)
			return true
		}
		restaurarNaInstalacao(s, w, f, ip)
		return true
	}
	if caminho != "/instalar" {
		s.Ir(w, "/instalar")
		return true
	}
	if req.Method != http.MethodPost {
		s.Responder(w, 200, telas.TelaInstalar(telas.Ctx{}, arq))
		return true
	}
	f, err := lerForm(req, 0)
	if err != nil {
		s.Responder(w, 400, telas.TelaInstalar(telas.Ctx{Erro: "Formulário inválido."}, arq))
		return true
	}
	erro := func(m string) {
		s.Responder(w, 400, telas.TelaInstalar(telas.Ctx{Erro: m, Nome: f.Get("nome"), Login: f.Get("login"), Empresa: f.Get("empresa")}, arq))
	}
	if s.tent.Bloqueado(ip) {
		erro("Muitas tentativas. Espere 15 minutos.")
		return true
	}
	if !iguais(strings.TrimSpace(f.Get("token")), token) {
		s.tent.Errou(ip)
		erro("Código de instalação incorreto.")
		return true
	}
	login := strings.ToLower(strings.TrimSpace(f.Get("login")))
	nome := cortarJS(strings.TrimSpace(f.Get("nome")), 80)
	if nome == "" || !LoginOK.MatchString(login) {
		erro("Preencha nome e um usuário com 3 a 40 letras, números, ponto, hífen ou sublinhado.")
		return true
	}
	if tamanhoJS(f.Get("senha")) < 12 {
		erro("A senha precisa ter pelo menos 12 caracteres.")
		return true
	}
	if f.Get("senha") != f.Get("senha2") {
		erro("As senhas não conferem.")
		return true
	}
	h := banco.HashSenha(f.Get("senha"))
	commit := telas.Versao.Commit
	s.D.Mu.Lock()
	s.D.Usuarios = append(s.D.Usuarios, &banco.Usuario{ID: banco.NovoID(), Nome: nome, Login: login, Papel: "admin", Ativo: true, NotasVistas: &commit, CriadoEm: banco.AgoraISO(), Sal: h.Sal, Hash: h.Hash})
	s.D.Preferencias.Empresa = nomeEmpresa(f.Get("empresa"))
	s.D.Mu.Unlock()
	s.D.SalvarUsuarios()
	s.D.SalvarPreferencias()
	s.instalacao.Lock()
	s.instalacao.token = ""
	s.instalacao.Unlock()
	os.Remove(arq)
	s.D.Auditar(login, "instalar", "", ip)
	s.Ir(w, "/login?ok=instalado")
	return true
}

// Login pela conta da empresa: o recurso de SSO preenche (devolve nil se não estiver configurado).
var ssoConfigurado = func(s *Servidor) bool { return false }

// login: /login (senha) e /login/codigo (segunda etapa).
func (s *Servidor) login(w http.ResponseWriter, req *http.Request, caminho, ip string) bool {
	if caminho != "/login" && caminho != "/login/codigo" {
		return false
	}
	// Quem já está logado e volta para a entrada segue direto para a visão geral.
	if req.Method != http.MethodPost {
		if _, _, _, ok := s.sessaoDe(req); ok {
			s.Ir(w, "/")
			return true
		}
	}
	if caminho == "/login/codigo" {
		s.codigo(w, req, ip)
		return true
	}
	if req.Method != http.MethodPost {
		s.Responder(w, 200, telas.TelaLogin(telas.Ctx{Aviso: Avisos[req.URL.Query().Get("ok")]}, ssoConfigurado(s)))
		return true
	}
	f, err := lerForm(req, 0)
	if err != nil {
		s.Responder(w, 400, telas.TelaLogin(telas.Ctx{Erro: "Formulário inválido."}, false))
		return true
	}
	login := strings.ToLower(strings.TrimSpace(f.Get("login")))
	if s.tent.Bloqueado(ip, "u:"+login) {
		s.Responder(w, 429, telas.TelaLogin(telas.Ctx{Erro: "Muitas tentativas. Espere 15 minutos.", Login: login}, false))
		return true
	}
	var u *banco.Usuario
	s.D.Mu.RLock()
	for _, x := range s.D.Usuarios {
		if x.Login == login {
			u = x
		}
	}
	sal, hash, ativo := "", "", false
	if u != nil {
		sal, hash, ativo = u.Sal, u.Hash, u.Ativo
	}
	s.D.Mu.RUnlock()
	if !banco.ConfereSenha(f.Get("senha"), sal, hash) || !ativo {
		s.tent.Errou(ip, "u:"+login)
		motivo := "senha incorreta"
		switch {
		case login == "":
			motivo = "usuário em branco"
		case u == nil:
			motivo = "usuário não existe"
		case !ativo:
			motivo = "conta desativada"
		}
		s.D.Auditar(cortarJS(login, 40), "login_falhou", motivo, ip)
		s.Responder(w, 401, telas.TelaLogin(telas.Ctx{Erro: "Usuário ou senha incorretos.", Login: login}, false))
		return true
	}
	// Com duas etapas ligadas, a senha certa só leva à tela do código (vale 5 minutos).
	if u.DuasEtapas != nil && u.DuasEtapas.Ativo {
		t := s.etapas.nova(u.ID)
		s.Responder(w, 200, telas.TelaCodigo(telas.Ctx{}), [2]string{"set-cookie", s.cookieEtapa() + "=" + t + s.atributosCookie("/login", 300, "Strict")})
		return true
	}
	s.entrou(w, u, ip, login, "", "", false)
	return true
}

var reEtapa = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (s *Servidor) codigo(w http.ResponseWriter, req *http.Request, ip string) {
	if req.Method != http.MethodPost {
		s.Ir(w, "/login")
		return
	}
	t := cookieDe(req, s.cookieEtapa(), reEtapa)
	e := s.etapas.pegar(t)
	var u *banco.Usuario
	if e != nil {
		u = s.D.Usuario(e.usuarioID)
	}
	if u == nil || !u.Ativo || u.DuasEtapas == nil || !u.DuasEtapas.Ativo {
		if t != "" {
			s.etapas.apagar(t)
		}
		s.Responder(w, 401, telas.TelaLogin(telas.Ctx{Erro: "O tempo para digitar o código acabou. Entre de novo."}, false))
		return
	}
	f, err := lerForm(req, 0)
	if err != nil {
		s.Responder(w, 400, telas.TelaCodigo(telas.Ctx{Erro: "Formulário inválido."}))
		return
	}
	if s.tent.Bloqueado(ip, "u:"+u.Login) {
		s.etapas.apagar(t)
		s.Responder(w, 429, telas.TelaLogin(telas.Ctx{Erro: "Muitas tentativas. Espere 15 minutos.", Login: u.Login}, false))
		return
	}
	codigo := cortarJS(strings.TrimSpace(f.Get("codigo")), 20)
	s.D.Mu.Lock()
	de := u.DuasEtapas
	segredo, _ := s.D.Cofre.Decifrar(de.Segredo)
	passo := banco.ConferirCodigo(segredo, codigo, de.Ultimo, time.Now())
	var resto []string
	usouRecuperacao := false
	if passo == 0 {
		resto, usouRecuperacao = banco.UsarRecuperacao(de.Recuperacao, codigo)
	}
	if passo == 0 && !usouRecuperacao {
		e.erros++
		erros := e.erros
		s.D.Mu.Unlock()
		s.tent.Errou(ip, "u:"+u.Login)
		s.D.Auditar(u.Login, "login_falhou", "código de verificação incorreto", ip)
		if erros >= 5 {
			s.etapas.apagar(t)
			s.Responder(w, 401, telas.TelaLogin(telas.Ctx{Erro: "Código errado muitas vezes. Entre de novo.", Login: u.Login}, false))
			return
		}
		s.Responder(w, 401, telas.TelaCodigo(telas.Ctx{Erro: "Código incorreto. Confira no app e digite o que está aparecendo agora."}))
		return
	}
	detalhe := "com verificação em duas etapas"
	if passo != 0 {
		de.Ultimo = passo
	} else {
		de.Recuperacao = resto
		detalhe = "com código de recuperação"
	}
	s.D.Mu.Unlock()
	s.etapas.apagar(t)
	if usouRecuperacao {
		s.D.Auditar(u.Login, "codigo_recuperacao_usado", "Sobraram "+strconv.Itoa(len(resto)), ip)
	}
	seguro := ""
	if s.HTTPS {
		seguro = "; Secure"
	}
	s.entrou(w, u, ip, u.Login, s.cookieEtapa()+"=; Max-Age=0; Path=/login"+seguro, detalhe, false)
}
