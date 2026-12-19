package servidor

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// RotaPublica: atende antes do login (login pela conta da empresa, API do pipeline, link de relatório).
type RotaPublica func(s *Servidor, w http.ResponseWriter, req *http.Request, caminho, ip string) bool

var rotasPublicas []RotaPublica

// rotasRegistradas: cada arquivo de recurso acrescenta as suas num init() com registrar(...).
var rotasRegistradas []Rota

func registrar(r ...Rota) { rotasRegistradas = append(rotasRegistradas, r...) }

// antesDoPorteiro: rotas que valem antes da conferência de página só de administrador
// (como a exigência de duas etapas, que leva qualquer pessoa para a tela de ligar).
var antesDoPorteiro []Rota

func registrarAntes(r ...Rota) { antesDoPorteiro = append(antesDoPorteiro, r...) }

// registrarPublica: rota atendida antes do login.
func registrarPublica(r ...RotaPublica) { rotasPublicas = append(rotasPublicas, r...) }

// Caminhos só de administrador (e tudo abaixo deles).
var soAdmin = []string{"/sistemas", "/usuarios", "/auditoria", "/atualizacoes", "/configuracoes", "/endereco", "/avisos", "/chamados", "/backup", "/integracoes", "/ia"}

var reVolta = regexp.MustCompile(`^/[^/\\]`)

func (s *Servidor) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	caminho := req.URL.Path
	ip := ipDe(req)
	if e, ok := s.estaticos[caminho]; ok {
		s.Responder(w, 200, string(e.dados), [2]string{"Content-Type", e.tipo}, [2]string{"Cache-Control", "max-age=3600"})
		return
	}
	if s.instalar(w, req, caminho, ip) {
		return
	}
	if s.login(w, req, caminho, ip) {
		return
	}
	for _, r := range rotasPublicas {
		if r(s, w, req, caminho, ip) {
			return
		}
	}

	chave, sess, u, ok := s.sessaoDe(req)
	if !ok {
		s.Ir(w, "/login")
		return
	}
	p := &Pedido{Req: req, Caminho: caminho, IP: ip, Sessao: chave, CSRF: sess.CSRF, U: u}
	p.C = telas.Ctx{U: u, CSRF: sess.CSRF, Aviso: Avisos[req.URL.Query().Get("ok")], Caminho: req.URL.RequestURI(), Agora: time.Now()}
	if alertaCertificado != nil && u.Papel == "admin" {
		p.C.AlertaCertificado = alertaCertificado()
	}
	if req.Method == http.MethodPost {
		var max int64
		if caminho == "/backup/restaurar" && u.Papel == "admin" {
			max = maxBackup()
		}
		f, err := lerForm(req, max)
		if err != nil {
			status := 400
			if err == errGrande {
				status = 413
			}
			s.Responder(w, status, telas.TelaErro(p.C, status, "Requisição inválida.", "O envio foi grande demais ou veio estragado."))
			return
		}
		if !iguais(f.Get("csrf"), sess.CSRF) {
			s.Responder(w, 403, telas.TelaErro(p.C, 403, "Requisição inválida.", "O formulário expirou ou veio de outra página. Recarregue a página e tente de novo."))
			return
		}
		p.F = f
	}

	if caminho == "/sair" && p.F != nil {
		s.sessoes.Apagar(chave)
		s.D.Auditar(u.Login, "sair", "", ip)
		seguro := ""
		if s.HTTPS {
			seguro = "; Secure"
		}
		s.Ir(w, "/login", [2]string{"set-cookie", s.cookie + "=; Max-Age=0; Path=/" + seguro})
		return
	}
	// Fechou a nota de atualização: não mostra de novo para esta pessoa nesta versão.
	if caminho == "/novidades/visto" && p.F != nil {
		s.D.Mu.Lock()
		c := telas.Versao.Commit
		u.NotasVistas = &c
		s.D.Mu.Unlock()
		s.D.SalvarUsuarios()
		volta := p.F.Get("volta")
		if !reVolta.MatchString(volta) && volta != "/" { // só caminho interno (evita redirecionar para outro site)
			volta = "/"
		}
		s.Ir(w, volta)
		return
	}
	if caminho == "/conta" {
		s.conta(w, p)
		return
	}
	if u.TrocarSenha {
		s.Ir(w, "/conta")
		return
	}
	for _, r := range antesDoPorteiro {
		if r(s, w, p) {
			return
		}
	}
	for _, a := range soAdmin {
		if (caminho == a || strings.HasPrefix(caminho, a+"/")) && u.Papel != "admin" {
			s.Responder(w, 403, telas.TelaErro(p.C, 403, "Só administradores acessam esta página.", "Sua conta é de analista. Se você precisa deste acesso, fale com um administrador da Sonda."))
			return
		}
	}
	for _, r := range rotasRegistradas {
		if r(s, w, p) {
			return
		}
	}
	for _, r := range s.rotas {
		if r(s, w, p) {
			return
		}
	}
	s.Responder(w, 404, telas.TelaErro(p.C, 404, "Página não encontrada", "O endereço não existe ou foi removido."))
}

// Ganchos preenchidos por outros recursos (endereço/HTTPS, backup) quando forem portados.
var (
	alertaCertificado func() string
	maxBackup         = func() int64 { return 512 << 20 }
)

// conta: trocar a própria senha.
func (s *Servidor) conta(w http.ResponseWriter, p *Pedido) {
	f, u := p.F, p.U
	if f == nil {
		s.Responder(w, 200, telas.TelaConta(p.C))
		return
	}
	erro := func(m string) { c := p.C; c.Erro = m; s.Responder(w, 400, telas.TelaConta(c)) }
	if !banco.ConfereSenha(f.Get("atual"), u.Sal, u.Hash) {
		erro("Senha atual incorreta.")
		return
	}
	if tamanhoJS(f.Get("senha")) < 12 {
		erro("A nova senha precisa ter pelo menos 12 caracteres.")
		return
	}
	if f.Get("senha") != f.Get("senha2") {
		erro("As senhas não conferem.")
		return
	}
	if f.Get("senha") == f.Get("atual") {
		erro("A nova senha precisa ser diferente da atual.")
		return
	}
	nova := banco.HashSenha(f.Get("senha"))
	s.D.Mu.Lock()
	u.Sal, u.Hash, u.TrocarSenha = nova.Sal, nova.Hash, false
	s.D.Mu.Unlock()
	s.D.SalvarUsuarios()
	s.sessoes.ApagarDoUsuario(u.ID, p.Sessao) // derruba outras sessões
	s.D.Auditar(u.Login, "senha_trocada", "", p.IP)
	s.Ir(w, "/?ok=senha")
}
