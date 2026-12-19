// Package servidor: o servidor web da Sonda (porta da versão em JavaScript, app/server.js).
package servidor

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Código de saída combinado com o inicializador: "reinicie (com a versão nova)".
const Reiniciar = 75

type Servidor struct {
	D          *banco.Dados
	HTTPS      bool
	cookie     string
	sessoes    *Sessoes
	tent       *Tentativas
	etapas     *etapas
	instalacao struct {
		sync.Mutex
		token string
	}
	estaticos map[string]estatico
	rotas     []Rota
	// Sair pede para o programa terminar com este código (ex.: Reiniciar). Preenchido pelo main.
	Sair func(codigo int)
}

// Rota: atende o pedido de quem já entrou e devolve true se tratou o caminho.
type Rota func(s *Servidor, w http.ResponseWriter, r *Pedido) bool

// Pedido: tudo o que uma rota precisa sobre quem pediu.
type Pedido struct {
	Req     *http.Request
	Caminho string
	IP      string
	Sessao  string // chave (hash) da sessão
	CSRF    string
	U       *banco.Usuario
	C       telas.Ctx
	F       *Form // nil em GET
}

type estatico struct {
	tipo  string
	dados []byte
}

// Mensagens curtas depois de redirecionar (?ok=...).
var Avisos = map[string]string{
	"link_revogado": "Link revogado: ele para de abrir na hora.", "senha": "Senha alterada.", "sistema": "Sistema salvo.", "removido": "Sistema removido.", "cancelada": "Varredura cancelada.",
	"excluida": "Varredura excluída.", "endereco": "Configuração salva. Acompanhe abaixo.", "continuando": "Conferindo o TXT e pedindo o certificado.", "tratada": "Tratamento da falha salvo.", "retestada": "Teste de novo concluído. Veja o resultado na falha.", "ia": "Pronto: o texto da IA está no relatório.", "ia_triagem": "Segunda opinião pronta: veja o selo da IA em cada falha duvidosa.", "chamado": "Chamado aberto. A falha ficou Em correção, com o número do chamado.", "alterado": "Usuário alterado.", "instalado": "Administrador criado. Entre com o usuário e a senha que você escolheu.", "restaurado": "Backup restaurado. Entre com um usuário e senha do backup.", "revogada": "Chave revogada. O pipeline que a usava para de funcionar na hora.",
}

// Novo prepara o servidor sobre os dados já abertos.
func Novo(d *banco.Dados) (*Servidor, error) {
	s := &Servidor{D: d, HTTPS: d.Config.HTTPS != nil, tent: novasTentativas(), etapas: novasEtapas()}
	s.cookie = "sonda"
	if s.HTTPS {
		s.cookie = "__Host-sonda"
	}
	restaurou := s.registrarRestauracao()
	s.sessoes = abrirSessoes(d.Dir, restaurou)
	if len(d.Usuarios) == 0 {
		b := make([]byte, 9)
		rand.Read(b)
		s.instalacao.token = base64.RawURLEncoding.EncodeToString(b)
		if err := os.WriteFile(s.arqToken(), []byte(s.instalacao.token+"\n"), 0o600); err != nil {
			return nil, err
		}
	}
	s.estaticos = map[string]estatico{}
	for caminho, tipo := range map[string]string{
		"/estilo.css": "text/css; charset=utf-8", "/fontes/ibm-plex-sans-var.woff2": "font/woff2",
		"/fontes/ibm-plex-mono-400.woff2": "font/woff2", "/fontes/ibm-plex-mono-500.woff2": "font/woff2",
	} {
		if b, err := fs.ReadFile(sonda.Estaticos, "app"+caminho); err == nil {
			s.estaticos[caminho] = estatico{tipo, b}
		}
	}
	telas.D = d
	return s, nil
}

func (s *Servidor) arqToken() string { return filepath.Join(s.D.Dir, "codigo-instalacao.txt") }

// Registrar acrescenta rotas (cada arquivo de recurso registra as suas).
func (s *Servidor) Registrar(r ...Rota) { s.rotas = append(s.rotas, r...) }

// registrarRestauracao: se acabou de restaurar um backup, registra na auditoria e avisa que as sessões caem.
func (s *Servidor) registrarRestauracao() bool {
	arq := filepath.Join(s.D.Dir, "restaurado.json")
	var r struct{ Quem, CriadoEm, Anteriores, IP string }
	b, err := os.ReadFile(arq)
	if err != nil {
		return false
	}
	if banco.LerJSON(arq, &r) == nil && len(b) > 0 {
		quem := r.Quem
		if quem == "" {
			quem = "sonda"
		}
		quando := r.CriadoEm
		if t, err := time.Parse(time.RFC3339, r.CriadoEm); err == nil {
			quando = telas.DataHoraLonga(t)
		}
		s.D.Auditar(quem, "backup_restaurado", "Backup de "+quando+" restaurado. Os dados que estavam aqui foram guardados em "+r.Anteriores+".", r.IP)
	}
	os.Remove(arq)
	return true
}

// ---------- Respostas ----------

func (s *Servidor) cabecalhos(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	if s.HTTPS {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

// Responder envia HTML (ou outro tipo, se extra trouxer content-type) com os cabeçalhos de segurança.
func (s *Servidor) Responder(w http.ResponseWriter, status int, corpo string, extra ...[2]string) {
	h := w.Header()
	s.cabecalhos(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	for _, x := range extra {
		if strings.EqualFold(x[0], "set-cookie") {
			h.Add("Set-Cookie", x[1])
		} else {
			h.Set(x[0], x[1])
		}
	}
	w.WriteHeader(status)
	w.Write([]byte(corpo))
}

// Ir redireciona com 303 (depois de um POST, o navegador pede a página nova com GET).
func (s *Servidor) Ir(w http.ResponseWriter, para string, extra ...[2]string) {
	s.Responder(w, http.StatusSeeOther, "", append([][2]string{{"Location", para}}, extra...)...)
}

func (s *Servidor) atributosCookie(caminho string, maxIdade int, samesite string) string {
	a := "; HttpOnly; SameSite=" + samesite + "; Path=" + caminho + "; Max-Age=" + strconv.Itoa(maxIdade)
	if s.HTTPS {
		a += "; Secure"
	}
	return a
}

// cookieDe lê o valor do cookie nome se casar com o formato.
func cookieDe(req *http.Request, nome string, formato *regexp.Regexp) string {
	c, err := req.Cookie(nome)
	if err != nil || !formato.MatchString(c.Value) {
		return ""
	}
	return c.Value
}

var reToken64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func iguais(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ---------- Sessão ----------

func (s *Servidor) sessaoDe(req *http.Request) (string, Sessao, *banco.Usuario, bool) {
	t := cookieDe(req, s.cookie, reToken64)
	if t == "" {
		return "", Sessao{}, nil, false
	}
	k, x, ok := s.sessoes.Pegar(t)
	if !ok {
		return "", Sessao{}, nil, false
	}
	u := s.D.Usuario(x.UsuarioID)
	if u == nil || !u.Ativo { // desativar o usuário derruba a sessão na hora
		s.sessoes.Apagar(k)
		return "", Sessao{}, nil, false
	}
	return k, x, u, true
}

// abrirSessao entra e volta para a visão geral. viaPagina: voltando de outro site (login da empresa),
// o navegador não manda o cookie Strict num redirecionamento; uma página que segue sozinha resolve.
func (s *Servidor) abrirSessao(w http.ResponseWriter, u *banco.Usuario, aviso, outroCookie string, viaPagina bool) {
	token := s.sessoes.Nova(u.ID)
	extra := [][2]string{{"set-cookie", s.cookie + "=" + token + s.atributosCookie("/", 28800, "Strict")}}
	if outroCookie != "" {
		extra = append(extra, [2]string{"set-cookie", outroCookie})
	}
	if viaPagina {
		s.Responder(w, 200, telas.TelaEntrando(), extra...)
		return
	}
	destino := "/"
	if aviso != "" {
		destino = "/?ok=" + aviso
	}
	s.Ir(w, destino, extra...)
}

// entrou: login completo (senha e, se ligada, o código). Zera as tentativas e registra.
func (s *Servidor) entrou(w http.ResponseWriter, u *banco.Usuario, ip, login, outroCookie, detalhe string, viaPagina bool) {
	s.tent.Limpar("u:" + login)
	s.D.Mu.Lock()
	u.UltimoAcesso = banco.AgoraISO()
	s.D.Mu.Unlock()
	s.D.SalvarUsuarios()
	s.D.Auditar(u.Login, "login", detalhe, ip)
	s.abrirSessao(w, u, "", outroCookie, viaPagina)
}

// ---------- Segunda etapa do login ----------

type etapa struct {
	usuarioID string
	expira    time.Time
	erros     int
}

type etapas struct {
	mu sync.Mutex
	m  map[string]*etapa
}

func novasEtapas() *etapas { return &etapas{m: map[string]*etapa{}} }

func (e *etapas) nova(usuarioID string) string {
	t := aleatorioHex(32)
	e.mu.Lock()
	for k, x := range e.m {
		if time.Now().After(x.expira) {
			delete(e.m, k)
		}
	}
	e.m[t] = &etapa{usuarioID: usuarioID, expira: time.Now().Add(5 * time.Minute)}
	e.mu.Unlock()
	return t
}

func (e *etapas) pegar(t string) *etapa {
	e.mu.Lock()
	defer e.mu.Unlock()
	x := e.m[t]
	if x == nil || time.Now().After(x.expira) {
		return nil
	}
	return x
}

func (e *etapas) apagar(t string) { e.mu.Lock(); delete(e.m, t); e.mu.Unlock() }

func (s *Servidor) cookieEtapa() string {
	if s.HTTPS {
		return "__Secure-sonda-etapa"
	}
	return "sonda-etapa"
}
