package servidor

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Sessões: a chave é o hash do cookie (quem lê o arquivo não consegue entrar com ele). Ficam gravadas em
// sessoes.json, no mesmo formato da versão anterior: atualizar (ou migrar para esta versão) não derruba ninguém.
// Depois de restaurar um backup, todo mundo entra de novo.

const duracaoSessao = 8 * time.Hour

type Sessao struct {
	UsuarioID string `json:"usuarioId"`
	CSRF      string `json:"csrf"`
	Expira    int64  `json:"expira"` // milissegundos desde 1970, como Date.now()
}

type Sessoes struct {
	mu    sync.Mutex
	m     map[string]Sessao
	arq   string
	sujas bool
}

var (
	reHash64 = regexp.MustCompile(`^[a-f0-9]{64}$`)
	reHash32 = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

func hashSessao(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func aleatorioHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func abrirSessoes(dir string, restaurou bool) *Sessoes {
	s := &Sessoes{m: map[string]Sessao{}, arq: filepath.Join(dir, "sessoes.json")}
	if restaurou {
		return s
	}
	b, err := os.ReadFile(s.arq)
	if err != nil {
		return s
	}
	var lidas map[string]Sessao
	if json.Unmarshal(b, &lidas) != nil {
		return s // arquivo estranho: todo mundo entra de novo
	}
	agora := time.Now().UnixMilli()
	for k, x := range lidas {
		if reHash64.MatchString(k) && x.Expira > agora && x.UsuarioID != "" && reHash32.MatchString(x.CSRF) {
			s.m[k] = x
		}
	}
	return s
}

// Nova abre uma sessão e devolve o token do cookie (só o hash fica guardado).
func (s *Sessoes) Nova(usuarioID string) (token string) {
	token = aleatorioHex(32)
	s.mu.Lock()
	s.m[hashSessao(token)] = Sessao{UsuarioID: usuarioID, CSRF: aleatorioHex(16), Expira: time.Now().Add(duracaoSessao).UnixMilli()}
	s.sujas = true
	s.mu.Unlock()
	s.Gravar()
	return token
}

// Pegar devolve a chave (hash) e a sessão do token, se ainda vale.
func (s *Sessoes) Pegar(token string) (string, Sessao, bool) {
	k := hashSessao(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[k]
	if !ok || x.Expira < time.Now().UnixMilli() {
		return "", Sessao{}, false
	}
	return k, x, true
}

func (s *Sessoes) Apagar(chave string) {
	s.mu.Lock()
	delete(s.m, chave)
	s.sujas = true
	s.mu.Unlock()
	s.Gravar()
}

// ApagarDoUsuario derruba todas as sessões de alguém (troca de senha, desativação), menos a chave informada.
func (s *Sessoes) ApagarDoUsuario(usuarioID, manter string) {
	s.mu.Lock()
	for k, x := range s.m {
		if x.UsuarioID == usuarioID && k != manter {
			delete(s.m, k)
			s.sujas = true
		}
	}
	s.mu.Unlock()
	s.Gravar()
}

// Gravar grava as sessões vivas. Sem conseguir gravar, as pessoas só precisam entrar de novo depois de reiniciar.
func (s *Sessoes) Gravar() {
	s.mu.Lock()
	agora := time.Now().UnixMilli()
	vivas := map[string]Sessao{}
	for k, x := range s.m {
		if x.Expira > agora {
			vivas[k] = x
		}
	}
	s.sujas = false
	s.mu.Unlock()
	if b, err := banco.JSONCompacto(vivas); err == nil {
		banco.GravarBytes(s.arq, b, 0o600)
	}
}
