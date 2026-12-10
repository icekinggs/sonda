package servidor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

func TestM1RegrasRecusadas(t *testing.T) {
	a := r2Novo(t)
	tgz, err := regras.EmpacotarPadrao(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/regras.tar.gz":
			w.Write(tgz)
		case "/regras.tar.gz.sig":
			w.Write([]byte("AAAA"))
		default:
			http.NotFound(w, q)
		}
	}))
	defer srv.Close()
	t.Setenv("SONDA_REGRAS_URL", srv.URL+"/regras.tar.gz")
	m1AtualizarRegras(context.Background(), a.s)
	if !strings.HasPrefix(a.ultimaAuditoria(), "regras_recusadas|assinatura inválida") {
		t.Fatal("assinatura inválida deveria ser recusada e auditada:", a.ultimaAuditoria())
	}
	if _, err := os.Stat(filepath.Join(a.s.D.Dir, "regras", "motor.json")); err == nil {
		t.Fatal("não pode gravar pacote recusado")
	}
	// Fora do ar ou sem pacote publicado: só o log, nada na auditoria.
	t.Setenv("SONDA_REGRAS_URL", srv.URL+"/nada.tar.gz")
	antes := len(a.auditoria())
	m1AtualizarRegras(context.Background(), a.s)
	t.Setenv("SONDA_REGRAS_URL", "desligado")
	m1AtualizarRegras(context.Background(), a.s)
	if len(a.auditoria()) != antes {
		t.Fatal("falha de rede não vai para a auditoria")
	}
}

func TestM1RegrasProprias(t *testing.T) {
	a := r2Novo(t)
	original, conjunto := regras.Motor(), regras.Atual()
	defer func() { regras.UsarMotor(original); regras.Usar(conjunto) }()
	pasta := filepath.Join(a.s.D.Dir, "regras", "proprias")
	os.MkdirAll(pasta, 0o755)
	os.WriteFile(filepath.Join(pasta, "empresa.json"), []byte(`{"jwtSegredos": ["segredo-da-empresa"]}`), 0o644)
	m1CarregarRegras(a.s)
	if l := regras.Motor().JWTSegredos; l[len(l)-1] != "segredo-da-empresa" {
		t.Fatal("regras próprias não entraram")
	}
	os.WriteFile(filepath.Join(pasta, "zz.json"), []byte(`{"campoInventado": 1}`), 0o644)
	m1CarregarRegras(a.s)
	if !strings.HasPrefix(a.ultimaAuditoria(), "regras_proprias_invalidas|") || len(regras.Motor().JWTSegredos) != len(original.JWTSegredos) {
		t.Fatal("própria inválida: sobe sem as próprias e audita", a.ultimaAuditoria())
	}
}

func TestM1BaseNoServidor(t *testing.T) {
	a := r2Novo(t)
	antes := baseAberta.Load()
	defer baseAberta.Store(antes)
	baseAberta.Store(nil)
	if e := (baseDoServidor{}).Estado(); e.GeradaEm != "" || e.Rodando {
		t.Fatal("sem base aberta")
	}
	(baseDoServidor{}).Atualizar() // sem base: não faz nada
	os.WriteFile(filepath.Join(a.s.D.Dir, "base-falhas.json"), []byte(`{"geradaEm":"2026-12-01T00:00:00.000Z","falhou":["PHP"],"componentes":{"jquery":{"falhas":[["CVE-2099-1","alta",[[null,"9.0.0"]],"x"]]}}}`), 0o644)
	t.Setenv("SONDA_BASE_ESPERA", "1000000000")
	ctx, cancelar := context.WithCancel(context.Background())
	cancelar()
	m1RotinaBase(ctx, a.s)
	e := (baseDoServidor{}).Estado()
	if e.GeradaEm != "2026-12-01T00:00:00.000Z" || e.Total != 1 || e.Componentes != 1 || len(e.Falhou) != 1 {
		t.Fatalf("estado da base: %+v", e)
	}
	if m1Espera("SONDA_BASE_ESPERA", 5) != 1000000000*time.Millisecond || m1Espera("NAO_EXISTE_X", 5) != 5*time.Millisecond {
		t.Fatal("espera")
	}
}
