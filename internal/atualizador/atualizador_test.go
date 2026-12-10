package atualizador

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/icekinggs/sonda/internal/assinatura"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// O "executável baixado" nos testes é uma cópia do próprio binário de teste: com ATUALIZADOR_TESTE_VERSAO
// definida e "--versao" nos argumentos, ele responde como a Sonda responderia e sai.
func TestMain(m *testing.M) {
	if v, ok := os.LookupEnv("ATUALIZADOR_TESTE_VERSAO"); ok {
		for _, a := range os.Args[1:] {
			if a == "--versao" {
				fmt.Print(strings.ReplaceAll(v, "|", "\n"))
				os.Exit(0)
			}
		}
	}
	os.Exit(m.Run())
}

const shaNovo = "1234567890abcdef1234567890abcdef12345678"

type githubFalso struct {
	mu       sync.Mutex
	releases []map[string]any
	arquivos map[int64][]byte
	pedidos  []string
	tokens   []string
	status   int
}

func (g *githubFalso) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pedidos = append(g.pedidos, r.URL.String())
	g.tokens = append(g.tokens, r.Header.Get("Authorization"))
	if g.status != 0 {
		w.WriteHeader(g.status)
		return
	}
	if r.URL.Path == "/repos/icekinggs/sonda/releases" {
		json.NewEncoder(w).Encode(g.releases)
		return
	}
	var id int64
	if _, err := fmt.Sscanf(r.URL.Path, "/repos/icekinggs/sonda/releases/assets/%d", &id); err == nil {
		if r.Header.Get("Accept") != "application/octet-stream" {
			w.WriteHeader(415)
			return
		}
		if b, ok := g.arquivos[id]; ok {
			w.Write(b)
			return
		}
	}
	w.WriteHeader(404)
}

var proximoID int64 = 100

// publicar acrescenta uma release com o executável desta máquina (nil = sem executável) e a assinatura dada.
func (g *githubFalso) publicar(tag, nome, corpo string, exe []byte, sig string, extra map[string]any) {
	var assets []map[string]any
	if exe != nil {
		proximoID += 2
		g.arquivos[proximoID] = exe
		g.arquivos[proximoID+1] = []byte(sig + "\n")
		assets = append(assets,
			map[string]any{"id": proximoID, "name": NomeAsset(), "size": len(exe)},
			map[string]any{"id": proximoID + 1, "name": NomeAsset() + ".sig", "size": len(sig) + 1},
			map[string]any{"id": 9999, "name": "sonda-plan9-mips", "size": 10})
	}
	r := map[string]any{"tag_name": tag, "name": nome, "body": corpo, "draft": false, "prerelease": false,
		"published_at": "2026-12-08T12:00:00Z", "target_commitish": "main", "assets": assets}
	for k, v := range extra {
		r[k] = v
	}
	g.releases = append(g.releases, r)
}

type ambiente struct {
	dir      string
	gh       *githubFalso
	srv      *httptest.Server
	priv     ed25519.PrivateKey
	auditado []string
	exe      []byte
}

func preparar(t *testing.T, atual string) (*ambiente, *Atualizador) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	antes := conferirExecutavel
	conferirExecutavel = func(dados []byte, sig string) error {
		s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
		if err != nil || len(s) != ed25519.SignatureSize || !ed25519.Verify(pub, append(assinatura.Prefixo(assinatura.Executavel), dados...), s) {
			return assinatura.ErrAssinatura
		}
		return nil
	}
	t.Cleanup(func() { conferirExecutavel = antes })
	telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { *e = telas.EstadoAtualizacao{} })
	telas.Versao.Numero, telas.Versao.Commit = atual, strings.Repeat("a", 40)
	t.Cleanup(func() { telas.Versao.Numero, telas.Versao.Commit = "", "" })
	exe, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	gh := &githubFalso{arquivos: map[int64][]byte{}}
	srv := httptest.NewServer(gh)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cofre, err := banco.AbrirCofre(dir)
	if err != nil {
		t.Fatal(err)
	}
	amb := &ambiente{dir: dir, gh: gh, srv: srv, priv: priv, exe: exe}
	a := Novo(Opcoes{Dir: dir, Cofre: cofre, API: srv.URL, Atual: Versao{Numero: atual, Commit: telas.Versao.Commit},
		Auditar: func(acao, det string) { amb.auditado = append(amb.auditado, acao+": "+det) }})
	return amb, a
}

func (amb *ambiente) assinar(b []byte) string {
	return assinatura.Assinar(amb.priv, assinatura.Executavel, b)
}

func TestVerificarListaSoAsVersoesNovasDestaMaquina(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	sig := amb.assinar(amb.exe)
	amb.gh.publicar("v1.46.0", "Versão em JavaScript", "", nil, "", nil) // release antiga, sem executável
	amb.gh.publicar("v1.9.0", "Antiga", "", amb.exe, sig, nil)
	amb.gh.publicar("v2.1.0", "Correção: login", "- conserta o login\n* outro item\ntexto solto", amb.exe, sig, nil)
	amb.gh.publicar("v2.2.0", "Relatório novo", "- PDF", amb.exe, sig, nil)
	amb.gh.publicar("v2.3.0", "Rascunho", "", amb.exe, sig, map[string]any{"draft": true})
	amb.gh.publicar("v2.4.0", "Prévia", "", amb.exe, sig, map[string]any{"prerelease": true})
	amb.gh.publicar("v2.5.0", "Outro ramo", "", amb.exe, sig, map[string]any{"target_commitish": "teste"})
	amb.gh.publicar("v../../x", "Etiqueta ruim", "", amb.exe, sig, nil)
	a.Verificar(context.Background())
	e := telas.Atualizacao()
	if e.Erro != "" || e.VerificadoEm == "" {
		t.Fatalf("erro: %q", e.Erro)
	}
	if e.Ultimo == nil || e.Ultimo.Sha != "v2.2.0" || e.Ultimo.Numero != "2.2.0" || e.Ultimo.Mensagem != "Relatório novo" {
		t.Fatalf("último: %+v", e.Ultimo)
	}
	if len(e.Novidades) != 2 || e.Novidades[0].Sha != "v2.2.0" || e.Novidades[1].Sha != "v2.1.0" {
		t.Fatalf("novidades: %+v", e.Novidades)
	}
	if got := strings.Join(e.Novidades[1].Itens, "|"); got != "conserta o login|outro item" {
		t.Fatalf("itens: %q", got)
	}
	if !a.TemNovidade() {
		t.Fatal("deveria ter novidade")
	}
}

func TestVerificarEmDia(t *testing.T) {
	amb, a := preparar(t, "2.2.0")
	amb.gh.publicar("v2.2.0", "Esta", "", amb.exe, amb.assinar(amb.exe), nil)
	a.Verificar(context.Background())
	if a.TemNovidade() || telas.Atualizacao().Ultimo == nil {
		t.Fatalf("deveria estar em dia: %+v", telas.Atualizacao().Ultimo)
	}
	if _, err := a.Aplicar(context.Background()); err != ErrSemNovidade {
		t.Fatalf("aplicar sem novidade: %v", err)
	}
}

func TestErrosDoGitHub(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	amb.gh.status = 404
	a.Verificar(context.Background())
	if !strings.Contains(telas.Atualizacao().Erro, "não encontrado") {
		t.Fatalf("404: %q", telas.Atualizacao().Erro)
	}
	amb.gh.status = 401
	a.Verificar(context.Background())
	if !strings.Contains(telas.Atualizacao().Erro, "recusou o token") {
		t.Fatalf("401: %q", telas.Atualizacao().Erro)
	}
}

func TestTokenCifradoEEnviado(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	tok := "github_pat_segredo"
	if err := a.Configurar("icekinggs/sonda", "main", &tok); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(amb.dir, ArqConfig))
	if strings.Contains(string(b), tok) || !a.Configuracao().TemToken {
		t.Fatalf("token aberto no arquivo: %s", b)
	}
	a.Verificar(context.Background())
	if amb.gh.tokens[len(amb.gh.tokens)-1] != "Bearer "+tok {
		t.Fatalf("token não enviado: %v", amb.gh.tokens)
	}
	vazio := ""
	a.Configurar("icekinggs/sonda", "main", &vazio)
	if a.Configuracao().TemToken {
		t.Fatal("token não foi removido")
	}
	// Outra instância lê a configuração salva (formato do JavaScript: {repo, ramo, token}).
	var c map[string]any
	b, _ = os.ReadFile(filepath.Join(amb.dir, ArqConfig))
	json.Unmarshal(b, &c)
	if c["repo"] != "icekinggs/sonda" || c["ramo"] != "main" || c["token"] != nil {
		t.Fatalf("config: %s", b)
	}
}

func TestAplicar(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	t.Setenv("ATUALIZADOR_TESTE_VERSAO", "2.1.0|"+shaNovo+"|2026-12-08T12:00:00Z")
	os.WriteFile(filepath.Join(amb.dir, ArqFalhou), []byte(`{"commit":"x","em":"y"}`), 0o644)
	amb.gh.publicar("v2.1.0", "Nova", "- item", amb.exe, amb.assinar(amb.exe), nil)
	a.Verificar(context.Background())
	tag, err := a.Aplicar(context.Background())
	if err != nil || tag != "v2.1.0" {
		t.Fatalf("aplicar: %q %v", tag, err)
	}
	b, err := os.ReadFile(CaminhoVersao(amb.dir, "2.1.0"))
	if err != nil || len(b) != len(amb.exe) {
		t.Fatalf("executável não gravado: %v", err)
	}
	at := LerAtiva(amb.dir)
	if at == nil || *at != (Ativa{Versao: "2.1.0", Commit: shaNovo, Anterior: "2.0.0"}) {
		t.Fatalf("versão ativa: %+v", at)
	}
	if _, err := os.Stat(filepath.Join(amb.dir, ArqFalhou)); !os.IsNotExist(err) {
		t.Fatal("a falha antiga deveria sumir")
	}
	ents, _ := os.ReadDir(filepath.Dir(CaminhoVersao(amb.dir, "2.1.0")))
	if len(ents) != 1 {
		t.Fatalf("sobrou temporário: %v", ents)
	}
}

func TestAplicarRecusaAssinaturaInvalida(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	t.Setenv("ATUALIZADOR_TESTE_VERSAO", "2.1.0")
	_, outra, _ := ed25519.GenerateKey(rand.Reader)
	amb.gh.publicar("v2.1.0", "Falsa", "", amb.exe, assinatura.Assinar(outra, assinatura.Executavel, amb.exe), nil)
	a.Verificar(context.Background())
	if _, err := a.Aplicar(context.Background()); err == nil || !strings.Contains(err.Error(), "assinatura") {
		t.Fatalf("deveria recusar: %v", err)
	}
	if _, err := os.Stat(filepath.Join(amb.dir, PastaVersoes)); !os.IsNotExist(err) {
		t.Fatal("nada deveria ter sido gravado")
	}
	if LerAtiva(amb.dir) != nil {
		t.Fatal("não deveria ativar")
	}
	if len(amb.auditado) != 1 || !strings.HasPrefix(amb.auditado[0], "atualizacao_recusada") {
		t.Fatalf("auditoria: %v", amb.auditado)
	}
	// Assinatura de regras não vale como executável.
	amb.gh.releases = nil
	amb.gh.publicar("v2.1.0", "Tipo errado", "", amb.exe, assinatura.Assinar(amb.priv, assinatura.Regras, amb.exe), nil)
	a.Verificar(context.Background())
	if _, err := a.Aplicar(context.Background()); err == nil {
		t.Fatal("assinatura de regras não pode valer para executável")
	}
}

func TestAplicarRecusaVersaoTrocada(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	t.Setenv("ATUALIZADOR_TESTE_VERSAO", "9.9.9") // assinado, mas diz ser outra versão
	amb.gh.publicar("v2.1.0", "Nova", "", amb.exe, amb.assinar(amb.exe), nil)
	a.Verificar(context.Background())
	if _, err := a.Aplicar(context.Background()); err == nil || !strings.Contains(err.Error(), "9.9.9") {
		t.Fatalf("deveria recusar: %v", err)
	}
	if _, err := os.Stat(CaminhoVersao(amb.dir, "2.1.0")); !os.IsNotExist(err) {
		t.Fatal("não deveria ficar o executável")
	}
	if LerAtiva(amb.dir) != nil {
		t.Fatal("não deveria ativar")
	}
}

func TestAplicarRecusaGrandeDemais(t *testing.T) {
	amb, a := preparar(t, "2.0.0")
	amb.gh.publicar("v2.1.0", "Grande", "", amb.exe, amb.assinar(amb.exe), nil)
	amb.gh.releases[0]["assets"].([]map[string]any)[0]["size"] = maxExecutavel + 1
	a.Verificar(context.Background())
	if _, err := a.Aplicar(context.Background()); err == nil || !strings.Contains(err.Error(), "limite") {
		t.Fatalf("deveria recusar: %v", err)
	}
}

func TestCarregarNotas(t *testing.T) {
	amb, a := preparar(t, "2.2.0")
	b, _ := json.Marshal(Ativa{Versao: "2.2.0", Anterior: "2.0.0"})
	os.WriteFile(filepath.Join(amb.dir, ArqAtiva), b, 0o644)
	sig := amb.assinar(amb.exe)
	amb.gh.publicar("v2.0.0", "Anterior", "- não aparece", amb.exe, sig, nil)
	amb.gh.publicar("v2.1.0", "Meio", "- a <b>", amb.exe, sig, nil)
	amb.gh.publicar("v2.2.0", "Esta", "- c", amb.exe, sig, nil)
	amb.gh.publicar("v2.3.0", "Futura", "- d", amb.exe, sig, nil)
	a.CarregarNotas(context.Background())
	n := telas.Atualizacao().Notas
	if len(n) != 2 || n[0].Titulo != "Esta" || n[1].Titulo != "Meio" || n[1].Itens[0] != "a <b>" {
		t.Fatalf("notas: %+v", n)
	}
	if _, err := os.Stat(filepath.Join(amb.dir, "notas-2.2.0.json")); err != nil {
		t.Fatal("deveria guardar em cache")
	}
	// Do cache, sem GitHub.
	telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Notas = nil })
	amb.gh.status = 500
	a.CarregarNotas(context.Background())
	if len(telas.Atualizacao().Notas) != 2 {
		t.Fatal("deveria ler do cache")
	}
}

func TestLerAtivaRecusaCaminho(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ArqAtiva), []byte(`{"versao":"../../x"}`), 0o644)
	if LerAtiva(dir) != nil {
		t.Fatal("número inválido não pode virar caminho")
	}
}
