// Package atualizador troca o executável da Sonda pela versão nova publicada no GitHub (o atualizacao.js
// da versão em JavaScript, agora com releases em vez de commits).
//
// Como uma versão é publicada (ferramentas/publicar-go.ps1):
//   - uma release do GitHub com a etiqueta "v<número>" (ex.: v2.1.0), não rascunho nem pré-versão,
//     criada a partir do ramo configurado (target_commitish = ramo);
//   - o título da release é o título da novidade ("Correção: ..." conta como correção); as linhas do
//     corpo que começam com "- " ou "* " são os itens que os usuários veem depois de atualizar;
//   - um executável por sistema/arquitetura: sonda-windows-amd64.exe, sonda-linux-amd64, sonda-linux-arm64…
//     (sonda-<GOOS>-<GOARCH>, com .exe no Windows), cada um com o seu <asset>.sig: assinatura Ed25519
//     do tipo assinatura.Executavel (gerada por cmd/assinar).
//
// Release sem o executável desta máquina (ou sem a .sig) não conta: as releases antigas da versão em
// JavaScript ficam de fora sozinhas.
//
// Aplicar baixa o executável e a assinatura, confere a assinatura ANTES de gravar qualquer coisa,
// grava em dados/versoes/<número>/sonda(.exe), confere que ele roda ("--versao" devolve o número esperado)
// e só então grava dados/versao-ativa.json {versao, commit, anterior}. Quem sobe a versão ativa e volta
// para a anterior se ela não subir é o inicializador (cmd/sonda).
package atualizador

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// Limites do que se baixa: nada de encher o disco com uma resposta maliciosa.
const (
	maxExecutavel  = 256 << 20 // 256 MiB
	maxAssinatura  = 4 << 10
	maxJSON        = 8 << 20
	maxNovidades   = 30
	maxNotas       = 15
	guardarVersoes = 3
)

// Arquivos na pasta de dados (os mesmos nomes da versão em JavaScript, menos as notas, que agora são por número).
const (
	ArqConfig    = "atualizacao.json"
	ArqAtiva     = "versao-ativa.json"
	ArqFalhou    = "atualizacao-falhou.json"
	PastaVersoes = "versoes"
)

// Versao: a versão de um executável (preenchida no build por -ldflags -X).
type Versao struct {
	Numero string // "2.1.0"; "" = desenvolvimento
	Commit string // sha completo
	Data   string // ISO
}

// Ativa: o conteúdo de versao-ativa.json.
type Ativa struct {
	Versao   string `json:"versao"`             // número da versão a subir (pasta em dados/versoes)
	Commit   string `json:"commit,omitempty"`   // commit dela (o que a tela mostra se ela não subir)
	Anterior string `json:"anterior,omitempty"` // número da que estava rodando ("" = o executável instalado)
}

var reNumero = regexp.MustCompile(`^\d{1,6}\.\d{1,6}\.\d{1,6}$`)

// NumeroValido: só números "x.y.z" viram nome de pasta (nada de caminho arbitrário).
func NumeroValido(n string) bool { return reNumero.MatchString(n) }

// NomeExecutavel: o nome do executável dentro da pasta da versão.
func NomeExecutavel() string {
	if runtime.GOOS == "windows" {
		return "sonda.exe"
	}
	return "sonda"
}

// NomeAsset: o executável desta máquina na release.
func NomeAsset() string {
	n := "sonda-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		n += ".exe"
	}
	return n
}

// CaminhoVersao: dados/versoes/<número>/sonda(.exe).
func CaminhoVersao(dir, numero string) string {
	return filepath.Join(dir, PastaVersoes, numero, NomeExecutavel())
}

// LerAtiva lê versao-ativa.json; nil se não existir ou estiver inválido.
func LerAtiva(dir string) *Ativa {
	var a Ativa
	b, err := os.ReadFile(filepath.Join(dir, ArqAtiva))
	if err != nil || json.Unmarshal(b, &a) != nil || !NumeroValido(a.Versao) {
		return nil
	}
	return &a
}

// Opcoes: o que o atualizador precisa do resto do sistema.
type Opcoes struct {
	Dir     string
	Cofre   *banco.Cofre
	Atual   Versao
	Auditar func(acao, detalhe string) // nil = não registra
	API     string                     // "" = regras.Endereco("github")
	Cliente *http.Client               // nil = cliente padrão
}

type config struct {
	Repo  string  `json:"repo"`
	Ramo  string  `json:"ramo"`
	Token *string `json:"token"` // cifrado com o Cofre
}

// Atualizador: implementa o servidor.Atualizador.
type Atualizador struct {
	o       Opcoes
	mu      sync.Mutex
	cfg     config
	nova    *release // a mais nova publicada, se for mais nova que a atual
	aplicar sync.Mutex
}

// Novo lê a configuração e a última falha (atualizacao-falhou.json) para a tela.
func Novo(o Opcoes) *Atualizador {
	if o.Cliente == nil {
		o.Cliente = &http.Client{}
	}
	a := &Atualizador{o: o, cfg: config{Repo: regras.ServicosExternos().Projeto.Repositorio, Ramo: regras.ServicosExternos().Projeto.Ramo}}
	banco.LerJSON(filepath.Join(o.Dir, ArqConfig), &a.cfg)
	var f telas.FalhaAtualizacao
	if b, err := os.ReadFile(filepath.Join(o.Dir, ArqFalhou)); err == nil && json.Unmarshal(b, &f) == nil {
		telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Falhou = &f })
	}
	return a
}

func (a *Atualizador) api() string {
	if a.o.API != "" {
		return strings.TrimRight(a.o.API, "/")
	}
	return strings.TrimRight(regras.Endereco("github"), "/")
}

func (a *Atualizador) auditar(acao, detalhe string) {
	if a.o.Auditar != nil {
		a.o.Auditar(acao, detalhe)
	}
}

// Configuracao: repositório e ramo (o token nunca volta para a tela).
func (a *Atualizador) Configuracao() telas.ConfigAtualizacao {
	a.mu.Lock()
	defer a.mu.Unlock()
	return telas.ConfigAtualizacao{Repo: a.cfg.Repo, Ramo: a.cfg.Ramo, TemToken: a.cfg.Token != nil && *a.cfg.Token != ""}
}

// RodandoComInicializador: o inicializador marca o servidor que ele sobe.
func (a *Atualizador) RodandoComInicializador() bool { return os.Getenv("SONDA_INICIALIZADOR") == "1" }

// TemNovidade: há uma versão mais nova que a atual.
func (a *Atualizador) TemNovidade() bool { return telas.TemNovidade() }

// Configurar: token nil mantém o atual; "" remove.
func (a *Atualizador) Configurar(repo, ramo string, token *string) error {
	a.mu.Lock()
	a.cfg.Repo, a.cfg.Ramo = repo, ramo
	if token != nil {
		if *token == "" {
			a.cfg.Token = nil
		} else {
			c := a.o.Cofre.Cifrar(*token)
			a.cfg.Token = &c
		}
	}
	b, err := banco.JSONCompacto(a.cfg)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if err := banco.GravarBytes(filepath.Join(a.o.Dir, ArqConfig), b, 0o600); err != nil {
		return err
	}
	telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Erro = "" })
	return nil
}

// ---------- GitHub ----------

type asset struct {
	ID      int64  `json:"id"`
	Nome    string `json:"name"`
	Tamanho int64  `json:"size"`
}

type release struct {
	Tag       string  `json:"tag_name"`
	Nome      string  `json:"name"`
	Corpo     string  `json:"body"`
	Rascunho  bool    `json:"draft"`
	PreVersao bool    `json:"prerelease"`
	Publicada string  `json:"published_at"`
	Alvo      string  `json:"target_commitish"`
	Assets    []asset `json:"assets"`

	numero [3]int
	exe    *asset
	sig    *asset
}

func (r *release) Numero() string {
	return strings.TrimPrefix(r.Tag, "v")
}

// nota: título e itens tirados da release (o lerNota do JavaScript).
func (r *release) nota() telas.NotaVersao {
	titulo := strings.TrimSpace(r.Nome)
	if titulo == "" {
		titulo = r.Tag
	}
	itens := []string{}
	for _, l := range strings.Split(r.Corpo, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "* ") {
			itens = append(itens, strings.TrimSpace(l[2:]))
		}
	}
	return telas.NotaVersao{Titulo: titulo, Itens: itens}
}

func partes(n string) ([3]int, bool) {
	var p [3]int
	if !NumeroValido(n) {
		return p, false
	}
	for i, x := range strings.Split(n, ".") {
		p[i], _ = strconv.Atoi(x)
	}
	return p, true
}

func maior(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

var reSha = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (a *Atualizador) pedir(ctx context.Context, caminho, aceita string, limite int64) ([]byte, error) {
	a.mu.Lock()
	repo, ramo, token := a.cfg.Repo, a.cfg.Ramo, a.cfg.Token
	a.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, "GET", a.api()+caminho, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sonda")
	req.Header.Set("Accept", aceita)
	if token != nil && *token != "" {
		t, err := a.o.Cofre.Decifrar(*token)
		if err != nil {
			return nil, errors.New("não consegui ler o token salvo; informe de novo")
		}
		// O cliente do Go tira este cabeçalho se o GitHub redirecionar para outro domínio (o download dos arquivos).
		req.Header.Set("Authorization", "Bearer "+t)
	}
	r, err := a.o.Cliente.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sem resposta do GitHub (%s)", resumoErro(err))
	}
	defer r.Body.Close()
	switch {
	case r.StatusCode == 404 && token != nil:
		return nil, fmt.Errorf("Repositório %s ou ramo %s não encontrado (ou o token não tem acesso).", repo, ramo)
	case r.StatusCode == 404:
		return nil, fmt.Errorf("Repositório %s não encontrado. Se ele for privado, informe um token de acesso.", repo)
	case r.StatusCode == 401:
		return nil, errors.New("O GitHub recusou o token (vencido ou revogado).")
	case r.StatusCode < 200 || r.StatusCode > 299:
		return nil, fmt.Errorf("GitHub respondeu HTTP %d.", r.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limite+1))
	if err != nil {
		return nil, fmt.Errorf("download interrompido (%s)", resumoErro(err))
	}
	if int64(len(b)) > limite {
		return nil, fmt.Errorf("resposta do GitHub maior que o limite de %d MB", limite>>20)
	}
	return b, nil
}

func resumoErro(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return err.Error()
}

// publicadas: releases válidas para esta máquina, da mais nova para a mais antiga.
func (a *Atualizador) publicadas(ctx context.Context) ([]*release, error) {
	a.mu.Lock()
	repo, ramo := a.cfg.Repo, a.cfg.Ramo
	a.mu.Unlock()
	b, err := a.pedir(ctx, "/repos/"+repo+"/releases?per_page=100", "application/vnd.github+json", maxJSON)
	if err != nil {
		return nil, err
	}
	var todas []*release
	if err := json.Unmarshal(b, &todas); err != nil {
		return nil, errors.New("resposta do GitHub em formato inesperado")
	}
	nome := NomeAsset()
	var lista []*release
	for _, r := range todas {
		if r == nil || r.Rascunho || r.PreVersao || !strings.HasPrefix(r.Tag, "v") {
			continue
		}
		p, ok := partes(r.Numero())
		if !ok || (r.Alvo != "" && r.Alvo != ramo && !reSha.MatchString(r.Alvo)) {
			continue
		}
		r.numero = p
		for i := range r.Assets {
			switch r.Assets[i].Nome {
			case nome:
				r.exe = &r.Assets[i]
			case nome + ".sig":
				r.sig = &r.Assets[i]
			}
		}
		if r.exe != nil && r.sig != nil {
			lista = append(lista, r)
		}
	}
	sort.SliceStable(lista, func(i, j int) bool { return maior(lista[i].numero, lista[j].numero) })
	return lista, nil
}

// maisNova: a release é mais nova que a versão em uso (sem número = desenvolvimento: qualquer uma é).
func (a *Atualizador) maisNova(r *release) bool {
	atual, ok := partes(a.o.Atual.Numero)
	return !ok || maior(r.numero, atual)
}

// Verificar consulta as releases e atualiza o estado da tela. O "Sha" do último publicado é a etiqueta
// da release ("v2.1.0") quando ela é mais nova; quando a versão em uso já é a mais nova, é o commit da
// versão em uso (a tela compara Ultimo.Sha com Versao.Commit para dizer "Em dia").
func (a *Atualizador) Verificar(ctx context.Context) {
	ctx, cancela := context.WithTimeout(ctx, 60*time.Second)
	defer cancela()
	lista, err := a.publicadas(ctx)
	agora := banco.AgoraISO()
	if err != nil {
		telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Erro, e.VerificadoEm = err.Error(), agora })
		return
	}
	var novas []*release
	for _, r := range lista {
		if a.maisNova(r) {
			novas = append(novas, r)
		}
	}
	ultimo := &telas.CommitGitHub{Sha: a.o.Atual.Commit, Numero: a.o.Atual.Numero, Data: a.o.Atual.Data}
	var novidades []telas.CommitGitHub
	var nova *release
	if len(novas) > 0 {
		nova = novas[0]
		n := nova.nota()
		ultimo = &telas.CommitGitHub{Sha: nova.Tag, Numero: nova.Numero(), Mensagem: n.Titulo, Data: nova.Publicada}
		for i, r := range novas {
			if i == maxNovidades {
				break
			}
			n := r.nota()
			novidades = append(novidades, telas.CommitGitHub{Sha: r.Tag, Numero: r.Numero(), Mensagem: n.Titulo, Data: r.Publicada, Itens: n.Itens})
		}
	} else if len(lista) > 0 {
		ultimo.Mensagem = lista[0].nota().Titulo
	}
	a.mu.Lock()
	a.nova = nova
	a.mu.Unlock()
	telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) {
		e.Ultimo, e.Novidades, e.Erro, e.VerificadoEm = ultimo, novidades, "", agora
	})
}

// ErrSemNovidade: não há versão mais nova para aplicar.
var ErrSemNovidade = errors.New("Já está na versão mais nova.")

// Aplicar baixa a versão nova, confere e deixa pronta para o inicializador subir. Devolve a etiqueta
// da release (o mesmo "Sha" do último publicado no estado da tela).
func (a *Atualizador) Aplicar(ctx context.Context) (string, error) {
	if !a.aplicar.TryLock() {
		return "", errors.New("já há uma atualização em andamento.")
	}
	defer a.aplicar.Unlock()
	a.mu.Lock()
	nova, repo := a.nova, a.cfg.Repo
	a.mu.Unlock()
	if nova == nil || !a.maisNova(nova) {
		return "", ErrSemNovidade
	}
	numero := nova.Numero()
	if nova.exe.Tamanho > maxExecutavel {
		return "", fmt.Errorf("o executável da versão %s passa do limite de %d MB.", numero, maxExecutavel>>20)
	}
	ctx, cancela := context.WithTimeout(ctx, 15*time.Minute)
	defer cancela()
	baixar := func(x *asset, limite int64) ([]byte, error) {
		return a.pedir(ctx, "/repos/"+repo+"/releases/assets/"+strconv.FormatInt(x.ID, 10), "application/octet-stream", limite)
	}
	sig, err := baixar(nova.sig, maxAssinatura)
	if err != nil {
		return "", err
	}
	exe, err := baixar(nova.exe, maxExecutavel)
	if err != nil {
		return "", err
	}
	// A assinatura vem antes de qualquer gravação: um executável que não veio do projeto nunca chega ao disco.
	if err := conferirExecutavel(exe, string(sig)); err != nil {
		a.auditar("atualizacao_recusada", "versão "+numero+" ("+NomeAsset()+"): assinatura inválida, nada foi instalado")
		return "", errors.New("a assinatura do executável da versão " + numero + " não confere. Nada foi instalado; confira de onde vêm as versões.")
	}
	pasta := filepath.Dir(CaminhoVersao(a.o.Dir, numero))
	if err := os.MkdirAll(pasta, 0o755); err != nil {
		return "", err
	}
	destino := CaminhoVersao(a.o.Dir, numero)
	temp := destino + ".novo"
	if runtime.GOOS == "windows" {
		temp = strings.TrimSuffix(destino, ".exe") + ".novo.exe"
	}
	if err := os.WriteFile(temp, exe, 0o755); err != nil {
		return "", err
	}
	commit, err := testarExecutavel(ctx, temp, numero)
	if err != nil {
		os.Remove(temp)
		return "", err
	}
	if err := banco.TrocarArquivo(temp, destino); err != nil {
		os.Remove(temp)
		return "", err
	}
	b, _ := banco.JSONCompacto(Ativa{Versao: numero, Commit: commit, Anterior: a.o.Atual.Numero})
	if err := banco.GravarBytes(filepath.Join(a.o.Dir, ArqAtiva), b, 0o644); err != nil {
		return "", err
	}
	os.Remove(filepath.Join(a.o.Dir, ArqFalhou))
	a.enxugar(numero)
	return nova.Tag, nil
}

// testarExecutavel: o arquivo baixado roda nesta máquina e diz ser a versão esperada. Devolve o commit dele.
func testarExecutavel(ctx context.Context, exe, numero string) (string, error) {
	ctx, cancela := context.WithTimeout(ctx, 30*time.Second)
	defer cancela()
	cmd := exec.CommandContext(ctx, exe, "--versao")
	cmd.Env = semPapel(os.Environ())
	var saida bytes.Buffer
	cmd.Stdout = &saida
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("a versão %s baixada não roda nesta máquina (%v); atualização cancelada.", numero, err)
	}
	linhas := strings.Split(strings.ReplaceAll(saida.String(), "\r", ""), "\n")
	if strings.TrimSpace(linhas[0]) != numero {
		return "", fmt.Errorf("o executável baixado diz ser a versão %q, não a %s; atualização cancelada.", strings.TrimSpace(linhas[0]), numero)
	}
	commit := ""
	if len(linhas) > 1 && reSha.MatchString(strings.TrimSpace(linhas[1])) {
		commit = strings.TrimSpace(linhas[1])
	}
	return commit, nil
}

func semPapel(env []string) []string {
	var r []string
	for _, e := range env {
		if !strings.HasPrefix(e, "SONDA_PAPEL=") && !strings.HasPrefix(e, "SONDA_INICIALIZADOR=") {
			r = append(r, e)
		}
	}
	return r
}

// enxugar guarda só as versões mais recentes (nunca a que está rodando nem a que acabou de chegar).
func (a *Atualizador) enxugar(nova string) {
	raiz := filepath.Join(a.o.Dir, PastaVersoes)
	ents, err := os.ReadDir(raiz)
	if err != nil {
		return
	}
	type pasta struct {
		nome string
		em   time.Time
	}
	var ps []pasta
	for _, e := range ents {
		if i, err := e.Info(); err == nil && e.IsDir() {
			ps = append(ps, pasta{e.Name(), i.ModTime()})
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].em.After(ps[j].em) })
	for i, p := range ps {
		if i < guardarVersoes || p.nome == nova || p.nome == a.o.Atual.Numero {
			continue
		}
		os.RemoveAll(filepath.Join(raiz, p.nome))
	}
}

// CarregarNotas: depois de uma atualização, o que mudou entre a versão anterior e a atual (o carregarNotas
// do JavaScript). Busca uma vez no GitHub e guarda em dados/notas-<número>.json.
func (a *Atualizador) CarregarNotas(ctx context.Context) {
	ativa, atual := LerAtiva(a.o.Dir), a.o.Atual.Numero
	if ativa == nil || atual == "" || ativa.Versao != atual || ativa.Anterior == "" || ativa.Anterior == atual {
		return
	}
	cache := filepath.Join(a.o.Dir, "notas-"+atual+".json")
	var notas []telas.NotaVersao
	if b, err := os.ReadFile(cache); err == nil && json.Unmarshal(b, &notas) == nil {
		telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Notas = notas })
		return
	}
	ctx, cancela := context.WithTimeout(ctx, 60*time.Second)
	defer cancela()
	lista, err := a.publicadas(ctx)
	if err != nil {
		return // sem GitHub agora: tenta de novo na próxima vez que o servidor subir
	}
	de, _ := partes(ativa.Anterior)
	ate, _ := partes(atual)
	var desta *release
	for _, r := range lista {
		if r.numero == ate {
			desta = r
		}
		if maior(r.numero, de) && !maior(r.numero, ate) && len(notas) < maxNotas {
			if n := r.nota(); n.Titulo != "" {
				notas = append(notas, n)
			}
		}
	}
	if len(notas) == 0 && desta != nil { // a anterior sumiu das releases: mostra só a atual
		notas = append(notas, desta.nota())
	}
	if len(notas) == 0 {
		return
	}
	telas.MudarAtualizacao(func(e *telas.EstadoAtualizacao) { e.Notas = notas })
	if b, err := banco.JSONCompacto(notas); err == nil {
		banco.GravarBytes(cache, b, 0o644)
	}
}
