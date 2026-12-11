package regras

// ---------- Pacote de regras assinado (atualização automática) ----------
//
// Formato: regras.tar.gz com os arquivos de regras soltos na raiz (os mesmos nomes de padrao/: falhas.json,
// normas.json, motor.json...) e um pacote.json {"versao": 1, "geradoEm": "2026-12-09T15:00:00Z"}. Ao lado,
// regras.tar.gz.sig: assinatura Ed25519 (internal/assinatura, tipo "regras") dos bytes do .tar.gz.
// Gerado por: go run ./cmd/empacotar-regras; assinado por: go run ./cmd/assinar -tipo regras regras.tar.gz
//
// As regras embutidas também têm um pacote.json (padrao/pacote.json, com a data e o resumo do conteúdo): um pacote
// em dados/regras só vale se for mais novo que ele. Assim, depois de atualizar o executável, um pacote antigo não
// esconde as regras novas que vieram embutidas. Quem muda padrao/ carimba de novo: go run ./cmd/empacotar-regras -carimbar
// (os exportadores em ferramentas/ já carimbam); o teste TestM1Carimbo avisa se esqueceu.
//
// InstalarPacote só troca as regras se: a assinatura confere; o pacote é mais novo que o instalado e que o embutido
// (impede voltar para um pacote antigo, mesmo assinado); só tem arquivos .json esperados, sem caminho com .. nem absoluto, dentro
// dos limites de tamanho; e tudo carrega (Carregar e CarregarMotor) antes de trocar. Arquivo com nome desconhecido
// é ignorado. A pasta proprias/ (regras do administrador) nunca é tocada.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/assinatura"
)

// conferirAssinatura: trocada só nos testes (a chave privada do projeto não fica no repositório).
var conferirAssinatura = assinatura.Conferir

// ArquivoManifesto: o arquivo do pacote que diz quando ele foi gerado.
const ArquivoManifesto = "pacote.json"

// Manifesto do pacote.
type Manifesto struct {
	Versao   int    `json:"versao"`
	GeradoEm string `json:"geradoEm"`           // RFC 3339
	Conteudo string `json:"conteudo,omitempty"` // só no embutido: ResumoConteudo dos outros arquivos de padrao/
}

// ResumoConteudo: SHA-256 dos arquivos de regras (menos o pacote.json), em ordem de nome, sem \r (o mesmo
// resultado com fim de linha do Windows). O ferramentas/carimbar-regras.mjs calcula igual.
func ResumoConteudo(arquivos map[string][]byte) string {
	nomes := make([]string, 0, len(arquivos))
	for n := range arquivos {
		if n != ArquivoManifesto {
			nomes = append(nomes, n)
		}
	}
	sort.Strings(nomes)
	h := sha256.New()
	for _, n := range nomes {
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(bytes.ReplaceAll(arquivos[n], []byte("\r"), nil))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ManifestoEmbutido: o padrao/pacote.json e a data dele (zero se faltar ou estiver errado: aí qualquer pacote vale).
func ManifestoEmbutido() (Manifesto, time.Time) {
	var m Manifesto
	b, err := padrao.ReadFile("padrao/" + ArquivoManifesto)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return Manifesto{}, time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, m.GeradoEm)
	return m, t
}

// pacoteVale: a pasta tem um pacote instalado mais novo que as regras embutidas.
func pacoteVale(pasta string) bool {
	b, err := os.ReadFile(filepath.Join(pasta, ArquivoManifesto))
	if err != nil {
		return false
	}
	t, err := lerManifesto(b)
	_, embutido := ManifestoEmbutido()
	return err == nil && t.After(embutido)
}

var (
	// ErrPacoteInvalido: o pacote veio assinado, mas não está no formato (ou as regras não carregam).
	ErrPacoteInvalido = errors.New("pacote de regras inválido")
	// ErrPacoteAntigo: o pacote não é mais novo que o instalado (nada muda).
	ErrPacoteAntigo = errors.New("o pacote de regras não é mais novo que o instalado")
)

// ArquivosPadrao: nomes e conteúdo das regras embutidas (o que vai no pacote).
func ArquivosPadrao() map[string][]byte {
	ents, _ := padrao.ReadDir("padrao")
	out := map[string][]byte{}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			b, _ := padrao.ReadFile("padrao/" + e.Name())
			out[e.Name()] = b
		}
	}
	return out
}

func esperados() map[string]bool {
	m := map[string]bool{ArquivoManifesto: true}
	for n := range ArquivosPadrao() {
		m[n] = true
	}
	return m
}

// ExtrairPacote lê o .tar.gz e devolve os arquivos esperados. Recusa caminho com .., absoluto, com barra invertida,
// link, arquivo repetido e tamanhos acima dos limites das regras do motor.
func ExtrairPacote(tgz []byte) (map[string][]byte, error) {
	lim := Motor().Pacote
	if int64(len(tgz)) > lim.MaxPacote {
		return nil, fmt.Errorf("%w: pacote grande demais", ErrPacoteInvalido)
	}
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPacoteInvalido, err)
	}
	tr := tar.NewReader(io.LimitReader(gz, lim.MaxTotal+1<<20)) // folga para os cabeçalhos do tar
	quer := esperados()
	out := map[string][]byte{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPacoteInvalido, err)
		}
		nome := h.Name
		if strings.Contains(nome, "\\") || strings.HasPrefix(nome, "/") || filepath.IsAbs(nome) || strings.Contains(nome, "..") || strings.ContainsRune(nome, 0) {
			return nil, fmt.Errorf("%w: caminho proibido %q", ErrPacoteInvalido, nome)
		}
		nome = strings.TrimPrefix(path.Clean(nome), "./")
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return nil, fmt.Errorf("%w: %q não é um arquivo comum", ErrPacoteInvalido, nome)
		}
		if strings.Contains(nome, "/") || !quer[nome] {
			continue // nome desconhecido: ignora
		}
		if _, ja := out[nome]; ja {
			return nil, fmt.Errorf("%w: %q repetido", ErrPacoteInvalido, nome)
		}
		if h.Size > lim.MaxArquivo || total+h.Size > lim.MaxTotal {
			return nil, fmt.Errorf("%w: %q grande demais", ErrPacoteInvalido, nome)
		}
		b, err := io.ReadAll(io.LimitReader(tr, lim.MaxArquivo+1))
		if err != nil || int64(len(b)) > lim.MaxArquivo {
			return nil, fmt.Errorf("%w: %q ilegível", ErrPacoteInvalido, nome)
		}
		if !json.Valid(b) {
			return nil, fmt.Errorf("%w: %q não é JSON", ErrPacoteInvalido, nome)
		}
		total += int64(len(b))
		out[nome] = b
	}
	if _, ok := out[ArquivoManifesto]; !ok || len(out) < 2 {
		return nil, fmt.Errorf("%w: falta o %s ou as regras", ErrPacoteInvalido, ArquivoManifesto)
	}
	return out, nil
}

func lerManifesto(b []byte) (time.Time, error) {
	var m Manifesto
	if err := json.Unmarshal(b, &m); err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, m.GeradoEm)
}

// Instalacao: o resultado de um pacote instalado.
type Instalacao struct {
	GeradoEm string
	Conjunto *Conjunto
	Motor    *RegrasMotor
	// AvisoProprias: as regras próprias do administrador não carregaram (o motor ficou sem elas).
	AvisoProprias error
}

// InstalarPacote confere, valida e grava o pacote em pastaRegras (dados/regras). Não troca as regras em uso:
// quem chama faz Usar(i.Conjunto) e UsarMotor(i.Motor). Erros: assinatura.ErrAssinatura, ErrPacoteInvalido,
// ErrPacoteAntigo ou de disco.
func InstalarPacote(pastaRegras string, tgz []byte, sig string) (*Instalacao, error) {
	if err := conferirAssinatura(assinatura.Regras, tgz, sig); err != nil {
		return nil, err
	}
	arquivos, err := ExtrairPacote(tgz)
	if err != nil {
		return nil, err
	}
	novo, err := lerManifesto(arquivos[ArquivoManifesto])
	if err != nil {
		return nil, fmt.Errorf("%w: %s sem data válida", ErrPacoteInvalido, ArquivoManifesto)
	}
	if _, embutido := ManifestoEmbutido(); !novo.After(embutido) {
		return nil, ErrPacoteAntigo // as regras que vieram no executável já são mais novas
	}
	if b, err := os.ReadFile(filepath.Join(pastaRegras, ArquivoManifesto)); err == nil {
		if atual, err := lerManifesto(b); err == nil && !novo.After(atual) {
			return nil, ErrPacoteAntigo
		}
	}
	// Valida numa pasta separada antes de tocar nas regras em uso.
	if err := os.MkdirAll(filepath.Dir(pastaRegras), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(pastaRegras), "regras-novo-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	nomes := make([]string, 0, len(arquivos))
	for n, b := range arquivos {
		if err := os.WriteFile(filepath.Join(tmp, n), b, 0o644); err != nil {
			return nil, err
		}
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	if _, err := Carregar(tmp); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPacoteInvalido, err)
	}
	if _, err := CarregarMotor(tmp, ""); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPacoteInvalido, err)
	}
	// Grava: as regras primeiro, o manifesto por último (se cair no meio, o próximo pacote é instalado de novo).
	if err := os.MkdirAll(pastaRegras, 0o755); err != nil {
		return nil, err
	}
	for _, n := range nomes {
		if n == ArquivoManifesto {
			continue
		}
		if err := gravarTrocando(filepath.Join(pastaRegras, n), arquivos[n]); err != nil {
			return nil, err
		}
	}
	for n := range ArquivosPadrao() { // arquivo que o pacote novo não traz volta a valer o embutido
		if _, ok := arquivos[n]; !ok {
			os.Remove(filepath.Join(pastaRegras, n))
		}
	}
	if err := gravarTrocando(filepath.Join(pastaRegras, ArquivoManifesto), arquivos[ArquivoManifesto]); err != nil {
		return nil, err
	}
	i := &Instalacao{GeradoEm: novo.UTC().Format(time.RFC3339)}
	i.Conjunto, i.Motor, i.AvisoProprias, err = CarregarPasta(pastaRegras)
	return i, err
}

// CarregarPasta: as regras de dados/regras (pacote instalado) com as próprias de dados/regras/proprias.
// O pacote só vale se for mais novo que as regras embutidas (senão, ou sem pacote.json, ficam as embutidas; as
// próprias valem do mesmo jeito). Se as próprias não carregam, devolve o motor sem elas e o motivo em aviso.
// Pasta inexistente = embutidas.
func CarregarPasta(pastaRegras string) (c *Conjunto, m *RegrasMotor, aviso error, err error) {
	if _, e := os.Stat(pastaRegras); e != nil {
		pastaRegras = ""
	}
	pacote, proprias := "", ""
	if pastaRegras != "" {
		proprias = filepath.Join(pastaRegras, "proprias")
		if pacoteVale(pastaRegras) {
			pacote = pastaRegras
		}
	}
	if c, err = Carregar(pacote); err != nil {
		return nil, nil, nil, err
	}
	if m, aviso = CarregarMotor(pacote, proprias); aviso != nil {
		if m, err = CarregarMotor(pacote, ""); err != nil {
			return nil, nil, nil, err
		}
	}
	return c, m, aviso, nil
}

func gravarTrocando(arquivo string, b []byte) error {
	tmp := arquivo + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	var err error
	for i := 0; i <= 20; i++ { // no Windows o antivírus pode segurar o arquivo por um instante
		if err = os.Rename(tmp, arquivo); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	os.Remove(tmp)
	return err
}

// BaixarPacote: o .tar.gz e a assinatura (endereço + ".sig"), com os limites das regras.
func BaixarPacote(ctx context.Context, endereco string) (tgz []byte, sig string, err error) {
	lim := Motor().Pacote
	cli := &http.Client{Timeout: time.Duration(lim.TempoLimiteMs) * time.Millisecond}
	baixar := func(u string, max int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("user-agent", "sonda")
		r, err := cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, fmt.Errorf("HTTP %d em %s", r.StatusCode, u)
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
		if err == nil && int64(len(b)) > max {
			err = fmt.Errorf("%s grande demais", u)
		}
		return b, err
	}
	if tgz, err = baixar(endereco, lim.MaxPacote); err != nil {
		return nil, "", err
	}
	s, err := baixar(endereco+".sig", 4096)
	if err != nil {
		return nil, "", err
	}
	return tgz, string(s), nil
}

// Carimbo: o padrao/pacote.json para as regras de agora (data e resumo do conteúdo).
func Carimbo(arquivos map[string][]byte, geradoEm time.Time) []byte {
	b, _ := json.MarshalIndent(Manifesto{Versao: 1, GeradoEm: geradoEm.UTC().Format(time.RFC3339), Conteudo: ResumoConteudo(arquivos)}, "", " ")
	return append(b, '\n')
}

// EmpacotarPadrao: o regras.tar.gz das regras embutidas (ordem e datas fixas: o mesmo conteúdo gera os mesmos bytes).
func EmpacotarPadrao(geradoEm time.Time) ([]byte, error) {
	arquivos := ArquivosPadrao()
	man, _ := json.Marshal(Manifesto{Versao: 1, GeradoEm: geradoEm.UTC().Format(time.RFC3339)})
	arquivos[ArquivoManifesto] = man
	nomes := make([]string, 0, len(arquivos))
	for n := range arquivos {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	gz.ModTime = geradoEm.UTC().Truncate(time.Second)
	tw := tar.NewWriter(gz)
	for _, n := range nomes {
		h := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(arquivos[n])), ModTime: geradoEm.UTC().Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(arquivos[n]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
