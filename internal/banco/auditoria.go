package banco

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Auditoria encadeada: cada registro leva o número (n) e uma impressão digital (h) que depende do registro
// anterior e da chave da Sonda. Mudar, tirar ou pôr um registro no meio quebra a corrente. O selo guarda o
// último número, para perceber registros apagados do fim. Registros antigos (sem n) ficam como "antigos".

type Registro struct {
	Em      string `json:"em"`
	Usuario string `json:"usuario"`
	Acao    string `json:"acao"`
	Detalhe string `json:"detalhe"`
	IP      string `json:"ip"`
	N       int64  `json:"n,omitempty"`
	H       string `json:"h,omitempty"`
}

type Auditoria struct {
	arq, selo string
	chave     []byte
	mu        sync.Mutex
	fimN      int64
	fimH      string
}

func AbrirAuditoria(dir string, cofre *Cofre) (*Auditoria, error) {
	m := hmac.New(sha256.New, cofre.Chave())
	m.Write([]byte("sonda-auditoria"))
	a := &Auditoria{arq: filepath.Join(dir, "auditoria.jsonl"), selo: filepath.Join(dir, "auditoria-selo.json"), chave: m.Sum(nil)}
	linhas := a.linhas()
	for i := len(linhas) - 1; i >= 0; i-- {
		var r struct {
			N int64  `json:"n"`
			H string `json:"h"`
		}
		if json.Unmarshal([]byte(linhas[i]), &r) == nil && r.N != 0 && r.H != "" {
			a.fimN, a.fimH = r.N, r.H
			break
		}
	}
	if a.fimN != 0 && !existe(a.selo) {
		if err := os.WriteFile(a.selo, a.textoSelo(), 0o600); err != nil {
			return nil, err
		}
	}
	return a, nil
}

func (a *Auditoria) hmacHex(dados []byte) string {
	m := hmac.New(sha256.New, a.chave)
	m.Write(dados)
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// marca: HMAC de JSON.stringify([anterior, n, em, usuario, acao, detalhe, ip]).
func (a *Auditoria) marca(ant string, campos []any) string {
	return a.hmacHex(jsLista(append([]any{ant}, campos...)...))
}

func (a *Auditoria) marcaSelo(n int64, h string) string {
	return a.hmacHex([]byte(fmt.Sprintf("selo|%d|%s", n, h)))
}

func (a *Auditoria) textoSelo() []byte {
	b, _ := JSONCompacto(struct {
		N int64  `json:"n"`
		H string `json:"h"`
		M string `json:"m"`
	}{a.fimN, a.fimH, a.marcaSelo(a.fimN, a.fimH)})
	return b
}

// Auditar grava um registro novo no fim da corrente.
func (a *Auditoria) Auditar(usuario, acao, detalhe, ip string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := Registro{Em: AgoraISO(), Usuario: usuario, Acao: acao, Detalhe: detalhe, IP: ip, N: a.fimN + 1}
	r.H = a.marca(a.fimH, []any{r.N, r.Em, r.Usuario, r.Acao, r.Detalhe, r.IP})
	linha, err := JSONCompacto(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.arq, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(linha, '\n'))
	f.Close()
	if err != nil {
		return err
	}
	a.fimN, a.fimH = r.N, r.H
	return GravarBytes(a.selo, a.textoSelo(), 0o600)
}

func (a *Auditoria) linhas() []string {
	b, err := os.ReadFile(a.arq)
	if err != nil {
		return nil
	}
	l := strings.Split(string(b), "\n")
	if len(l) > 0 && l[len(l)-1] == "" {
		l = l[:len(l)-1]
	}
	return l
}

// Ler devolve os últimos max registros, do mais recente para o mais antigo. Linhas estragadas são puladas.
func (a *Auditoria) Ler(max int) []Registro {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, err := os.Open(a.arq)
	if err != nil {
		return nil
	}
	defer f.Close()
	var todas []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			todas = append(todas, t)
		}
	}
	if len(todas) > max {
		todas = todas[len(todas)-max:]
	}
	out := make([]Registro, 0, len(todas))
	for i := len(todas) - 1; i >= 0; i-- {
		var r Registro
		if json.Unmarshal([]byte(todas[i]), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

type Conferencia struct {
	OK       bool
	Problema string
	Em       string
	Total    int64
	Antigos  int
	Desde    string
	UltimoN  int64
	UltimoH  string
}

// Conferir confere a corrente inteira: OK, ou o primeiro problema achado.
func (a *Auditoria) Conferir() Conferencia {
	a.mu.Lock()
	defer a.mu.Unlock()
	var ant, desde string
	var n int64
	antigos := 0
	hashes := []string{""}
	res := func(problema, em string) Conferencia {
		c := Conferencia{OK: problema == "", Problema: problema, Em: em, Total: n, Antigos: antigos, Desde: desde}
		if n != 0 {
			c.UltimoN, c.UltimoH = n, ant
		}
		return c
	}
	for i, l := range a.linhas() {
		d := json.NewDecoder(bytes.NewReader([]byte(l)))
		d.UseNumber()
		var r map[string]any
		if d.Decode(&r) != nil || r == nil {
			return res(fmt.Sprintf("A linha %d do arquivo foi estragada ou editada à mão.", i+1), "")
		}
		em, _ := r["em"].(string)
		nr, temN := r["n"]
		_, temH := r["h"]
		if (!temN || nr == nil) && (!temH || r["h"] == nil) {
			if n != 0 {
				return res(fmt.Sprintf("Há um registro sem selo depois do nº %d: alguém inseriu uma linha.", n), em)
			}
			antigos++
			continue
		}
		num, _ := nr.(json.Number)
		rn, err := num.Int64()
		if err != nil || rn != n+1 {
			if err == nil && rn > n+1 {
				return res(fmt.Sprintf("Sumiram registros: depois do nº %d vem o nº %d.", n, rn), em)
			}
			return res(fmt.Sprintf("O registro nº %v está repetido ou fora de ordem.", nr), em)
		}
		h, _ := r["h"].(string)
		if h != a.marca(ant, []any{num, r["em"], r["usuario"], r["acao"], r["detalhe"], r["ip"]}) {
			return res(fmt.Sprintf("O registro nº %d foi alterado depois de gravado.", rn), em)
		}
		if desde == "" {
			desde = em
		}
		ant, n = h, rn
		hashes = append(hashes, h)
	}
	b, err := os.ReadFile(a.selo)
	if err != nil {
		if n != 0 {
			return res("O selo da auditoria sumiu: não dá para garantir que nada foi apagado do fim.", "")
		}
		return res("", "")
	}
	var s struct {
		N int64  `json:"n"`
		H string `json:"h"`
		M string `json:"m"`
	}
	if json.Unmarshal(b, &s) != nil || s.M != a.marcaSelo(s.N, s.H) {
		return res("O selo da auditoria foi alterado.", "")
	}
	if s.N > n {
		if s.N-n == 1 {
			return res(fmt.Sprintf("O último registro foi apagado (o selo diz %d, o arquivo termina no %d).", s.N, n), "")
		}
		return res(fmt.Sprintf("Os últimos %d registros foram apagados (o selo diz %d, o arquivo termina no %d).", s.N-n, s.N, n), "")
	}
	if hashes[s.N] != s.H {
		return res(fmt.Sprintf("O registro nº %d não bate com o selo.", s.N), "")
	}
	return res("", "")
}

// AgoraISO: data como o toISOString do JavaScript (UTC, milissegundos, Z).
func AgoraISO() string { return ISO(time.Now()) }

func ISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
