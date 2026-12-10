package motor

// Nuclei opcional: roda o executável (se existir) com as mesmas opções da versão em JavaScript e transforma
// cada linha JSON em um achado. Executável e argumentos em rede.json (nuclei).

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/regras"
)

// AchadoNuclei: o que o add(id, url, evidencia, info) do JavaScript recebia.
type AchadoNuclei struct {
	ID        string // nuclei:<template>
	URL       string
	Evidencia string
	Sev       string
	Titulo    string
	Risco     string
	Correcao  string
	Tags      string
	CVEs      []regras.CVE // CVSS: float64 quando o template traz
	CWEs      []int
}

// AcharNuclei: variável de ambiente, pasta bin ao lado do executável da Sonda, ou PATH. "" = não instalado.
func AcharNuclei() string {
	rn := regras.Rede().Nuclei
	if v := os.Getenv(rn.Variavel); v != "" {
		return v
	}
	nome := rn.Executavel
	if runtime.GOOS == "windows" {
		nome += ".exe"
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), rn.Pasta, nome)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(rn.Executavel); err == nil {
		return p
	}
	return ""
}

var (
	m2ReCveNuclei = regexp.MustCompile(`(?i)^cve-\d{4}-\d{4,7}$`)
	m2ReNumero    = regexp.MustCompile(`\d+`)
)

// m2Lista: [].concat(x || []).map(String).filter(Boolean)
func m2Lista(x any) []string {
	if !m2Verdadeiro(x) {
		return nil
	}
	l, ok := x.([]any)
	if !ok {
		l = []any{x}
	}
	var out []string
	for _, e := range l {
		if s := m2TextoJs(e); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// m2Numero: Number(x) do JavaScript para texto ou número; 0 se não for número.
func m2Numero(x any) float64 {
	switch v := x.(type) {
	case float64:
		return v
	case bool:
		if v {
			return 1
		}
	case string:
		if s := m2Trim(v); s != "" {
			if f, err := strconv.ParseFloat(s, 64); err == nil {
				return f
			}
		}
	}
	return 0
}

// m2LinhaNuclei: uma linha do -jsonl vira achado (false se não é JSON de objeto).
func m2LinhaNuclei(linha, alvo string) (AchadoNuclei, bool) {
	rn := regras.Rede().Nuclei
	var j map[string]any
	if json.Unmarshal([]byte(linha), &j) != nil || j == nil {
		return AchadoNuclei{}, false
	}
	info, _ := j["info"].(map[string]any)
	if info == nil {
		info = map[string]any{}
	}
	cl, _ := info["classification"].(map[string]any)
	if cl == nil {
		cl = map[string]any{}
	}
	sevDe := func(x any) string {
		if s, ok := x.(string); ok {
			if v := rn.Gravidades[s]; v != "" {
				return v
			}
		}
		return "info"
	}
	tid := "undefined"
	if v, ok := j["template-id"]; ok {
		tid = m2TextoJs(v)
	}
	a := AchadoNuclei{ID: "nuclei:" + tid, URL: alvo, Sev: sevDe(info["severity"]), Titulo: tid}
	var cvss any
	if f := m2Numero(cl["cvss-score"]); f != 0 && f == f {
		cvss = f
	}
	for _, x := range m2Lista(cl["cve-id"]) {
		if m2ReCveNuclei.MatchString(x) {
			a.CVEs = append(a.CVEs, regras.CVE{ID: strings.ToUpper(x), Sev: a.Sev, CVSS: cvss})
		}
	}
	for _, x := range m2Lista(cl["cwe-id"]) {
		if n, _ := strconv.Atoi(m2ReNumero.FindString(x)); n != 0 {
			a.CWEs = append(a.CWEs, n)
		}
	}
	if m2Verdadeiro(j["matched-at"]) {
		a.URL = m2TextoJs(j["matched-at"])
	}
	if l, ok := j["extracted-results"].([]any); ok {
		p := make([]string, len(l))
		for i, e := range l {
			if e != nil {
				p[i] = m2TextoJs(e)
			}
		}
		a.Evidencia = strings.Join(p, ", ")
	} else if m2Verdadeiro(j["extracted-results"]) {
		a.Evidencia = m2TextoJs(j["extracted-results"])
	}
	if m2Verdadeiro(info["name"]) {
		a.Titulo = m2TextoJs(info["name"])
	}
	a.Risco = rn.RiscoPadrao
	if m2Verdadeiro(info["description"]) {
		a.Risco = m2TextoJs(info["description"])
	}
	a.Tags = m2Fatiar16(strings.Join(func() []string {
		t := info["tags"]
		if !m2Verdadeiro(t) {
			return nil
		}
		if l, ok := t.([]any); ok {
			p := make([]string, len(l))
			for i, e := range l {
				if e != nil {
					p[i] = m2TextoJs(e)
				}
			}
			return p
		}
		return []string{m2TextoJs(t)}
	}(), ","), 300)
	a.Correcao = strings.ReplaceAll(rn.CorrecaoPadrao, "{id}", tid)
	if m2Verdadeiro(info["remediation"]) {
		a.Correcao = m2TextoJs(info["remediation"])
	}
	return a, true
}

// Nuclei: roda os templates no alvo; cada achado vai para add. Devolve se terminou bem (false = não instalado,
// cancelado ou saiu com erro). template "" = todos (com as exclusões das regras); senão só aquele (-id).
func Nuclei(ctx context.Context, alvo string, cabecalhos [][2]string, add func(AchadoNuclei), template string) bool {
	rn := regras.Rede().Nuclei
	exe := AcharNuclei()
	if exe == "" {
		return false
	}
	var args []string
	for _, a := range rn.Argumentos {
		args = append(args, strings.ReplaceAll(a, "{alvo}", alvo))
	}
	if template != "" {
		args = append(args, rn.ArgumentoTemplate, template)
	}
	for _, c := range cabecalhos {
		args = append(args, rn.ArgumentoCabecalho, c[0]+": "+c[1])
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdin, cmd.Stderr = nil, nil
	saida, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	r := bufio.NewReader(saida)
	for {
		linha, err := r.ReadString('\n')
		if err != nil {
			io.Copy(io.Discard, r) // linha sem \n no fim não conta (como no JavaScript)
			break
		}
		if a, ok := m2LinhaNuclei(strings.TrimSuffix(linha, "\n"), alvo); ok {
			add(a)
		}
	}
	err = cmd.Wait()
	return err == nil && ctx.Err() == nil
}
