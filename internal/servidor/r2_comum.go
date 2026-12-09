package servidor

import (
	"crypto/rand"
	"encoding/base64"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
)

// Ajudantes das rotas de sistemas, usuários, atualizações e endereço.

// r2NumeroJS: o Number(texto) do JavaScript. ok = false quando daria NaN. Texto vazio vale 0.
func r2NumeroJS(t string) (float64, bool) {
	t = strings.TrimSpace(t)
	if t == "" {
		return 0, true
	}
	switch t {
	case "Infinity", "+Infinity":
		return math.Inf(1), true
	case "-Infinity":
		return math.Inf(-1), true
	}
	l := strings.ToLower(t)
	if strings.Contains(l, "inf") || strings.Contains(l, "nan") || strings.Contains(t, "_") || strings.Contains(l, "p") {
		return 0, false
	}
	if strings.HasPrefix(l, "0x") || strings.HasPrefix(l, "0o") || strings.HasPrefix(l, "0b") {
		n, err := strconv.ParseInt(t[2:], map[byte]int{'x': 16, 'o': 8, 'b': 2}[l[1]], 64)
		if err != nil {
			return 0, false
		}
		return float64(n), true
	}
	n, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// r2Inteiro: o número é inteiro (Number.isInteger)? Devolve também o valor.
func r2Inteiro(t string) (int, bool) {
	n, ok := r2NumeroJS(t)
	if !ok || math.IsInf(n, 0) || n != math.Trunc(n) || math.Abs(n) > 1e15 {
		return 0, false
	}
	return int(n), true
}

// r2EmailValido: o mesmo teste dos avisos (avisos.js).
var r2ReEmail = regexp.MustCompile(`^[^\s@<>()",;:\\\[\]]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

func r2EmailValido(e string) bool { return r2ReEmail.MatchString(e) && tamanhoJS(e) <= 254 }

// r2EmailSimples: o teste de e-mail do cadastro de usuários.
var r2ReEmailSimples = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

// r2DominioOK: nome de domínio (o DOMINIO_OK do scanner).
var r2ReDominio = regexp.MustCompile(`^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$`)

func r2DominioOK(d string) bool { return len(d) >= 3 && len(d) <= 253 && r2ReDominio.MatchString(d) }

// r2SenhaProvisoria: 12 bytes aleatórios em base64url (16 caracteres).
func r2SenhaProvisoria() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// r2Nomes: id → nome de quem fez (usuários, agenda, integrações, links). Quem chama segura s.D.Mu.RLock().
func r2Nomes(d *banco.Dados) map[string]string {
	m := map[string]string{"agenda": "Agenda automática", "retencao": "Retenção automática"}
	for _, t := range d.Preferencias.Integracoes {
		m["api:"+t.ID] = "Integração " + t.Nome
	}
	for _, l := range d.Preferencias.Compartilhados {
		m["link:"+l.ID] = "Link de relatório"
	}
	for _, u := range d.Usuarios {
		m[u.ID] = u.Nome
	}
	return m
}

// r2Lista: as varreduras, da mais nova para a mais antiga. Quem chama segura s.D.Mu.RLock().
func r2Lista(d *banco.Dados) []*banco.Varredura {
	l := make([]*banco.Varredura, 0, len(d.Varreduras))
	for _, v := range d.Varreduras {
		l = append(l, v)
	}
	sort.Slice(l, func(a, b int) bool { return l[a].Inicio > l[b].Inicio })
	return l
}

// r2Rodando: quantas varreduras estão rodando agora (o emAndamento.size do JavaScript).
func (s *Servidor) r2Rodando() int { return varredurasRodando(s) }

// r2BaseDe: o endereço da Sonda como o navegador vê (esquema e host do pedido).
var r2ReHost = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,260}$`)

func (s *Servidor) r2BaseDe(req *http.Request) string {
	esquema := "http"
	if s.HTTPS {
		esquema = "https"
	}
	host := "localhost"
	if r2ReHost.MatchString(req.Host) {
		host = req.Host
	}
	return esquema + "://" + host
}

// r2Origem: a origem (esquema://host[:porta]) como o URL do JavaScript, sem a porta padrão.
func r2Origem(u *url.URL) string {
	esquema := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if (esquema == "https" && strings.HasSuffix(host, ":443")) || (esquema == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return esquema + "://" + host
}

// r2Hostname: o hostname do endereço (vazio se inválido).
func r2Hostname(endereco string) string {
	u, err := url.Parse(endereco)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// r2FormMapa: o formulário como objeto (Object.fromEntries: o último valor de cada campo).
func r2FormMapa(f *Form) map[string]string {
	m := map[string]string{}
	for k, v := range f.Campos {
		if len(v) > 0 {
			m[k] = v[len(v)-1]
		}
	}
	return m
}
