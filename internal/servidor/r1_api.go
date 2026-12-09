package servidor

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// API para o pipeline (CI/CD): entra com a chave de integração no cabeçalho Authorization: Bearer.
// Não usa cookie, então não precisa de CSRF. A chave só começa varreduras e lê resultados do que pode varrer.
// E o link de relatório compartilhado (/r/<token>), que abre sem conta.

func init() {
	registrarPublica(r1API, r1LinkPublico)
}

var (
	r1ReChaveAPI     = regexp.MustCompile(`^Bearer\s+(sonda_[A-Za-z0-9_-]{43})\s*$`)
	r1ReVarreduraAPI = regexp.MustCompile(`^/api/varreduras/([0-9a-f-]{36})(/sarif)?$`)
	r1ReLinkPublico  = regexp.MustCompile(`^/r/([A-Za-z0-9_-]{20,64})$`)
)

func (s *Servidor) r1JSONResp(w http.ResponseWriter, status int, o any, extra ...[2]string) {
	h := append([][2]string{{"Content-Type", "application/json; charset=utf-8"}}, extra...)
	s.Responder(w, status, string(r1JSON(o)), h...)
}

type r1Erro struct {
	Erro string `json:"erro"`
}

// r1TextoJS: o String(x) do JavaScript para o que veio no JSON.
func r1TextoJS(x any) string {
	switch t := x.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e21 {
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
		return strconv.FormatFloat(t, 'g', -1, 64)
	case []any:
		partes := make([]string, len(t))
		for i, y := range t {
			if y != nil {
				partes[i] = r1TextoJS(y)
			}
		}
		return strings.Join(partes, ",")
	case map[string]any:
		return "[object Object]"
	}
	return ""
}

// r1Verdadeiro: o "x || ”" do JavaScript (valores falsos viram vazio).
func r1OuVazio(x any) string {
	switch t := x.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if !t {
			return ""
		}
	case float64:
		if t == 0 || math.IsNaN(t) {
			return ""
		}
	}
	return r1TextoJS(x)
}

func r1API(s *Servidor, w http.ResponseWriter, req *http.Request, caminho, ip string) bool {
	if caminho != "/api" && !strings.HasPrefix(caminho, "/api/") {
		return false
	}
	d := s.D
	if s.tent.Bloqueado("api:" + ip) {
		s.r1JSONResp(w, 429, r1Erro{"Muitas tentativas com chave errada. Espere 15 minutos."})
		return true
	}
	var t *banco.Integracao
	if m := r1ReChaveAPI.FindStringSubmatch(req.Header.Get("Authorization")); m != nil {
		h := []byte(hashSessao(m[1]))
		d.Mu.RLock()
		for i := range d.Preferencias.Integracoes {
			x := &d.Preferencias.Integracoes[i]
			if len(x.Hash) == len(h) && subtle.ConstantTimeCompare([]byte(x.Hash), h) == 1 {
				t = x
			}
		}
		d.Mu.RUnlock()
	}
	if t == nil {
		s.tent.Errou("api:" + ip)
		if req.Header.Get("Authorization") != "" {
			d.Auditar("api", "login_falhou", "chave de integração inválida ou revogada", ip)
		}
		s.r1JSONResp(w, 401, r1Erro{"Chave de integração inválida ou revogada. Mande no cabeçalho Authorization: Bearer sonda_..."}, [2]string{"WWW-Authenticate", "Bearer"})
		return true
	}
	agora := time.Now()
	d.Mu.Lock()
	if t.UltimoUso == "" || agora.Sub(r1LerISO(t.UltimoUso)) > 5*time.Minute {
		t.UltimoUso = banco.ISO(agora)
		d.Mu.Unlock()
		d.SalvarPreferencias()
	} else {
		d.Mu.Unlock()
	}
	d.Mu.RLock()
	tid, tnome, tsis := t.ID, t.Nome, t.SistemaID
	d.Mu.RUnlock()
	pode := func(sid string) bool { return tsis == "" || tsis == sid }
	base := s.r1BaseDe(req)

	if caminho == "/api/sistemas" && req.Method == http.MethodGet {
		type item struct {
			ID   string `json:"id"`
			Nome string `json:"nome"`
			URL  string `json:"url"`
		}
		l := []item{}
		d.Mu.RLock()
		for _, x := range d.Sistemas {
			if pode(x.ID) {
				l = append(l, item{x.ID, x.Nome, x.URL})
			}
		}
		d.Mu.RUnlock()
		s.r1JSONResp(w, 200, l)
		return true
	}
	if caminho == "/api/varreduras" && req.Method == http.MethodPost {
		corpo, err := io.ReadAll(io.LimitReader(req.Body, 65537))
		if err != nil || len(corpo) > 65536 {
			s.r1JSONResp(w, 413, r1Erro{"Corpo grande demais."})
			return true
		}
		var dd any
		if strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "json") {
			texto := string(corpo)
			if texto == "" {
				texto = "{}"
			}
			if json.Unmarshal([]byte(texto), &dd) != nil {
				s.r1JSONResp(w, 400, r1Erro{"JSON inválido."})
				return true
			}
		} else {
			v, _ := url.ParseQuery(string(corpo))
			m := map[string]any{}
			for k := range v {
				m[k] = v.Get(k)
			}
			dd = m
		}
		var o map[string]any
		switch x := dd.(type) {
		case map[string]any:
			o = x
		case []any:
			o = map[string]any{}
		default:
			s.r1JSONResp(w, 400, r1Erro{`Mande {"sistema": "nome ou id"}.`})
			return true
		}
		quero := strings.ToLower(strings.TrimSpace(r1OuVazio(o["sistema"])))
		d.Mu.RLock()
		var sis *banco.Sistema
		for _, x := range d.Sistemas {
			if x.ID == quero {
				sis = x
				break
			}
		}
		if sis == nil {
			for _, x := range d.Sistemas {
				if strings.ToLower(x.Nome) == quero {
					sis = x
					break
				}
			}
		}
		d.Mu.RUnlock()
		if sis == nil || !pode(sis.ID) {
			msg := "Sistema não encontrado, ou esta chave não pode varrê-lo."
			if quero == "" {
				msg = `Diga qual sistema: {"sistema": "nome ou id"}.`
			}
			s.r1JSONResp(w, 404, r1Erro{msg})
			return true
		}
		u := &banco.Usuario{ID: "api:" + tid, Login: "api:" + cortarJS(strings.ToLower(reEspacos.ReplaceAllString(tnome, "-")), 40), Nome: "Integração " + tnome}
		v, erro := iniciarVarredura(s, u, url.Values{"sistema": {sis.ID}, "caminho": {r1OuVazio(o["caminho"])}, "max": {r1OuVazio(o["max"])}, "perfil": {r1OuVazio(o["perfil"])}}, ip, false)
		if erro != "" {
			s.r1JSONResp(w, 409, r1Erro{erro})
			return true
		}
		d.Mu.RLock()
		res := telas.ResultadoApi(v, "", base, time.Now())
		d.Mu.RUnlock()
		s.r1JSONResp(w, 201, res, [2]string{"Location", "/api/varreduras/" + v.ID})
		return true
	}
	if m := r1ReVarreduraAPI.FindStringSubmatch(caminho); m != nil && req.Method == http.MethodGet {
		d.Mu.RLock()
		defer d.Mu.RUnlock()
		v := d.Varreduras[m[1]]
		if v == nil || !pode(v.SistemaID) {
			s.r1JSONResp(w, 404, r1Erro{"Varredura não encontrada."})
			return true
		}
		if m[2] != "" {
			s.r1JSONResp(w, 200, telas.SarifDe(v, base), [2]string{"Content-Type", "application/sarif+json; charset=utf-8"}, [2]string{"Content-Disposition", `attachment; filename="sonda-` + v.ID + `.sarif"`})
			return true
		}
		pedido := req.URL.Query().Get("falharEm")
		falharEm := map[string]string{"critica": "crítica", "media": "média"}[pedido]
		if falharEm == "" {
			falharEm = pedido
		}
		if falharEm != "" && !slices.Contains(r1Gravidades, falharEm) {
			s.r1JSONResp(w, 400, r1Erro{"falharEm aceita: crítica, alta, média ou baixa."})
			return true
		}
		s.r1JSONResp(w, 200, telas.ResultadoApi(v, falharEm, base, time.Now()))
		return true
	}
	s.r1JSONResp(w, 404, r1Erro{"Rota não encontrada. Use GET /api/sistemas, POST /api/varreduras, GET /api/varreduras/<id> e GET /api/varreduras/<id>/sarif."})
	return true
}

// r1LinkPublico: link de relatório compartilhado (sem conta). Só GET; o token fica guardado como hash.
func r1LinkPublico(s *Servidor, w http.ResponseWriter, req *http.Request, caminho, ip string) bool {
	mr := r1ReLinkPublico.FindStringSubmatch(caminho)
	if mr == nil && !strings.HasPrefix(caminho, "/r/") {
		return false
	}
	d := s.D
	negar := func() {
		s.Responder(w, 404, telas.TelaErro(telas.Ctx{Agora: time.Now()}, 404, "Link inválido ou vencido", "Peça um link novo a quem enviou."), [2]string{"Cache-Control", "no-store"}, [2]string{"X-Robots-Tag", "noindex"})
	}
	if req.Method != http.MethodGet || mr == nil {
		negar()
		return true
	}
	if s.tent.Bloqueado(ip) {
		s.Responder(w, 429, "Muitas tentativas. Espere 15 minutos.", [2]string{"Content-Type", "text/plain; charset=utf-8"})
		return true
	}
	h := sha256.Sum256([]byte(mr[1]))
	agora := time.Now()
	d.Mu.Lock()
	var x *banco.Compartilhado
	for i := range d.Preferencias.Compartilhados {
		l := &d.Preferencias.Compartilhados[i]
		if hb, err := hex.DecodeString(l.Hash); err == nil && len(hb) == len(h) && subtle.ConstantTimeCompare(hb, h[:]) == 1 {
			x = l
		}
	}
	var v *banco.Varredura
	if x != nil && r1LerISO(x.Expira).After(agora) {
		v = d.Varreduras[x.VarreduraID]
	}
	if v == nil {
		d.Mu.Unlock()
		s.tent.Errou(ip)
		negar()
		return true
	}
	x.Acessos++
	x.UltimoAcesso = banco.ISO(agora)
	comp := *x
	det := v.Sistema + ": varredura de " + r1DataBR(d, v.Inicio) + " (link criado por " + x.Por + ")"
	d.Mu.Unlock()
	d.SalvarPreferencias()
	d.Auditar("link:"+comp.ID, "link_aberto", det, ip)
	d.Mu.RLock()
	html := telas.TelaImpressao(nil, v, "", telas.OpImpressao{Compartilhado: &comp})
	d.Mu.RUnlock()
	s.Responder(w, 200, html, [2]string{"Cache-Control", "no-store"}, [2]string{"X-Robots-Tag", "noindex, nofollow"}, [2]string{"Referrer-Policy", "no-referrer"})
	return true
}
