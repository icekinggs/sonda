package servidor

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Entrar com a conta da empresa (OpenID Connect: Microsoft Entra ID, Google, Keycloak, Okta...).
// Fluxo de código com PKCE. O token de identidade é conferido aqui: assinatura (chaves públicas do provedor),
// emissor, destinatário (o client ID), validade e nonce. A pessoa entra se o e-mail for de um usuário da Sonda.
// O emissor vem da configuração salva (a tela Conta da empresa monta com os emissores de internal/regras).

func init() {
	registrarPublica(r1LoginEmpresa)
	ssoConfigurado = func(s *Servidor) bool {
		s.D.Mu.RLock()
		defer s.D.Mu.RUnlock()
		return r1CfgSso(s.D) != nil
	}
}

// r1Sso: o bloco "sso" das preferências, com o endereço de retorno (quem chama segura s.D.Mu).
type r1Sso struct {
	telas.ConfigSSO
	Retorno string `json:"retorno"`
}

func r1CfgSso(d *banco.Dados) *r1Sso {
	b, ok := d.Preferencias.Resto["sso"]
	if !ok {
		return nil
	}
	var x r1Sso
	if json.Unmarshal(b, &x) != nil || !x.Ativo || x.ClientID == "" || x.Segredo == "" {
		return nil
	}
	return &x
}

func (s *Servidor) r1CookieSso() string {
	if s.HTTPS {
		return "__Secure-sonda-sso"
	}
	return "sonda-sso"
}

type r1Pendente struct {
	verificador, nonce string
	expira             time.Time
}

var r1SsoPend = struct {
	sync.Mutex
	m map[string]r1Pendente
}{m: map[string]r1Pendente{}}

// ---------- Configuração do provedor (cache de 1 hora) ----------

type r1ConfOidc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JwksURI               string `json:"jwks_uri"`
}

type r1Jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

var r1Oidc struct {
	sync.Mutex
	emissor string
	em      time.Time
	conf    r1ConfOidc
	chaves  []r1Jwk
}

var r1ClienteSso = &http.Client{Timeout: 15 * time.Second}

func r1BuscarJSON(endereco string, destino any) (int, error) {
	r, err := r1ClienteSso.Get(endereco)
	if err != nil {
		return 0, err
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode > 299 {
		return r.StatusCode, nil
	}
	return r.StatusCode, json.NewDecoder(r.Body).Decode(destino)
}

func r1OidcDe(emissor string, renovarChaves bool) (r1ConfOidc, []r1Jwk, error) {
	r1Oidc.Lock()
	defer r1Oidc.Unlock()
	if r1Oidc.emissor != emissor || time.Since(r1Oidc.em) > time.Hour {
		var conf r1ConfOidc
		st, err := r1BuscarJSON(strings.TrimRight(emissor, "/")+"/.well-known/openid-configuration", &conf)
		if err != nil {
			return conf, nil, err
		}
		if st < 200 || st > 299 {
			return conf, nil, fmt.Errorf("o provedor respondeu HTTP %d na configuração (%s)", st, emissor)
		}
		if conf.Issuer != emissor {
			return conf, nil, fmt.Errorf("o provedor diz que o emissor é %s, e não %s", conf.Issuer, emissor)
		}
		r1Oidc.emissor, r1Oidc.em, r1Oidc.conf, r1Oidc.chaves = emissor, time.Now(), conf, nil
	}
	if r1Oidc.chaves == nil || renovarChaves {
		var j struct {
			Keys []r1Jwk `json:"keys"`
		}
		if _, err := r1BuscarJSON(r1Oidc.conf.JwksURI, &j); err != nil {
			return r1Oidc.conf, nil, err
		}
		r1Oidc.chaves = j.Keys
		if r1Oidc.chaves == nil {
			r1Oidc.chaves = []r1Jwk{}
		}
	}
	return r1Oidc.conf, r1Oidc.chaves, nil
}

func r1B64(t string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(t, "="))
}

// r1ConferirAssinatura: RS256 ou ES256 com a chave pública publicada pelo provedor.
func r1ConferirAssinatura(alg string, k r1Jwk, dados, assinatura []byte) bool {
	h := sha256.Sum256(dados)
	switch alg {
	case "RS256":
		n, e1 := r1B64(k.N)
		e, e2 := r1B64(k.E)
		if e1 != nil || e2 != nil || len(e) == 0 || len(e) > 4 {
			return false
		}
		exp := 0
		for _, b := range e {
			exp = exp<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exp}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], assinatura) == nil
	case "ES256":
		x, e1 := r1B64(k.X)
		y, e2 := r1B64(k.Y)
		if e1 != nil || e2 != nil || len(assinatura) != 64 || (k.Crv != "" && k.Crv != "P-256") {
			return false
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(assinatura[:32]), new(big.Int).SetBytes(assinatura[32:]))
	}
	return false
}

// r1ConferirIdToken: confere o token de identidade e devolve as informações (claims).
func r1ConferirIdToken(token string, cfg *r1Sso, nonce string) (map[string]any, error) {
	partes := strings.Split(token, ".")
	if len(partes) != 3 {
		return nil, errors.New("o provedor não mandou o token de identidade")
	}
	var cab struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	var c map[string]any
	b0, _ := r1B64(partes[0])
	b1, _ := r1B64(partes[1])
	if json.Unmarshal(b0, &cab) != nil || json.Unmarshal(b1, &c) != nil || c == nil {
		return nil, errors.New("o token de identidade veio estragado")
	}
	if cab.Alg != "RS256" && cab.Alg != "ES256" {
		return nil, fmt.Errorf("assinatura %s não aceita", cab.Alg)
	}
	achar := func(l []r1Jwk) *r1Jwk {
		for i := range l {
			if l[i].Kid == cab.Kid {
				return &l[i]
			}
		}
		return nil
	}
	conf, chaves, err := r1OidcDe(cfg.Emissor, false)
	if err != nil {
		return nil, err
	}
	jwk := achar(chaves)
	if jwk == nil { // o provedor trocou as chaves
		if conf, chaves, err = r1OidcDe(cfg.Emissor, true); err != nil {
			return nil, err
		}
		jwk = achar(chaves)
	}
	if jwk == nil {
		return nil, errors.New("a chave que assinou o token não está publicada pelo provedor")
	}
	ass, err := r1B64(partes[2])
	if err != nil || !r1ConferirAssinatura(cab.Alg, *jwk, []byte(partes[0]+"."+partes[1]), ass) {
		return nil, errors.New("a assinatura do token não confere")
	}
	agora := float64(time.Now().UnixMilli()) / 1000
	var aud []string
	switch x := c["aud"].(type) {
	case string:
		aud = []string{x}
	case []any:
		for _, y := range x {
			aud = append(aud, r1TextoJS(y))
		}
	}
	if iss, _ := c["iss"].(string); iss != conf.Issuer {
		return nil, errors.New("o token veio de outro emissor")
	}
	tem := false
	for _, a := range aud {
		tem = tem || a == cfg.ClientID
	}
	if azp, _ := c["azp"].(string); !tem || (len(aud) > 1 && azp != cfg.ClientID) {
		return nil, errors.New("o token foi emitido para outro aplicativo")
	}
	exp, okExp := c["exp"].(float64)
	iat, okIat := c["iat"].(float64)
	if !okExp || !(exp > agora-60) || (okIat && iat > agora+300) {
		return nil, errors.New("o token está vencido (confira o relógio do servidor)")
	}
	if n, _ := c["nonce"].(string); n != nonce {
		return nil, errors.New("o token não é deste login (nonce diferente)")
	}
	return c, nil
}

func r1Aleatorio64(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// r1Param: o searchParams.set do JavaScript (troca o valor se já existe; senão, acrescenta no fim).
func r1Param(consulta, k, v string) string {
	par := url.QueryEscape(k) + "=" + url.QueryEscape(v)
	partes := []string{}
	trocou := false
	for _, p := range strings.Split(consulta, "&") {
		if p == "" {
			continue
		}
		nome, _, _ := strings.Cut(p, "=")
		if n, err := url.QueryUnescape(nome); err == nil && n == k {
			if !trocou {
				partes = append(partes, par)
				trocou = true
			}
			continue
		}
		partes = append(partes, p)
	}
	if !trocou {
		partes = append(partes, par)
	}
	return strings.Join(partes, "&")
}

var (
	r1ReStateSso = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
	r1ReEmail    = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	r1ReLoginSso = regexp.MustCompile(`[^a-z0-9._-]`)
)

func r1LoginEmpresa(s *Servidor, w http.ResponseWriter, req *http.Request, caminho, ip string) bool {
	if caminho != "/login/empresa" && caminho != "/login/empresa/retorno" {
		return false
	}
	d := s.D
	d.Mu.RLock()
	cfg := r1CfgSso(d)
	d.Mu.RUnlock()
	if cfg == nil {
		s.Ir(w, "/login")
		return true
	}
	if caminho == "/login/empresa" {
		s.r1ComecarSso(w, cfg, ip)
	} else {
		s.r1RetornoSso(w, req, cfg, ip)
	}
	return true
}

func (s *Servidor) r1ComecarSso(w http.ResponseWriter, cfg *r1Sso, ip string) {
	conf, _, err := r1OidcDe(cfg.Emissor, false)
	if err == nil {
		var destino *url.URL
		if destino, err = url.Parse(conf.AuthorizationEndpoint); err == nil {
			state, verificador, nonce := r1Aleatorio64(24), r1Aleatorio64(32), r1Aleatorio64(16)
			r1SsoPend.Lock()
			for k, x := range r1SsoPend.m {
				if time.Now().After(x.expira) {
					delete(r1SsoPend.m, k)
				}
			}
			if len(r1SsoPend.m) > 500 {
				r1SsoPend.Unlock()
				s.Responder(w, 429, telas.TelaLogin(telas.Ctx{Erro: "Muitos logins pela conta da empresa ao mesmo tempo. Tente de novo em alguns minutos."}, false))
				return
			}
			r1SsoPend.m[state] = r1Pendente{verificador: verificador, nonce: nonce, expira: time.Now().Add(10 * time.Minute)}
			r1SsoPend.Unlock()
			desafio := sha256.Sum256([]byte(verificador))
			q := destino.RawQuery
			for _, kv := range [][2]string{{"client_id", cfg.ClientID}, {"response_type", "code"}, {"redirect_uri", cfg.Retorno}, {"scope", "openid email profile"}, {"state", state}, {"nonce", nonce},
				{"code_challenge", base64.RawURLEncoding.EncodeToString(desafio[:])}, {"code_challenge_method", "S256"}, {"prompt", "select_account"}} {
				q = r1Param(q, kv[0], kv[1])
			}
			destino.RawQuery = q
			s.Ir(w, destino.String(), [2]string{"set-cookie", s.r1CookieSso() + "=" + state + s.atributosCookie("/login/empresa", 600, "Lax")})
			return
		}
	}
	s.D.Auditar("sso", "login_falhou", "conta da empresa: "+err.Error(), ip)
	s.Responder(w, 502, telas.TelaLogin(telas.Ctx{Erro: "Não consegui falar com o provedor de login da empresa: " + err.Error() + ". Use usuário e senha, ou avise o administrador."}, false))
}

func (s *Servidor) r1RetornoSso(w http.ResponseWriter, req *http.Request, cfg *r1Sso, ip string) {
	d := s.D
	q := req.URL.Query()
	seguro := ""
	if s.HTTPS {
		seguro = "; Secure"
	}
	limpar := s.r1CookieSso() + "=; Max-Age=0; Path=/login/empresa" + seguro
	falhou := func(motivo, quem, mostrar string) {
		d.Auditar(cortarJS(quem, 80), "login_falhou", "conta da empresa: "+motivo, ip)
		s.Responder(w, 401, telas.TelaLogin(telas.Ctx{Erro: mostrar}, false), [2]string{"set-cookie", limpar})
	}
	const padrao = "Não deu para entrar com a conta da empresa."
	state := q.Get("state")
	doCookie := cookieDe(req, s.r1CookieSso(), r1ReStateSso)
	r1SsoPend.Lock()
	pend, tem := r1SsoPend.m[state]
	delete(r1SsoPend.m, state)
	r1SsoPend.Unlock()
	if s.tent.Bloqueado(ip) {
		s.Responder(w, 429, telas.TelaLogin(telas.Ctx{Erro: "Muitas tentativas. Espere 15 minutos."}, false))
		return
	}
	if !tem || time.Now().After(pend.expira) || doCookie != state {
		s.tent.Errou(ip)
		falhou("retorno sem login começado neste navegador (state)", "sso", "O login pela conta da empresa expirou ou começou em outra aba. Tente de novo.")
		return
	}
	if e := q.Get("error"); e != "" {
		desc := q.Get("error_description")
		if desc == "" {
			desc = e
		}
		falhou("o provedor recusou: "+umaLinha(desc, 200), "sso", "O login pela conta da empresa foi cancelado ou recusado pelo provedor.")
		return
	}
	c, err := func() (map[string]any, error) {
		conf, _, err := r1OidcDe(cfg.Emissor, false)
		if err != nil {
			return nil, err
		}
		d.Mu.RLock()
		segredo, _ := d.Cofre.Decifrar(cfg.Segredo)
		d.Mu.RUnlock()
		corpo := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {cfg.Retorno}, "client_id": {cfg.ClientID}, "client_secret": {segredo}, "code_verifier": {pend.verificador}}
		pr, _ := http.NewRequest("POST", conf.TokenEndpoint, strings.NewReader(corpo.Encode()))
		pr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		pr.Header.Set("Accept", "application/json")
		r, err := r1ClienteSso.Do(pr)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		var j struct {
			IDToken          string `json:"id_token"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		json.NewDecoder(r.Body).Decode(&j)
		if r.StatusCode < 200 || r.StatusCode > 299 {
			m := j.ErrorDescription
			if m == "" {
				m = j.Error
			}
			if m == "" {
				m = "HTTP " + strconv.Itoa(r.StatusCode)
			}
			return nil, errors.New("o provedor não trocou o código (" + umaLinha(m, 200) + ")")
		}
		return r1ConferirIdToken(j.IDToken, cfg, pend.nonce)
	}()
	if err != nil {
		s.tent.Errou(ip)
		falhou(err.Error(), "sso", padrao)
		return
	}
	email := ""
	for _, k := range []string{"email", "preferred_username", "upn"} {
		if email = r1OuVazio(c[k]); email != "" {
			break
		}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	if !r1ReEmail.MatchString(email) {
		falhou("o provedor não informou o e-mail", "sso", padrao)
		return
	}
	if v, _ := c["email_verified"].(bool); cfg.Provedor == "google" && !v {
		falhou(email+": e-mail não verificado no Google", email, padrao)
		return
	}
	dominio := email[strings.LastIndex(email, "@")+1:]
	if len(cfg.Dominios) > 0 {
		ok := false
		for _, x := range cfg.Dominios {
			ok = ok || x == dominio
		}
		if !ok {
			falhou(email+": domínio fora da lista permitida", email, "A conta "+email+" não é de um domínio liberado para entrar na Sonda.")
			return
		}
	}
	d.Mu.Lock()
	var u *banco.Usuario
	for _, x := range d.Usuarios {
		if x.Email == email {
			u = x
			break
		}
	}
	criado := ""
	if u == nil && cfg.Criar && len(cfg.Dominios) > 0 {
		local := email[:strings.LastIndex(email, "@")]
		login := cortarJS(r1ReLoginSso.ReplaceAllString(strings.ToLower(local), ""), 36)
		if login == "" {
			login = "usuario"
		}
		if len(login) < 3 {
			login += "_sso"
		}
		base := login
		existe := func(l string) bool {
			for _, x := range d.Usuarios {
				if x.Login == l {
					return true
				}
			}
			return false
		}
		for i := 2; existe(login); i++ {
			login = base + strconv.Itoa(i)
		}
		nome := umaLinha(r1OuVazio(c["name"]), 80)
		if nome == "" {
			nome = email
		}
		h := banco.HashSenha(r1Aleatorio64(24))
		commit := telas.Versao.Commit
		u = &banco.Usuario{ID: banco.NovoID(), Nome: nome, Login: login, Email: email, Papel: "analista", Ativo: true, NotasVistas: &commit, CriadoEm: banco.AgoraISO(), Sal: h.Sal, Hash: h.Hash,
			Resto: banco.Resto{"sso": json.RawMessage("true")}}
		d.Usuarios = append(d.Usuarios, u)
		criado = login
	}
	d.Mu.Unlock()
	if criado != "" {
		d.SalvarUsuarios()
		d.Auditar(criado, "usuario_criado", criado+" (analista), criado no primeiro login pela conta da empresa ("+email+")", ip)
	}
	if u == nil {
		falhou(email+": não é e-mail de nenhum usuário da Sonda", email, "A conta "+email+" não tem acesso à Sonda. Peça a um administrador para cadastrar esse e-mail no seu usuário.")
		return
	}
	d.Mu.RLock()
	ativo, trocar, duas := u.Ativo, u.TrocarSenha, u.DuasEtapas != nil && u.DuasEtapas.Ativo
	d.Mu.RUnlock()
	if !ativo {
		falhou(email+": conta desativada", u.Login, "Sua conta na Sonda está desativada.")
		return
	}
	// Ainda com a senha provisória: quem entra pela conta da empresa não precisa dela. Ela deixa de valer
	// (não fica uma senha esquecida circulando); se a pessoa quiser senha, o administrador redefine.
	if trocar {
		h := banco.HashSenha(r1Aleatorio64(24))
		d.Mu.Lock()
		u.Sal, u.Hash, u.TrocarSenha, u.SenhaProvisoriaEm = h.Sal, h.Hash, false, ""
		if u.Resto == nil {
			u.Resto = banco.Resto{}
		}
		u.Resto["sso"] = json.RawMessage("true")
		d.Mu.Unlock()
		d.SalvarUsuarios()
	}
	if duas { // a verificação em duas etapas da Sonda continua valendo
		t := s.etapas.nova(u.ID)
		s.Responder(w, 200, telas.TelaCodigo(telas.Ctx{}), [2]string{"set-cookie", limpar}, [2]string{"set-cookie", s.cookieEtapa() + "=" + t + s.atributosCookie("/login", 300, "Lax")})
		return
	}
	s.entrou(w, u, ip, u.Login, limpar, "pela conta da empresa ("+email+")", true)
}
