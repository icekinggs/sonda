package servidor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Usuários e login pela conta da empresa ----------

func init() { registrar(rotaContaEmpresa, rotaUsuarios, rotaAcaoUsuario) }

// r2SSO: o bloco "sso" das preferências, como a versão em JavaScript grava.
type r2SSO struct {
	Ativo    bool     `json:"ativo"`
	Provedor string   `json:"provedor"`
	Emissor  string   `json:"emissor"`
	ClientID string   `json:"clientId"`
	Segredo  string   `json:"segredo,omitempty"` // cifrado
	Dominios []string `json:"dominios"`
	Criar    bool     `json:"criar"`
	Retorno  string   `json:"retorno,omitempty"`
}

// r2LerSSO: quem chama segura s.D.Mu (leitura ou escrita).
func r2LerSSO(d *banco.Dados) r2SSO {
	var x r2SSO
	if b, ok := d.Preferencias.Resto["sso"]; ok {
		json.Unmarshal(b, &x)
	}
	return x
}

var (
	r2ReTenantID   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	r2ReTenantNome = regexp.MustCompile(`(?i)^[a-z0-9-]+\.onmicrosoft\.com$|^[a-z0-9.-]+\.[a-z]{2,}$`)
	r2ReBarraFim   = regexp.MustCompile(`/$`)
	r2ReUsuarioAc  = regexp.MustCompile(`^/usuarios/([0-9a-f-]{36})/(papel|senha|ativo|duasetapas|email)$`)
)

func rotaContaEmpresa(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/usuarios/conta-empresa" {
		return false
	}
	retorno := s.r2BaseDe(p.Req) + "/login/empresa/retorno"
	s.D.Mu.RLock()
	ant := r2LerSSO(s.D)
	s.D.Mu.RUnlock()
	tela := func(c telas.Ctx, status int) {
		r := retorno
		if ant.Ativo && ant.Retorno != "" {
			r = ant.Retorno
		}
		s.D.Mu.RLock()
		html := telas.TelaContaEmpresa(c, telas.LerSSO(), r)
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	f := p.F
	if f == nil {
		tela(p.C, 200)
		return true
	}
	form := map[string]string{}
	for _, k := range []string{"ativo", "provedor", "tenant", "emissor", "clientId", "dominios", "criar"} {
		form[k] = umaLinha(f.Get(k), 300)
	}
	erro := func(m string) {
		c := p.C
		c.Erro, c.Form = m, form
		tela(c, 400)
	}
	provedor := form["provedor"]
	if provedor != "microsoft" && provedor != "google" && provedor != "oidc" {
		provedor = "microsoft"
	}
	dominios := []string{}
	for _, d := range r2ReSepEmails.Split(strings.ToLower(form["dominios"]), -1) {
		d = strings.TrimPrefix(d, "@")
		if d != "" && !slices.Contains(dominios, d) {
			dominios = append(dominios, d)
		}
	}
	if slices.ContainsFunc(dominios, func(d string) bool { return !r2DominioOK(d) }) {
		erro("Domínio de e-mail inválido. Use algo como empresa.com.br.")
		return true
	}
	if form["criar"] == "1" && len(dominios) == 0 {
		erro("Para criar usuários sozinho, informe os domínios de e-mail permitidos.")
		return true
	}
	emissor := ""
	emissores := regras.ServicosExternos().EmissoresLogin
	switch provedor {
	case "microsoft":
		t := form["tenant"]
		aberto := slices.ContainsFunc(regras.RegrasCadastro().TenantsMicrosoftAbertos.Nomes, func(n string) bool { return strings.EqualFold(n, t) })
		if (!r2ReTenantID.MatchString(t) && !r2ReTenantNome.MatchString(t)) || aberto {
			erro(`Informe o ID do locatário (tenant) da Microsoft, como 00000000-0000-0000-0000-000000000000. "common" não serve: deixaria entrar qualquer conta Microsoft.`)
			return true
		}
		emissor = strings.ReplaceAll(emissores["microsoft"], "{tenant}", strings.ToLower(t))
	case "google":
		emissor = emissores["google"]
	default:
		u, err := url.Parse(form["emissor"])
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(os.Getenv("SONDA_SSO_HTTP") == "1" && u.Scheme == "http")) {
			erro("O emissor precisa ser um endereço https://.")
			return true
		}
		emissor = r2ReBarraFim.ReplaceAllString(form["emissor"], "")
	}
	segredo := f.Get("segredo")
	mesmoApp := ant.Emissor == emissor && ant.ClientID == form["clientId"]
	ativo := form["ativo"] == "1"
	if ativo {
		if form["clientId"] == "" {
			erro("Informe o Client ID do aplicativo registrado no provedor.")
			return true
		}
		if segredo == "" && !(mesmoApp && ant.Segredo != "") {
			erro("Informe o client secret.")
			return true
		}
		if err := r2ConferirOIDC(p.Req.Context(), emissor); err != nil {
			erro("Não consegui ler a configuração do provedor em " + emissor + ": " + err.Error() + ".")
			return true
		}
	}
	nova := r2SSO{Ativo: ativo, Provedor: provedor, Emissor: emissor, ClientID: form["clientId"], Dominios: dominios, Criar: form["criar"] == "1", Retorno: retorno}
	if segredo != "" {
		nova.Segredo = s.D.Cofre.Cifrar(segredo)
	} else if mesmoApp {
		nova.Segredo = ant.Segredo
	}
	b, _ := json.Marshal(nova)
	s.D.Mu.Lock()
	if s.D.Preferencias.Resto == nil {
		s.D.Preferencias.Resto = banco.Resto{}
	}
	s.D.Preferencias.Resto["sso"] = b
	s.D.Mu.Unlock()
	s.D.SalvarPreferencias()
	detalhe := "desligado: "
	if ativo {
		detalhe = "ligado: "
	}
	detalhe += emissor
	if len(dominios) > 0 {
		detalhe += " (" + strings.Join(dominios, ", ") + ")"
	}
	if nova.Criar {
		detalhe += ", cria analistas"
	}
	s.D.Auditar(p.U.Login, "sso_configurado", detalhe, p.IP)
	c := p.C
	c.Aviso = "Login pela conta da empresa desligado."
	if ativo {
		c.Aviso = "Configuração conferida e salva."
	}
	tela(c, 200)
	return true
}

// r2ConferirOIDC lê a configuração publicada pelo provedor (e as chaves), como o oidc(emissor, true) do JavaScript.
func r2ConferirOIDC(ctx context.Context, emissor string) error {
	cliente := &http.Client{Timeout: 15 * time.Second}
	ler := func(endereco string, destino any) (int, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", endereco, nil)
		if err != nil {
			return 0, errors.New("fetch failed")
		}
		r, err := cliente.Do(req)
		if err != nil {
			return 0, errors.New("fetch failed")
		}
		defer r.Body.Close()
		corpo, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			return r.StatusCode, errors.New("fetch failed")
		}
		if r.StatusCode < 200 || r.StatusCode > 299 {
			return r.StatusCode, nil
		}
		if err := json.Unmarshal(corpo, destino); err != nil {
			return r.StatusCode, fmt.Errorf("a resposta não é JSON válido")
		}
		return r.StatusCode, nil
	}
	var conf struct {
		Issuer        any    `json:"issuer"`
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		JwksURI       string `json:"jwks_uri"`
	}
	status, err := ler(strings.TrimSuffix(emissor, "/")+"/.well-known/openid-configuration", &conf)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		return fmt.Errorf("o provedor respondeu HTTP %d na configuração (%s)", status, emissor)
	}
	if iss, _ := conf.Issuer.(string); iss != emissor {
		return fmt.Errorf("o provedor diz que o emissor é %s, e não %s", r2TextoJS(conf.Issuer), emissor)
	}
	var chaves struct {
		Keys json.RawMessage `json:"keys"`
	}
	if _, err := ler(conf.JwksURI, &chaves); err != nil {
		return err
	}
	if conf.Authorization == "" || conf.Token == "" {
		return errors.New("a configuração do provedor está incompleta")
	}
	return nil
}

// r2TextoJS: o valor como o JavaScript põe num texto (undefined quando falta).
func r2TextoJS(v any) string {
	switch x := v.(type) {
	case nil:
		return "undefined"
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	}
	return "[object Object]"
}

// rotaUsuarios: a lista e o cadastro de usuários.
func rotaUsuarios(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/usuarios" {
		return false
	}
	tela := func(c telas.Ctx, status int, senha *telas.SenhaProvisoria) {
		s.D.Mu.RLock()
		html := telas.TelaUsuarios(&c, s.D.Usuarios, senha)
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	f := p.F
	if f == nil {
		tela(p.C, 200, nil)
		return true
	}
	login := strings.ToLower(strings.TrimSpace(f.Get("login")))
	nome := cortarJS(strings.TrimSpace(f.Get("nome")), 80)
	papel := "analista"
	if f.Get("papel") == "admin" {
		papel = "admin"
	}
	email := strings.ToLower(strings.TrimSpace(f.Get("email")))
	erro := func(m string) {
		c := p.C
		c.Erro, c.Nome, c.Login, c.Papel, c.Email = m, nome, f.Get("login"), papel, email
		tela(c, 400, nil)
	}
	if nome == "" || !LoginOK.MatchString(login) {
		erro("Preencha nome e um usuário com 3 a 40 letras, números, ponto, hífen ou sublinhado.")
		return true
	}
	s.D.Mu.RLock()
	loginUsado := slices.ContainsFunc(s.D.Usuarios, func(u *banco.Usuario) bool { return u.Login == login })
	emailUsado := email != "" && slices.ContainsFunc(s.D.Usuarios, func(u *banco.Usuario) bool { return u.Email == email })
	s.D.Mu.RUnlock()
	if loginUsado {
		erro("Já existe um usuário com esse login.")
		return true
	}
	if email != "" && (!r2ReEmailSimples.MatchString(email) || tamanhoJS(email) > 200) {
		erro("E-mail inválido.")
		return true
	}
	if emailUsado {
		erro("Já existe um usuário com esse e-mail.")
		return true
	}
	senha := r2SenhaProvisoria()
	h := banco.HashSenha(senha)
	commit := telas.Versao.Commit
	s.D.Mu.Lock()
	s.D.Usuarios = append(s.D.Usuarios, &banco.Usuario{ID: banco.NovoID(), Nome: nome, Login: login, Email: email, Papel: papel, Ativo: true, TrocarSenha: true, NotasVistas: &commit, CriadoEm: banco.AgoraISO(), Sal: h.Sal, Hash: h.Hash})
	s.D.Mu.Unlock()
	s.D.SalvarUsuarios()
	s.D.Auditar(p.U.Login, "usuario_criado", login+" ("+papel+")", p.IP)
	tela(p.C, 200, &telas.SenhaProvisoria{Login: login, Senha: senha})
	return true
}

// rotaAcaoUsuario: papel, senha provisória, ativar/desativar, desligar duas etapas e e-mail de um usuário.
func rotaAcaoUsuario(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	m := r2ReUsuarioAc.FindStringSubmatch(p.Caminho)
	if m == nil || p.F == nil {
		return false
	}
	acao := m[2]
	alvo := s.D.Usuario(m[1])
	if alvo == nil || (alvo.ID == p.U.ID && acao != "email") {
		s.Ir(w, "/usuarios")
		return true
	}
	tela := func(c telas.Ctx, status int, senha *telas.SenhaProvisoria) {
		s.D.Mu.RLock()
		html := telas.TelaUsuarios(&c, s.D.Usuarios, senha)
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	erro := func(m string) {
		c := p.C
		c.Erro = m
		tela(c, 400, nil)
	}
	s.D.Mu.RLock()
	outrosAdmins := 0
	for _, u := range s.D.Usuarios {
		if u.Papel == "admin" && u.Ativo && u.ID != alvo.ID {
			outrosAdmins++
		}
	}
	s.D.Mu.RUnlock()
	switch acao {
	case "senha":
		senha := r2SenhaProvisoria()
		h := banco.HashSenha(senha)
		s.D.Mu.Lock()
		alvo.Sal, alvo.Hash, alvo.TrocarSenha, alvo.SenhaProvisoriaEm = h.Sal, h.Hash, true, banco.AgoraISO()
		login := alvo.Login
		s.D.Mu.Unlock()
		s.sessoes.ApagarDoUsuario(alvo.ID, "")
		s.D.SalvarUsuarios()
		s.D.Auditar(p.U.Login, "senha_redefinida", login, p.IP)
		tela(p.C, 200, &telas.SenhaProvisoria{Login: login, Senha: senha})
		return true
	case "email":
		email := strings.ToLower(strings.TrimSpace(p.F.Get("email")))
		if email != "" && (!r2ReEmailSimples.MatchString(email) || tamanhoJS(email) > 200) {
			erro("E-mail inválido.")
			return true
		}
		s.D.Mu.RLock()
		usado := email != "" && slices.ContainsFunc(s.D.Usuarios, func(u *banco.Usuario) bool { return u.Email == email && u.ID != alvo.ID })
		s.D.Mu.RUnlock()
		if usado {
			erro("Já existe um usuário com esse e-mail.")
			return true
		}
		s.D.Mu.Lock()
		alvo.Email = email
		login := alvo.Login
		s.D.Mu.Unlock()
		s.D.SalvarUsuarios()
		texto := email
		if texto == "" {
			texto = "apagado"
		}
		s.D.Auditar(p.U.Login, "usuario_alterado", login+": e-mail "+texto, p.IP)
		s.Ir(w, "/usuarios?ok=alterado")
		return true
	case "duasetapas":
		s.D.Mu.Lock()
		alvo.DuasEtapas = nil
		login := alvo.Login
		s.D.Mu.Unlock()
		s.sessoes.ApagarDoUsuario(alvo.ID, "")
		s.D.SalvarUsuarios()
		s.D.Auditar(p.U.Login, "duas_etapas_redefinida", login, p.IP)
		s.Ir(w, "/usuarios?ok=alterado")
		return true
	}
	s.D.Mu.Lock()
	if acao == "papel" {
		if alvo.Papel == "admin" && outrosAdmins == 0 {
			s.D.Mu.Unlock()
			erro("Precisa sobrar pelo menos um administrador ativo.")
			return true
		}
		if alvo.Papel == "admin" {
			alvo.Papel = "analista"
		} else {
			alvo.Papel = "admin"
		}
	} else { // ativo
		if alvo.Ativo && alvo.Papel == "admin" && outrosAdmins == 0 {
			s.D.Mu.Unlock()
			erro("Precisa sobrar pelo menos um administrador ativo.")
			return true
		}
		alvo.Ativo = !alvo.Ativo
	}
	detalhe := alvo.Login + ": "
	switch {
	case acao == "papel":
		detalhe += "papel " + alvo.Papel
	case alvo.Ativo:
		detalhe += "reativado"
	default:
		detalhe += "desativado"
	}
	s.D.Mu.Unlock()
	s.D.SalvarUsuarios()
	s.D.Auditar(p.U.Login, "usuario_alterado", detalhe, p.IP)
	s.Ir(w, "/usuarios?ok=alterado")
	return true
}
