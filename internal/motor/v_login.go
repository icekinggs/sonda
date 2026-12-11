package motor

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// Nomes de cabeçalho e tipos do próprio HTTP (protocolo, não conhecimento de falha).
const (
	vCabCookie    = "cookie"
	vCabSetCookie = "set-cookie"
	vCabOrigem    = "origin"
	vCabReferer   = "referer"
	vCabLocal     = "location"
	vCabTipo      = "content-type"
	vCabAceitar   = "accept"
	vCabHost      = "host"
	vTipoJson     = "application/json"
	vMetodoGet    = "GET"
	vMetodoPost   = "POST"
)

// ---------- Requisições com o pote de cookies ----------

// guardar: os cookies que o servidor mandou vão para o pote (cookie apagado sai).
func (v *varredura) guardar(r *Resposta, jar *vPote) *Resposta {
	if r == nil {
		return r
	}
	for _, ck := range r.Cabecalhos.Values(vCabSetCookie) {
		partes := strings.Split(ck, ";")
		par := partes[0]
		i := strings.IndexByte(par, '=')
		if i < 0 {
			continue
		}
		nome, valor := m2Trim(par[:i]), m2Trim(par[i+1:])
		if nome == "" {
			continue
		}
		if valor == "" || v.m.Expressoes.CookieApagado.MatchString(strings.Join(partes[1:], ";")) {
			jar.Tirar(nome)
		} else {
			jar.Por(nome, valor)
		}
	}
	return r
}

// cabecalhosCom: os cabeçalhos fixos da varredura, o cookie do pote e os do pedido (estes por cima).
func (v *varredura) cabecalhosCom(extra map[string]string, jar *vPote) map[string]string {
	h := map[string]string{}
	pôr := func(k, x string) {
		for j := range h {
			if strings.EqualFold(j, k) {
				delete(h, j)
			}
		}
		h[k] = x
	}
	for _, k := range vChavesOrdenadas(v.outros) {
		pôr(k, v.outros[k])
	}
	var cookies []string
	if v.cookieFixo != "" {
		cookies = append(cookies, v.cookieFixo)
	}
	if jar != nil {
		for _, p := range jar.Lista() {
			cookies = append(cookies, p[0]+"="+p[1])
		}
	}
	if len(cookies) > 0 {
		pôr(vCabCookie, strings.Join(cookies, "; "))
	}
	for _, k := range vChavesOrdenadas(extra) {
		pôr(k, extra[k])
	}
	return h
}

func vChavesOrdenadas(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pedir: uma requisição pelo limitador (sem cookies nem cabeçalhos da varredura).
func (v *varredura) pedir(endereco string, op OpcoesPedido) *Resposta {
	op.Inseguro = v.op.Inseguro
	return ComLimite(v.lim, func() *Resposta {
		inicio := time.Now()
		r := Pedir(v.ctx, endereco, op)
		if v.op.AoPedir != nil && v.ctx.Err() == nil {
			status := 0
			if r != nil {
				status = r.Status
			}
			metodo := op.Metodo
			if metodo == "" {
				metodo = "GET"
			}
			v.op.AoPedir(metodo, endereco, status, time.Since(inicio))
		}
		return r
	})
}

// cru: requisição com os cookies do pote (sem seguir redirecionamento).
func (v *varredura) cru(endereco string, op OpcoesPedido, jar *vPote) *Resposta {
	op.Cabecalhos = v.cabecalhosCom(op.Cabecalhos, jar)
	return v.guardar(v.pedir(endereco, op), jar)
}

// seguir: segue redirecionamentos dentro do mesmo site (o login costuma ser POST → 302 → página inicial).
func (v *varredura) seguir(endereco string, op OpcoesPedido, jar *vPote) *Resposta {
	var r *Resposta
	for i := 0; i < v.m.Limites.Redirecionamentos; i++ {
		r = v.cru(endereco, op, jar)
		if r == nil || r.Status < 300 || r.Status >= 400 {
			return r
		}
		loc := r.Cabecalho(vCabLocal)
		if loc == "" {
			return r
		}
		prox := vURL(loc, endereco)
		if prox == nil || m3Origem(prox) != v.origem {
			return r
		}
		endereco, op = prox.String(), OpcoesPedido{}
	}
	return r
}

// caiu: a sessão caiu (redirecionou para o login ou respondeu 401).
func (v *varredura) caiu(r *Resposta) bool {
	if r.Status == 401 {
		return true
	}
	if r.Status < 300 || r.Status >= 400 {
		return false
	}
	loc := r.Cabecalho(vCabLocal)
	if loc == "" {
		return false
	}
	u, l := vURL(loc, r.URL), vURL(v.login.URL, "")
	return u != nil && l != nil && vCaminho(u) == vCaminho(l)
}

// req: requisição da varredura. Se a sessão cair no meio, entra de novo e repete.
func (v *varredura) req(endereco string, op OpcoesPedido) *Resposta {
	r := v.cru(endereco, op, v.pote)
	if r == nil || v.login == nil {
		return r
	}
	v.mu.Lock()
	refazer := v.sessao != nil && v.sessao.Ok && v.relogins < v.m.Limites.Relogins && v.caiu(r)
	if refazer {
		v.relogins++
	}
	v.mu.Unlock()
	if refazer {
		s := v.entrar(v.login, v.pote, true)
		v.mu.Lock()
		v.sessao = &s
		v.mu.Unlock()
		if s.Ok {
			r = v.cru(endereco, op, v.pote)
		}
	}
	return r
}

// enviarFormulario: envia os dados como o navegador (GET na consulta; senão POST com origem e página de onde veio).
func (v *varredura) enviarFormulario(f Formulario, dados Campos, pagina string, jar *vPote) *Resposta {
	if f.Metodo == vMetodoGet {
		return v.seguir(vComConsulta(f.Acao, dados), OpcoesPedido{}, jar)
	}
	corpo := vFormulario(dados)
	return v.seguir(f.Acao, OpcoesPedido{Metodo: vMetodoPost, Corpo: &corpo, Cabecalhos: map[string]string{vCabOrigem: v.origem, vCabReferer: pagina}}, jar)
}

// ---------- Login ----------

// codigoTotp: o código de 6 dígitos do app autenticador (RFC 6238) num passo; o segredo pode vir com espaços.
func codigoTotp(segredo string, passo int64) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(segredo) {
		if 'A' <= c && c <= 'Z' || '2' <= c && c <= '7' {
			b.WriteRune(c)
		}
	}
	return banco.CodigoEm(b.String(), passo)
}

// proximoCodigo: nunca usa o mesmo código duas vezes (muitos sistemas recusam): espera o próximo.
func (v *varredura) proximoCodigo(ctx context.Context) (string, error) {
	lim := v.m.Limites
	passoMs := int64(max(lim.TotpPassoMs, 1))
	v.mu.Lock()
	usado := v.passoUsado
	v.mu.Unlock()
	p := time.Now().UnixMilli() / passoMs
	if p <= usado {
		espera := time.Duration((usado+1)*passoMs-time.Now().UnixMilli()+int64(lim.TotpFolgaMs)) * time.Millisecond
		t := time.NewTimer(espera)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return "", ctx.Err()
		}
		p = time.Now().UnixMilli() / passoMs
	}
	v.mu.Lock()
	v.passoUsado = p
	v.mu.Unlock()
	return codigoTotp(v.login.Totp, p), nil
}

// entrar: faz o login pelo formulário (ou pelo navegador) e deixa a sessão no pote. principal: é o usuário de
// teste (só ele tem o segredo do código de verificação).
func (v *varredura) entrar(cred *Credencial, jar *vPote, principal bool) Sessao {
	v.loginMu.Lock()
	defer v.loginMu.Unlock()
	m := v.m
	ex := &m.Expressoes
	comTotp := principal && v.login.Totp != ""
	pelaNavegador := func() Sessao {
		var codigo func(context.Context) (string, error)
		if comTotp {
			codigo = v.proximoCodigo
		}
		caminho := ""
		if u := vURL(cred.URL, ""); u != nil {
			caminho = vCaminho(u)
		}
		r, err := LoginNavegador(v.ctx, OpcoesLoginNavegador{URL: cred.URL, Usuario: cred.Usuario, Senha: cred.Senha, Codigo: codigo, Origem: v.origem, CaminhoLogin: caminho, Inseguro: v.op.Inseguro})
		if err != nil {
			return Sessao{Detalhe: m.Msg("cancelada")}
		}
		if r.Ok {
			for _, c := range r.Cookies {
				jar.Por(c[0], c[1])
			}
		}
		return Sessao{Ok: r.Ok, Detalhe: r.Detalhe}
	}
	if v.login.Navegador {
		return pelaNavegador()
	}
	// Tela de login montada por JavaScript (React, Vue, Angular): sem formulário comum para enviar. Se há navegador
	// na máquina, entra por ele, como se a opção estivesse marcada no cadastro.
	semFormularioComum := func(detalhe string) Sessao {
		if AcharNavegador() != "" {
			return pelaNavegador()
		}
		return Sessao{Detalhe: detalhe}
	}
	pg := v.seguir(cred.URL, OpcoesPedido{}, jar)
	if pg == nil {
		return Sessao{Detalhe: m.Msg("loginSemResposta")}
	}
	var f *Formulario
	for _, x := range Formularios(pg.Corpo, pg.URL) {
		if x.TemSenha {
			f = &x
			break
		}
	}
	if f == nil {
		return semFormularioComum(m.Msg("loginSemFormulario", "url", pg.URL))
	}
	if f.Usuario == "" || f.Senha == "" {
		return semFormularioComum(m.Msg("loginSemUsuario"))
	}
	antes := jar.Copia()
	r := v.enviarFormulario(*f, vJuntar(f.Campos, Campo{f.Usuario, cred.Usuario}, Campo{f.Senha, cred.Senha}), pg.URL, jar)
	if r == nil {
		return Sessao{Detalhe: m.Msg("loginEnvioSemResposta")}
	}
	// Segunda etapa: a tela pede o código do app autenticador.
	fs := Formularios(r.Corpo, r.URL)
	var fc *Formulario
	if !vAlgumComSenha(fs) {
		for _, x := range fs {
			if x.Codigo != "" {
				fc = &x
				break
			}
		}
	}
	comCodigo := false
	if fc != nil && (comTotp || ex.PedeCodigo.MatchString(r.Corpo)) {
		if !comTotp {
			return Sessao{Detalhe: m.Msg("loginPedeCodigo")}
		}
		cod, err := v.proximoCodigo(v.ctx)
		if err != nil {
			return Sessao{Detalhe: m.Msg("cancelada")}
		}
		r = v.enviarFormulario(*fc, vJuntar(fc.Campos, Campo{fc.Codigo, cod}), r.URL, jar)
		if r == nil {
			return Sessao{Detalhe: m.Msg("loginCodigoSemResposta")}
		}
		recusado := false
		for _, x := range Formularios(r.Corpo, r.URL) {
			recusado = recusado || (x.Codigo != "" && !x.TemSenha)
		}
		if recusado && ex.PedeCodigo.MatchString(r.Corpo) {
			return Sessao{Detalhe: m.Msg("loginCodigoRecusado")}
		}
		comCodigo = true
	}
	if vAlgumComSenha(Formularios(r.Corpo, r.URL)) {
		return Sessao{Detalhe: m.Msg("loginRecusado")}
	}
	extra := ""
	if comCodigo {
		extra = m.Msg("loginComCodigo")
	}
	ok := Sessao{Ok: true, Detalhe: m.Msg("loginEntrou", "usuario", cred.Usuario, "campoUsuario", f.Usuario, "campoSenha", f.Senha, "comCodigo", extra)}
	// Session fixation: algum cookie de sessão de antes do login continuou igual depois de entrar.
	for _, p := range jar.Lista() {
		if a, tinha := antes[p[0]]; tinha && a == p[1] && ex.Sessao.MatchString(p[0]) && !ex.CookieCSRF.MatchString(p[0]) {
			v.add("sessao_fixa", v.login.URL, m.Msg("sessaoFixa", "cookie", p[0]), nil, nil)
			break
		}
	}
	if r.Status < 400 {
		return ok
	}
	// Entrou (o servidor criou/trocou cookie de sessão), mas a página seguinte quebrou: segue logado e avisa.
	for _, p := range jar.Lista() {
		if a, tinha := antes[p[0]]; !tinha || a != p[1] {
			caminho := r.URL
			if u := vURL(r.URL, ""); u != nil {
				caminho = vCaminho(u)
			}
			ok.Detalhe = m.Msg("loginPaginaQuebrou", "detalhe", ok.Detalhe, "caminho", caminho, "status", strconv.Itoa(r.Status))
			return ok
		}
	}
	pista := ""
	if t := ex.TituloPagina.FindStringSubmatch(r.Corpo); t != nil {
		pista = t[1]
	} else {
		pista = ex.SemMarcacao.ReplaceAllString(r.Corpo, " ")
	}
	pista = vFatia16(m2Trim(ex.Espacos.ReplaceAllString(pista, " ")), 0, m.Limites.PistaLogin)
	if pista != "" {
		pista = m.Msg("loginPista", "pista", pista)
	}
	return Sessao{Detalhe: m.Msg("loginSemSessao", "status", strconv.Itoa(r.Status), "pista", pista)}
}

func vAlgumComSenha(fs []Formulario) bool {
	for _, x := range fs {
		if x.TemSenha {
			return true
		}
	}
	return false
}

// forcaBruta: o login trava depois de várias senhas erradas? Usa um usuário que não existe, então nunca bloqueia
// uma conta de verdade. Depois compara a resposta com a do usuário de teste com senha errada (enumeração).
func (v *varredura) forcaBruta() {
	m := v.m
	lim := m.Limites
	pg := v.seguir(v.login.URL, OpcoesPedido{}, v.pote)
	f := vComSenha(pg)
	if f == nil || f.Usuario == "" {
		return
	}
	usuarioFalso := regras.Preencher(m.Payloads.UsuarioFalso, "marca", v.marca)
	bloqueou := false
	var ultimo, primeiro *Resposta
	for i := 0; i < lim.TentativasLogin && !bloqueou; i++ {
		senha := regras.Preencher(m.Payloads.SenhaErrada, "n", strconv.Itoa(i))
		t := time.Now()
		r := v.enviarFormulario(*f, vJuntar(f.Campos, Campo{f.Usuario, usuarioFalso}, Campo{f.Senha, senha}), pg.URL, v.pote)
		if r == nil {
			return
		}
		ultimo = r
		if primeiro == nil {
			primeiro = r
		}
		if r.Status == 429 || time.Since(t) > time.Duration(lim.LoginLentoMs)*time.Millisecond || m.Expressoes.BloqueioLogin.MatchString(r.Corpo) {
			bloqueou = true
		}
	}
	if !bloqueou && vAlgumComSenha(Formularios(ultimo.Corpo, ultimo.URL)) {
		v.add("forca_bruta", v.login.URL, m.Msg("forcaBruta", "n", strconv.Itoa(lim.TentativasLogin)), nil, nil)
	}
	// O usuário de teste com uma senha errada (uma tentativa só): a mensagem muda em relação ao que não existe?
	if !bloqueou && primeiro != nil && vAlgumComSenha(Formularios(primeiro.Corpo, primeiro.URL)) {
		pg2 := v.seguir(v.login.URL, OpcoesPedido{}, v.pote)
		f2 := vComSenha(pg2)
		if f2 == nil || f2.Usuario == "" {
			return
		}
		senha := regras.Preencher(m.Payloads.SenhaErrada, "n", v.marca)
		r := v.enviarFormulario(*f2, vJuntar(f2.Campos, Campo{f2.Usuario, v.login.Usuario}, Campo{f2.Senha, senha}), pg2.URL, v.pote)
		if r != nil && vAlgumComSenha(Formularios(r.Corpo, r.URL)) {
			if dif := RespostasDiferentes(primeiro, r, usuarioFalso, v.login.Usuario); dif != nil {
				v.add("enumeracao_login", v.login.URL, m.Msg("enumeracaoLogin", "a", dif.A, "b", dif.B), nil, nil)
			}
		}
	}
}

// vComSenha: o primeiro formulário com campo de senha da página (nil se não há).
func vComSenha(pg *Resposta) *Formulario {
	if pg == nil {
		return nil
	}
	for _, x := range Formularios(pg.Corpo, pg.URL) {
		if x.TemSenha {
			return &x
		}
	}
	return nil
}
