package motor

import (
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------- HTTPS ----------

func (v *varredura) conferirHttps() {
	m := v.m
	if !v.quer("sem_https", "tls_invalido", "tls_cadeia_incompleta", "tls_expirando", "tls_antigo", "tls_cifra_fraca", "tls_sem_pfs", "tls_chave_fraca") {
		return // reteste de outra falha
	}
	if !v.https {
		v.add("sem_https", v.origem, "", nil, nil)
		return
	}
	host := v.inicio.Hostname()
	porta, _ := strconv.Atoi(v.inicio.Port())
	if porta == 0 {
		porta = 443
	}
	t := ConectarTls(v.ctx, host, porta)
	if t == nil {
		v.add("tls_invalido", v.origem, m.Msg("tlsSemConexao"), nil, nil)
	} else {
		switch {
		case t.Erro == CadeiaIncompleta:
			emissor := ""
			if t.Cert != nil {
				emissor = t.Cert.Issuer.CommonName
			}
			v.add("tls_cadeia_incompleta", v.origem, m.Msg("tlsCadeiaIncompleta", "emissor", emissor), nil, nil)
		case !t.Autorizado:
			v.add("tls_invalido", v.origem, t.Erro, nil, nil)
		}
		// O prazo vale mesmo com outro problema no certificado: vencer derruba o acesso de qualquer jeito.
		if t.Cert != nil && t.Erro != "CERT_HAS_EXPIRED" {
			if p := PrazoCertificado(t.Cert, time.Now()); p.Sev != "" {
				d := strconv.Itoa(p.Dias)
				quando, prazo := m.Msg("tlsDaquiA", "dias", d), m.Msg("tlsDias", "dias", d)
				switch {
				case p.Dias <= 0:
					quando, prazo = m.Msg("tlsHoje"), m.Msg("tlsMenosDeUmDia")
				case p.Dias == 1:
					quando, prazo = m.Msg("tlsAmanha"), m.Msg("tlsUmDia")
				}
				v.add("tls_expirando", v.origem, m.Msg("tlsVence", "vence", p.Vence, "quando", quando, "emissor", p.Emissor),
					v.infoCom("tls_expirando", p.Sev, m.Msg("tlsTitulo", "prazo", prazo)), nil)
			}
		}
		// Chave curta: RSA abaixo do mínimo já é considerada quebrável.
		if t.BitsRsa > 0 && t.BitsRsa < m.TLS.ChaveRSAMinima {
			v.add("tls_chave_fraca", v.origem, m.Msg("tlsChaveFraca", "bits", strconv.Itoa(t.BitsRsa)), nil, nil)
		}
	}
	if ok, _ := SondarTls(v.ctx, host, porta, "antigo"); ok {
		v.add("tls_antigo", v.origem, "", nil, nil)
	}
	// Cifras quebradas: o servidor não deveria aceitar nenhuma.
	if ok, cifra := SondarTls(v.ctx, host, porta, "cifraFraca"); ok {
		if cifra == "" {
			cifra = m.Msg("tlsCifraFraca")
		}
		v.add("tls_cifra_fraca", v.origem, m.Msg("tlsAceitou", "cifra", cifra), nil, nil)
	}
	// Sem sigilo de encaminhamento: só troca de chave RSA.
	if ok, cifra := SondarTls(v.ctx, host, porta, "semPfs"); ok {
		if cifra == "" {
			cifra = m.Msg("tlsTrocaRsa")
		}
		v.add("tls_sem_pfs", v.origem, m.Msg("tlsAceitou", "cifra", cifra), nil, nil)
	}
}

// ---------- Fila e pontos de teste ----------

// registrar: um formulário ou endereço com parâmetros vira ponto de teste.
func (v *varredura) registrar(metodo, endereco string, campos Campos) {
	if v.reteste() || (metodo != vMetodoGet && !v.op.TestarPost) {
		return
	}
	u := vURL(endereco, "")
	if u == nil {
		return
	}
	params := campos
	if metodo == vMetodoGet {
		params = vJuntar(vParametros(u.RawQuery), campos...)
	}
	if len(params) == 0 {
		return
	}
	sem := vSemConsulta(u)
	v.porPonto(metodo+sem+vNomesOrdenados(params.nomes()), &vPonto{Metodo: metodo, URL: sem, Params: append(Campos{}, params...)})
}

// registrarJson: chamada de API com corpo JSON: testa cada campo simples (texto, número, sim/não) do corpo.
func (v *varredura) registrarJson(metodo, endereco string, corpo *ObjetoJson) {
	if v.reteste() || (metodo != vMetodoGet && !v.op.TestarPost) || corpo == nil {
		return
	}
	var params Campos
	for _, k := range corpo.Chaves() {
		switch x := corpo.Pegar(k).(type) {
		case nil:
			params.Definir(k, "")
		case string, float64, bool:
			params.Definir(k, m2TextoJs(x))
		}
	}
	if len(params) == 0 {
		return
	}
	v.porPonto("json"+metodo+endereco+vNomesOrdenados(params.nomes()), &vPonto{Metodo: metodo, URL: endereco, Params: params, Corpo: corpo, JSON: true})
}

// porPonto: o Map.set do JavaScript (chave repetida troca o valor e fica no lugar).
func (v *varredura) porPonto(chave string, p *vPonto) {
	if i, ok := v.idxPontos[chave]; ok {
		v.pontos[i] = p
		return
	}
	v.idxPontos[chave] = len(v.pontos)
	v.pontos = append(v.pontos, p)
}

// forma: /produto?id=1 e /produto?id=2 são a mesma página para efeito de teste.
func vForma(u *url.URL) string {
	var nomes []string
	for _, p := range vParesConsulta(u.RawQuery) {
		nomes = append(nomes, p.Nome)
	}
	return vCaminho(u) + "?" + vNomesOrdenados(nomes)
}

func (v *varredura) enfileirar(href string) {
	u := vURL(href, "")
	if u == nil {
		return
	}
	u.Fragment, u.RawFragment = "", ""
	ex := &v.m.Expressoes
	if !v.dentro(u) || ex.Estatico.MatchString(vCaminho(u)) || ex.Perigoso.MatchString(vCaminho(u)+vBusca(u)) {
		return
	}
	if u.RawQuery != "" {
		v.registrar(vMetodoGet, u.String(), nil)
	}
	f := vForma(u)
	if v.formas.Tem(f) || len(v.fila) > v.m.Limites.Fila {
		return
	}
	v.formas.Por(f)
	v.fila = append(v.fila, u.String())
}

// prepararFila: a primeira página (no reteste, também os locais da falha) e o robots.txt e o sitemap.
func (v *varredura) prepararFila() error {
	if v.reteste() {
		visto := novoConjunto()
		for _, u := range append([]string{v.inicio.String()}, v.itensURL...) {
			if (u == v.inicio.String() || v.dentroTexto(u)) && visto.Por(u) {
				v.fila = append(v.fila, u)
			}
		}
		v.maxPaginas = len(v.fila)
	} else {
		v.fila = []string{v.inicio.String()}
	}
	v.formas.Por(vForma(v.inicio))
	if v.inicio.RawQuery != "" {
		v.registrar(vMetodoGet, v.inicio.String(), nil)
	}
	// robots.txt e sitemap.xml revelam páginas que não têm link em lugar nenhum.
	if err := v.fase(v.m.Msg("faseRobots")); err != nil {
		return err
	}
	if v.reteste() {
		return nil
	}
	caminhos := novoConjunto()
	for _, raiz := range []string{"/", v.prefixo} {
		for _, s := range v.m.Payloads.Sementes {
			caminhos.Por(raiz + s)
		}
	}
	for _, c := range caminhos.ordem {
		v.semear(c)
	}
	return nil
}

func (v *varredura) semear(caminho string) {
	ex := &v.m.Expressoes
	r := v.req(v.origem+caminho, OpcoesPedido{})
	if r == nil || r.Status != 200 || r.Corpo == "" {
		return
	}
	for _, m := range ex.RobotsCaminho.FindAllStringSubmatch(r.Corpo, -1) {
		if u, ok := ResolverURL(m[1], v.origem); ok {
			v.enfileirar(u)
		}
	}
	for _, m := range ex.SitemapLoc.FindAllStringSubmatch(r.Corpo, -1) {
		v.enfileirar(m[1])
	}
	for _, m := range ex.SitemapIndice.FindAllStringSubmatch(r.Corpo, -1) {
		s := v.req(m2Trim(m[1]), OpcoesPedido{})
		if s != nil && s.Corpo != "" {
			for _, l := range ex.SitemapLoc.FindAllStringSubmatch(s.Corpo, -1) {
				v.enfileirar(l[1])
			}
		}
	}
}

// lerFormularios: formulários de uma página (do HTML baixado ou do que o navegador montou).
func (v *varredura) lerFormularios(html, endereco string) {
	m := v.m
	ex := &m.Expressoes
	for _, x := range ex.Formulario.FindAllStringSubmatch(html, -1) {
		fs := Formularios("<form"+x[1]+">"+x[2]+"</form>", endereco)
		if len(fs) == 0 {
			continue
		}
		f := fs[0]
		acao := vURL(f.Acao, "")
		if f.TemSenha && ((acao != nil && acao.Scheme == "http") || strings.HasPrefix(endereco, "http:")) {
			v.add("senha_sem_https", endereco, m.Msg("senhaSemHttps", "acao", f.Acao), nil, nil)
		}
		if v.dentro(acao) && !ex.Perigoso.MatchString(f.Acao) && !(v.login != nil && f.TemSenha) {
			v.registrar(f.Metodo, f.Acao, f.Campos)
		}
		// CSRF: formulário que altera dados (POST), na área logada, sem campo de token anti-CSRF.
		if v.login != nil && f.Metodo == vMetodoPost && !f.TemSenha && v.dentro(acao) && !ex.TokenCSRF.MatchString(x[2]) && v.formasCsrf.Por(f.Acao) {
			v.add("sem_csrf", f.Acao, m.Msg("semCsrf"), nil, nil)
		}
	}
}

// ---------- Rastreamento ----------

func (v *varredura) rastrear() {
	m := v.m
	ex := &m.Expressoes
	for len(v.fila) > 0 && v.vistas.Tam() < v.maxPaginas {
		if v.ctx.Err() != nil {
			return
		}
		n := min(m.Limites.Lote, v.maxPaginas-v.vistas.Tam(), len(v.fila))
		lote := append([]string{}, v.fila[:n]...)
		v.fila = v.fila[n:]
		for _, u := range lote {
			v.vistas.Por(u)
		}
		v.fase(m.Msg("faseRastreando", "n", strconv.Itoa(v.vistas.Tam())))
		rs := make([]*Resposta, len(lote))
		paralelo(len(lote), func(i int) { rs[i] = v.req(lote[i], OpcoesPedido{}) })
		for _, r := range rs {
			if r == nil {
				continue
			}
			if u := vURL(r.URL, ""); u != nil {
				p := vCaminho(u)
				v.pastas.Por(p[:strings.LastIndex(p, "/")+1])
			}
			v.passivo(r)
			if r.Status >= 300 && r.Status < 400 {
				if loc := r.Cabecalho(vCabLocal); loc != "" && !v.reteste() {
					if u, ok := ResolverURL(loc, r.URL); ok {
						v.enfileirar(u)
					}
				}
				continue
			}
			if !r.EhHtml() {
				continue
			}
			if r.Status == 200 && v.login != nil && v.sessaoOk() && !v.reteste() && ex.Sair.MatchString(r.Corpo) && len(v.paginasLogadas) < m.Limites.PaginasLogadas {
				if _, ja := v.tamLogadas[r.URL]; !ja {
					v.paginasLogadas = append(v.paginasLogadas, r.URL)
				}
				v.tamLogadas[r.URL] = m2Tam16(r.Corpo)
			}
			if r.Status == 200 && !v.cabecalhosVistos {
				v.cabecalhosVistos = true
				v.checarCabecalhos(r)
			}
			if !v.reteste() {
				for _, l := range Links(r.Corpo, r.URL) {
					v.enfileirar(l)
				}
			}
			if r.Status == 200 && EhSPA(r.Corpo) {
				v.spaVisto = true
			}
			v.coletarRecursos(r)
			v.lerFormularios(r.Corpo, r.URL)
		}
	}
}

// coletarRecursos: scripts/estilos de outro domínio sem integrity (SRI), componentes e os .js do próprio site.
func (v *varredura) coletarRecursos(r *Resposta) {
	m := v.m
	ex := &m.Expressoes
	for _, x := range ex.ScriptSrc.FindAllStringSubmatch(r.Corpo, -1) {
		u := vURL(strings.ReplaceAll(x[2], "&amp;", "&"), r.URL)
		if u == nil {
			continue
		}
		href := u.String()
		if m3Origem(u) != v.origem && !ex.Integridade.MatchString(x[1]+x[3]) {
			v.add("sem_sri", r.URL, m.Msg("scriptSemSri", "url", href), nil, nil)
		}
		for _, c := range ComponentesEm(vCaminho(u), "url", "") {
			v.componente(c, r.URL, m.Msg("vistoScript", "url", href), href)
		}
		if m3Origem(u) == v.origem && ex.ArquivoJS.MatchString(vCaminho(u)) && v.scripts.Tam() < m.Limites.Scripts {
			v.scripts.Por(href)
		}
	}
	for _, x := range ex.LinkTag.FindAllStringSubmatch(r.Corpo, -1) {
		if !ex.FolhaEstilo.MatchString(x[1]) {
			continue
		}
		href, _ := Attr(x[1], "href")
		if href == "" {
			continue
		}
		u := vURL(href, r.URL)
		if u == nil {
			continue
		}
		if m3Origem(u) != v.origem && !ex.Integridade.MatchString(x[1]) {
			v.add("sem_sri", r.URL, m.Msg("estiloSemSri", "url", u.String()), nil, nil)
		}
		for _, c := range ComponentesEm(vCaminho(u), "url", "") {
			v.componente(c, r.URL, m.Msg("vistoEstilo", "url", u.String()), u.String())
		}
	}
}

// Cabeçalhos de segurança conferidos na primeira página (nomes do protocolo HTTP).
const (
	vCabHsts       = "strict-transport-security"
	vCabCsp        = "content-security-policy"
	vCabFrame      = "x-frame-options"
	vCabNosniff    = "x-content-type-options"
	vCabReferrer   = "referrer-policy"
	vCabCache      = "cache-control"
	vCabCorsOrigem = "access-control-allow-origin"
	vCabCorsCred   = "access-control-allow-credentials"
	vCorsNula      = "null" // a origem que iframes com sandbox e arquivos locais mandam
	vCorsSim       = "true"
)

func (v *varredura) checarCabecalhos(r *Resposta) {
	m := v.m
	ex := &m.Expressoes
	h := r.Cabecalho
	csp := h(vCabCsp)
	if v.https && h(vCabHsts) == "" {
		v.add("sem_hsts", r.URL, "", nil, nil)
	}
	if csp == "" {
		v.add("sem_csp", r.URL, "", nil, nil)
	}
	if !ex.FrameAncestors.MatchString(csp) && h(vCabFrame) == "" {
		v.add("sem_clickjacking", r.URL, "", nil, nil)
	}
	if !ex.Nosniff.MatchString(h(vCabNosniff)) {
		v.add("sem_nosniff", r.URL, "", nil, nil)
	}
	if h(vCabReferrer) == "" {
		v.add("sem_referrer", r.URL, "", nil, nil)
	}
	var versoes, servidor []string
	for _, n := range m.Cabecalhos.Versao {
		if ex.TemNumero.MatchString(h(n)) {
			versoes = append(versoes, n+": "+h(n))
		}
	}
	if len(versoes) > 0 {
		v.add("versao_exposta", r.URL, strings.Join(versoes, "\n"), nil, nil)
	}
	for _, n := range m.Cabecalhos.Servidor {
		if h(n) != "" {
			servidor = append(servidor, n+": "+h(n))
		}
	}
	texto := strings.Join(servidor, "\n")
	for _, c := range ComponentesEm(texto, "cabecalho", "") {
		v.componente(c, r.URL, m.Msg("vistoCabecalho", "cabecalhos", strings.Join(servidor, m.Msg("separadorCabecalhos"))), "")
	}
	// Página da área logada precisa proibir cache; senão fica guardada em proxy/navegador compartilhado.
	if v.login != nil && v.sessaoOk() && !ex.CacheLogado.MatchString(h(vCabCache)) {
		valor := h(vCabCache)
		if valor == "" {
			valor = m.Msg("ausente")
		}
		v.add("cache_logado", r.URL, m.Msg("cacheLogado", "valor", valor), nil, nil)
	}
}

// trecho: o pedaço do texto em volta do índice (em bytes), em uma linha.
func (v *varredura) trecho(t string, i int) string {
	lim := v.m.Limites
	i16 := vIndice16(t, i)
	s := vFatia16(t, max(0, i16-lim.TrechoAntes), i16+lim.TrechoDepois)
	return m2Trim(v.m.Expressoes.Espacos.ReplaceAllString(s, " "))
}

// passivo: o que dá para ver em toda resposta sem mandar nada (cookies, segredos, erros, listagem).
func (v *varredura) passivo(r *Resposta) {
	m := v.m
	ex := &m.Expressoes
	for _, ck := range r.Cabecalhos.Values(vCabSetCookie) {
		nome, _, _ := strings.Cut(ck, "=")
		nome = m2Trim(nome)
		a := strings.ToLower(ck)
		ev := m.Msg("cookie", "nome", nome)
		if v.https && !ex.CookieSecure.MatchString(a) {
			v.add("cookie_sem_secure", v.origem, ev, nil, nil)
		}
		if ex.Sessao.MatchString(nome) && !ex.CookieHttpOnly.MatchString(a) {
			v.add("cookie_sem_httponly", v.origem, ev, nil, nil)
		}
		if !ex.CookieSameSite.MatchString(a) {
			v.add("cookie_sem_samesite", v.origem, ev, nil, nil)
		}
	}
	if r.Corpo == "" {
		return
	}
	for _, s := range m.Segredos {
		if x := s.Expressao.FindString(r.Corpo); x != "" {
			v.add("segredo_exposto", r.URL, m.Msg("segredoMascarado", "nome", s.Nome, "inicio", vFatia16(x, 0, m.Limites.SegredoMostra)), nil, nil)
		}
	}
	e := ex.Erro.FindStringIndex(r.Corpo)
	if e == nil {
		e = ex.SQLErro.FindStringIndex(r.Corpo)
	}
	if e != nil {
		v.add("erro_detalhado", r.URL, v.trecho(r.Corpo, e[0]), nil, nil)
	}
	if ex.Listagem.MatchString(r.Corpo) && v.listagemReal(r.URL) {
		v.add("listagem_diretorio", r.URL, "", nil, nil)
	}
	if v.https && r.EhHtml() {
		if x := ex.ConteudoMisto.FindStringSubmatch(r.Corpo); x != nil {
			v.add("conteudo_misto", r.URL, x[1], nil, nil)
		}
	}
}

// ---------- APIs descritas por Swagger/OpenAPI: cada rota vira um ponto de teste ----------

func (v *varredura) lerApi() error {
	m := v.m
	if err := v.fase(m.Msg("faseApi")); err != nil {
		return err
	}
	var spec *ObjetoJson
	urlSpec := ""
	var candidatos []string
	if v.op.OpenAPI != "" {
		candidatos = []string{v.op.OpenAPI}
	} else {
		raizes := novoConjunto()
		raizes.Por(v.origem + "/")
		raizes.Por(v.origem + v.prefixo)
		for _, r := range raizes.ordem {
			for _, c := range m.CaminhosAPI {
				candidatos = append(candidatos, r+c)
			}
		}
	}
	for _, c := range candidatos {
		r := v.req(c, OpcoesPedido{Cabecalhos: map[string]string{vCabAceitar: vTipoJson}})
		if r == nil || r.Status != 200 || r.Corpo == "" {
			continue
		}
		j, err := LerJson([]byte(r.Corpo))
		if err != nil {
			if v.op.OpenAPI != "" {
				v.infoApi = &Sessao{Detalhe: m.Msg("apiNaoJson")}
			}
			continue
		}
		if o, _ := j.(*ObjetoJson); o != nil && (m2Verdadeiro(o.Pegar("openapi")) || m2Verdadeiro(o.Pegar("swagger"))) && m2Verdadeiro(o.Pegar("paths")) {
			spec, urlSpec = o, c
			break
		}
	}
	if spec == nil {
		if v.op.OpenAPI != "" && v.infoApi == nil {
			v.infoApi = &Sessao{Detalhe: m.Msg("apiNaoAchada", "url", v.op.OpenAPI)}
		}
		return nil
	}
	if v.op.OpenAPI == "" {
		versao := m.Msg("apiSwagger", "versao", m2TextoJs(spec.Pegar("swagger")))
		if m2Verdadeiro(spec.Pegar("openapi")) {
			versao = m.Msg("apiOpenapi", "versao", m2TextoJs(spec.Pegar("openapi")))
		}
		n := 0
		if p, ok := spec.Pegar("paths").(*ObjetoJson); ok {
			n = p.Tamanho()
		}
		v.add("api_doc_exposta", urlSpec, m.Msg("apiDocExposta", "versao", versao, "n", strconv.Itoa(n)), nil, nil)
	}
	var rotas []RotaApi
	for _, r := range RotasDaApi(spec, urlSpec) {
		if u := vURL(r.URL, ""); u != nil && v.dentro(u) && !m.Expressoes.Perigoso.MatchString(vCaminho(u)) {
			rotas = append(rotas, r)
		}
	}
	palavra := m.Msg("apiRotasLidas")
	if len(rotas) == 1 {
		palavra = m.Msg("apiRotaLida")
	}
	v.infoApi = &Sessao{Ok: true, Detalhe: m.Msg("apiRotas", "n", strconv.Itoa(len(rotas)), "rotas", palavra, "url", urlSpec)}
	comQuery := func(r RotaApi) string { return vComConsulta(r.URL, r.Query) }
	for _, r := range rotas {
		if r.Metodo == vMetodoGet && len(r.Query) > 0 {
			v.registrar(vMetodoGet, comQuery(r), nil)
		}
		if r.Corpo != nil {
			v.registrarJson(r.Metodo, comQuery(r), r.Corpo)
		}
	}
	// Rota que a especificação diz exigir autenticação, mas responde sem credencial nenhuma.
	var seguras []RotaApi
	for _, r := range rotas {
		if r.Seguranca && r.Metodo == vMetodoGet && len(seguras) < m.Limites.RotasSemAutenticacao {
			seguras = append(seguras, r)
		}
	}
	paralelo(len(seguras), func(i int) {
		u := comQuery(seguras[i])
		x := v.pedir(u, OpcoesPedido{Cabecalhos: map[string]string{vCabAceitar: vTipoJson}})
		if x != nil && x.Status == 200 && x.Corpo != "" && !x.EhHtml() {
			v.add("api_sem_autenticacao", m.Msg("apiSemAutenticacaoOnde", "url", u), m.Msg("apiSemAutenticacao", "bytes", strconv.Itoa(m2Tam16(x.Corpo))), nil, nil)
		}
	})
	return nil
}

// ---------- Sistemas montados por JavaScript: abre as páginas num navegador e pega as chamadas de API ----------

func (v *varredura) usarNavegador() error {
	m := v.m
	ex := &m.Expressoes
	modo := v.op.Navegador
	if !(modo == NavegadorSempre || ((modo == "" || modo == NavegadorAuto) && v.spaVisto)) {
		return nil
	}
	host := v.inicio.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var cookies []CookieNavegador
	for _, p := range v.pote.Lista() {
		cookies = append(cookies, CookieNavegador{Name: p[0], Value: p[1], Domain: host, Path: "/"})
	}
	for _, par := range strings.Split(v.cookieFixo, ";") {
		if i := strings.IndexByte(par, '='); i > 0 {
			cookies = append(cookies, CookieNavegador{Name: m2Trim(par[:i]), Value: m2Trim(par[i+1:]), Domain: host, Path: "/"})
		}
	}
	paginas := novoConjunto()
	paginas.Por(v.inicio.String())
	for _, u := range v.vistas.ordem {
		if x := vURL(u, ""); x != nil && v.dentro(x) && !ex.Estatico.MatchString(vCaminho(x)) {
			paginas.Por(u)
		}
	}
	lista := paginas.ordem[:min(len(paginas.ordem), v.maxPaginas, m.Limites.PaginasNavegador)]
	abertas := 0
	nav := Navegar(v.ctx, OpcoesNavegar{Paginas: lista, Cookies: cookies, Inseguro: v.op.Inseguro, Dentro: v.dentro, AoVisitar: func(string) {
		abertas++
		v.fase(m.Msg("faseNavegador", "n", strconv.Itoa(abertas), "total", strconv.Itoa(len(lista))))
	}})
	if err := v.ctx.Err(); err != nil {
		return err
	}
	v.infoNavegador = &Sessao{Ok: nav.Ok, Detalhe: nav.Detalhe}
	if !nav.Ok {
		return nil
	}
	for _, h := range nav.HTMLs {
		v.lerFormularios(h.HTML, h.URL)
	}
	for _, c := range nav.Chamadas {
		if c.Metodo == vMetodoGet {
			if u := vURL(c.URL, ""); u != nil && u.RawQuery != "" {
				v.registrar(vMetodoGet, c.URL, nil)
			}
			continue
		}
		if ex.TipoJSON.MatchString(c.Tipo) && c.Corpo != "" {
			if j, err := LerJson([]byte(c.Corpo)); err == nil {
				if o, ok := j.(*ObjetoJson); ok {
					v.registrarJson(c.Metodo, c.URL, o)
				}
			}
		} else if c.Corpo != "" && ex.TipoFormulario.MatchString(c.Tipo) {
			v.registrar(c.Metodo, c.URL, vParametros(c.Corpo))
		}
	}
	// Links que só existem depois do JavaScript: rastreia também.
	antes := v.vistas.Tam()
	for _, l := range nav.Links {
		v.enfileirar(l)
	}
	v.maxPaginas = max(v.maxPaginas, v.vistas.Tam()+m.Limites.PaginasExtrasNavegador)
	v.rastrear()
	if d := v.vistas.Tam() - antes; d > 0 {
		v.infoNavegador.Detalhe += m.Msg("navegadorPaginasNovas", "n", strconv.Itoa(d))
	}
	return v.ctx.Err()
}

// ---------- Controle de acesso ----------

// controleDeAcesso: (a) página da área logada que abre sem login; (b) usuário comum que abre página restrita.
func (v *varredura) controleDeAcesso() error {
	m := v.m
	ex := &m.Expressoes
	if v.login == nil || !v.sessaoOk() || v.reteste() || len(v.paginasLogadas) == 0 {
		return nil
	}
	if err := v.fase(m.Msg("faseAcesso")); err != nil {
		return err
	}
	semSenha := func(r *Resposta) bool { return !vAlgumComSenha(Formularios(r.Corpo, r.URL)) }
	paginas := v.paginasLogadas[:min(len(v.paginasLogadas), m.Limites.PaginasControleAcesso)]
	paralelo(len(paginas), func(i int) {
		u := paginas[i]
		r := v.pedir(u, OpcoesPedido{Cabecalhos: vCopiar(v.outros)}) // sem cookie nenhum
		if r != nil && r.Status == 200 && r.EhHtml() && ex.Sair.MatchString(r.Corpo) && semSenha(r) {
			v.add("sem_autenticacao", u, m.Msg("semAutenticacao"), nil, nil)
		}
	})
	if v.op.Login2 == nil {
		return nil
	}
	jar2 := novoPote()
	s2 := v.entrar(&Credencial{URL: v.login.URL, Usuario: v.op.Login2.Usuario, Senha: v.op.Login2.Senha}, jar2, false)
	v.mu.Lock()
	v.sessao2 = &s2
	v.mu.Unlock()
	if !s2.Ok {
		return v.ctx.Err()
	}
	// O que o usuário comum alcança pelos menus dele.
	dele := novoConjunto()
	filaC := []string{v.inicio.String()}
	for len(filaC) > 0 && dele.Tam() < v.maxPaginas {
		if err := v.ctx.Err(); err != nil {
			return err
		}
		u := filaC[0]
		filaC = filaC[1:]
		if !dele.Por(u) {
			continue
		}
		v.fase(m.Msg("faseAcessoN", "n", strconv.Itoa(dele.Tam())))
		r := v.seguir(u, OpcoesPedido{}, jar2)
		if r == nil || !r.EhHtml() {
			continue
		}
		dele.Por(r.URL)
		for _, l := range Links(r.Corpo, r.URL) {
			x := vURL(l, "")
			if x == nil {
				continue
			}
			x.Fragment, x.RawFragment = "", ""
			if v.dentro(x) && !ex.Estatico.MatchString(vCaminho(x)) && !ex.Perigoso.MatchString(vCaminho(x)+vBusca(x)) && !dele.Tem(x.String()) && len(filaC) < m.Limites.Fila {
				filaC = append(filaC, x.String())
			}
		}
	}
	// Páginas que só apareceram para o usuário principal: o comum abre digitando o endereço?
	for _, u := range v.paginasLogadas {
		if dele.Tem(u) || u == v.login.URL {
			continue
		}
		tamanho := v.tamLogadas[u]
		r := v.cru(u, OpcoesPedido{}, jar2)
		if r == nil || r.Status != 200 || !r.EhHtml() || !semSenha(r) || ex.Negado.MatchString(r.Corpo) {
			continue
		}
		dif := m2Tam16(r.Corpo) - tamanho
		if dif < 0 {
			dif = -dif
		}
		if float64(dif) <= float64(tamanho)*m.Limites.DiferencaAcesso {
			v.add("acesso_indevido", u, m.Msg("acessoIndevido", "usuario2", v.op.Login2.Usuario, "usuario", v.login.Usuario), nil, nil)
		}
	}
	return v.ctx.Err()
}

// vCopiar: cópia do mapa (Pedir pode ser chamado ao mesmo tempo).
func vCopiar(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, x := range m {
		out[k] = x
	}
	return out
}
