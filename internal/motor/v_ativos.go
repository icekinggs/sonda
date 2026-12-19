package motor

import (
	"context"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// Métodos que a varredura manda para ver o que o servidor aceita.
const (
	vMetodoOptions = "OPTIONS"
	vMetodoTrace   = "TRACE"
)

// ---------- Arquivos esquecidos, diagnóstico, listagem de pastas, CORS, métodos, GraphQL, Host e JWT ----------

func (v *varredura) extras() {
	m := v.m
	ex := &m.Expressoes
	var g sync.WaitGroup
	vai := func(f func()) {
		g.Add(1)
		go func() {
			defer g.Done()
			f()
		}()
	}
	// Na raiz do servidor e na pasta do sistema (ex.: /.env e /portal/.env).
	raizes := novoConjunto()
	raizes.Por(v.origem)
	raizes.Por(v.origem + strings.TrimSuffix(v.prefixo, "/"))
	for _, raiz := range raizes.ordem {
		for _, a := range m.Arquivos {
			if !v.quer(a.Tipo) {
				continue
			}
			vai(func() {
				r := v.req(raiz+a.Caminho, OpcoesPedido{})
				if r != nil && r.Status == 200 && a.Assinatura.MatchString(r.Corpo) {
					// Site que responde 200 para qualquer endereço: um arquivo que certamente não existe não pode bater também.
					if c := v.req(raiz+v.semArquivo(a.Caminho), OpcoesPedido{}); c != nil && c.Status == 200 && a.Assinatura.MatchString(c.Corpo) {
						v.descartar()
						return
					}
					v.add(a.Tipo, raiz+a.Caminho, m.Msg("arquivoExposto", "bytes", strconv.Itoa(m2Tam16(r.Corpo))), nil, nil)
				}
			})
		}
	}
	if v.quer("listagem_diretorio") {
		n := 0
		for _, p := range v.pastas.ordem {
			if p == "/" || n >= m.Limites.PastasListagem {
				continue
			}
			n++
			vai(func() {
				r := v.req(v.origem+p, OpcoesPedido{})
				if r != nil && r.Status == 200 && ex.Listagem.MatchString(r.Corpo) && v.listagemReal(v.origem+p) {
					v.add("listagem_diretorio", v.origem+p, "", nil, nil)
				}
			})
		}
	}
	inicio := v.inicio.String()
	if v.quer("cors_null", "cors_aberto") {
		vai(func() {
			for _, o := range m.Payloads.CorsOrigens {
				r := v.req(inicio, OpcoesPedido{Cabecalhos: map[string]string{vCabOrigem: o}})
				acao := r.Cabecalho(vCabCorsOrigem)
				cred := r.Cabecalho(vCabCorsCred) == vCorsSim
				if r != nil && acao == o && o == vCorsNula {
					v.add("cors_null", inicio, m.Msg("corsNull"), nil, nil)
				} else if r != nil && acao == o && cred {
					v.add("cors_aberto", inicio, m.Msg("corsAberto", "origem", o, "acao", acao), nil, nil)
				}
			}
		})
	}
	if v.quer("metodos_perigosos") {
		vai(func() {
			o := v.req(inicio, OpcoesPedido{Metodo: vMetodoOptions})
			allow := ""
			for _, n := range m.Cabecalhos.Metodos {
				if allow = o.Cabecalho(n); allow != "" {
					break
				}
			}
			if ex.MetodosPerigosos.MatchString(allow) {
				v.add("metodos_perigosos", inicio, m.Msg("metodosAllow", "allow", allow), nil, nil)
			}
			t := v.req(inicio, OpcoesPedido{Metodo: vMetodoTrace})
			if t != nil && t.Status == 200 && ex.TraceEco.MatchString(t.Corpo) {
				v.add("metodos_perigosos", inicio, m.Msg("traceEco"), nil, nil)
			}
		})
	}
	// GraphQL com introspecção aberta
	if v.quer("graphql_introspection") {
		vai(func() {
			consulta := NovoObjetoJson()
			consulta.Definir("query", m.Payloads.GraphqlConsulta)
			b, _ := consulta.MarshalJSON()
			corpo := string(b)
			eps := novoConjunto()
			for _, c := range m.Payloads.GraphqlCaminhos {
				eps.Por(c)
			}
			eps.Por(v.prefixo + m.Payloads.GraphqlNaPasta)
			for _, ep := range eps.ordem {
				r := v.req(v.origem+ep, OpcoesPedido{Metodo: vMetodoPost, Corpo: &corpo, Cabecalhos: map[string]string{vCabTipo: vTipoJson}})
				if r != nil && r.Status < 400 && ex.GraphqlEsquema.MatchString(r.Corpo) {
					v.add("graphql_introspection", v.origem+ep, m.Msg("graphql"), nil, nil)
					break
				}
			}
		})
	}
	// Host header injection: o Host enviado volta num link ou redirect
	if v.quer("host_header") {
		vai(func() {
			marca := regras.Preencher(m.Payloads.HostHeader, "marca", v.marca)
			r := v.req(inicio, OpcoesPedido{Cabecalhos: map[string]string{vCabHost: marca}})
			loc := r.Cabecalho(vCabLocal)
			eco, err := regexp.Compile(regras.Preencher(m.Payloads.HostEco, "host", regexp.QuoteMeta(marca)))
			if strings.Contains(loc, marca) || (r != nil && r.Corpo != "" && err == nil && eco.MatchString(r.Corpo)) {
				v.add("host_header", inicio, m.Msg("hostHeader"), nil, nil)
			}
		})
	}
	// JWT fraco: token emitido pelo sistema (cookie ou cabeçalho) sem assinatura ou com segredo fraco
	if v.quer("jwt_fraco") {
		var valores []string
		for _, p := range v.pote.Lista() {
			valores = append(valores, p[1])
		}
		for _, k := range vChavesOrdenadas(v.op.Cabecalhos) {
			valores = append(valores, v.op.Cabecalhos[k])
		}
		vai(func() {
			for _, val := range valores {
				for _, tok := range ex.JWT.FindAllString(val, -1) {
					if motivo := AnalisarJwt(tok); motivo != "" {
						v.add("jwt_fraco", v.origem, motivo, nil, nil)
						return
					}
				}
			}
		})
	}
	g.Wait()
}

// semArquivo: o mesmo caminho com o último nome trocado por um que não existe (/a/.env → /a/snd…-nao-existe.env).
func (v *varredura) semArquivo(caminho string) string {
	i := strings.LastIndex(caminho, "/")
	pasta, nome := caminho[:i+1], caminho[i+1:]
	return pasta + regras.Preencher(v.m.Precisao.NaoExiste, "marca", v.marca) + nome
}

// listagemReal: a "listagem de pasta" não aparece numa pasta que não existe (senão é a página padrão do site).
func (v *varredura) listagemReal(endereco string) bool {
	u := vURL(endereco, "")
	if u == nil {
		return true
	}
	u.Path = v.semArquivo(strings.TrimSuffix(u.Path, "/")) + "/"
	u.RawQuery = ""
	if c := v.req(u.String(), OpcoesPedido{}); c != nil && c.Status == 200 && v.m.Expressoes.Listagem.MatchString(c.Corpo) {
		v.descartar()
		return false
	}
	return true
}

// ---------- Arquivos .js do próprio site: segredos, source maps e bibliotecas com CVE ----------

func (v *varredura) arquivosJs() {
	m := v.m
	ex := &m.Expressoes
	mapa := func(endereco string) {
		rm := v.req(endereco, OpcoesPedido{})
		if rm != nil && rm.Status == 200 && ex.SourcemapFontes.MatchString(rm.Corpo) {
			v.add("sourcemap_exposto", endereco, m.Msg("sourcemap"), nil, nil)
		}
	}
	scripts := v.scripts.ordem
	if v.reteste() {
		if v.so == "sourcemap_exposto" {
			for _, u := range v.itensURL {
				mapa(u)
			}
		}
		scripts = nil
		if v.quer("segredo_js", "lib_desatualizada") || strings.HasPrefix(v.so, vIdComponente) {
			scripts = v.itensURL
		}
	}
	segredos := append(append([]regras.AssinaturaSegredo{}, m.Segredos...), m.SegredosJS...)
	paralelo(len(scripts), func(i int) {
		u := scripts[i]
		r := v.req(u, OpcoesPedido{})
		if r == nil || r.Status != 200 || r.Corpo == "" {
			return
		}
		for _, s := range segredos {
			if x := s.Expressao.FindString(r.Corpo); x != "" {
				v.add("segredo_js", u, m.Msg("segredoMascarado", "nome", s.Nome, "inicio", vFatia16(x, 0, m.Limites.SegredoJSMostra)), nil, nil)
			}
		}
		for _, c := range ComponentesEm(r.Corpo, "js", "") {
			v.componente(c, u, m.Msg("vistoJs"), "")
		}
		// Mapa embutido (data:) não é buscado: o Pedir só aceita http e https.
		if sm := ex.SourceMappingURL.FindStringSubmatch(r.Corpo); sm != nil {
			if endereco, ok := ResolverURL(sm[1], u); ok {
				mapa(endereco)
			}
		}
	})
}

// ---------- Testes ativos em cada parâmetro ----------

// enviar: o ponto com o parâmetro trocado pelo valor.
func (v *varredura) enviar(p *vPonto, nome, valor string) *Resposta {
	if p.JSON {
		o := NovoObjetoJson()
		if p.Corpo != nil {
			for _, k := range p.Corpo.Chaves() {
				o.Definir(k, p.Corpo.Pegar(k))
			}
		}
		for _, c := range p.Params {
			o.Definir(c.Nome, c.Valor)
		}
		o.Definir(nome, valor)
		b, _ := o.MarshalJSON()
		corpo := string(b)
		return v.req(p.URL, OpcoesPedido{Metodo: p.Metodo, Corpo: &corpo, Cabecalhos: map[string]string{vCabTipo: vTipoJson, vCabAceitar: vTipoJson}})
	}
	params := vJuntar(p.Params, Campo{nome, valor})
	if p.Metodo == vMetodoGet {
		return v.req(vComConsulta(p.URL, params), OpcoesPedido{})
	}
	corpo := vFormulario(params)
	return v.req(p.URL, OpcoesPedido{Metodo: p.Metodo, Corpo: &corpo})
}

// SSRF: um endereço da própria Sonda, que o sistema não teria motivo para buscar. Se buscar, a falha está provada.
// A porta abre só durante a varredura, no endereço que o sistema enxerga (a variável das regras fixa a porta).
type vEscuta struct {
	base    string
	mu      sync.Mutex
	visitas map[string]string // id → de onde veio o pedido
	srv     *http.Server
}

type vSsrfPendente struct {
	id, alvo string
	addP     func(id, ev string)
}

func (v *varredura) abrirEscuta() *vEscuta {
	v.escutaUma.Do(func() {
		m := v.m
		porta := v.inicio.Port()
		if porta == "" {
			porta = "80"
			if v.https {
				porta = "443"
			}
		}
		ctx, fim := context.WithTimeout(v.ctx, time.Duration(m.Limites.SSRFConexaoMs)*time.Millisecond)
		defer fim()
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(v.inicio.Hostname(), porta))
		if err != nil {
			return
		}
		ip := c.LocalAddr().(*net.TCPAddr).IP.String()
		c.Close()
		fixa, _ := strconv.Atoi(os.Getenv(m.Payloads.SSRFPortaVariavel))
		l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(fixa)))
		if err != nil {
			return
		}
		e := &vEscuta{visitas: map[string]string{}}
		e.srv = &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			id := vFatia16(q.RequestURI, 1, m.Limites.SSRFIdMax)
			de, _, _ := net.SplitHostPort(q.RemoteAddr)
			e.mu.Lock()
			if _, ja := e.visitas[id]; !ja {
				e.visitas[id] = strings.TrimPrefix(de, "::ffff:")
			}
			e.mu.Unlock()
			w.Header().Set(vCabTipo, "text/plain")
			w.WriteHeader(200)
			w.Write([]byte(regras.Preencher(m.Payloads.SSRFResposta, "id", id)))
		})}
		go e.srv.Serve(l)
		go func() { <-v.ctx.Done(); e.srv.Close() }()
		e.base = "http://" + net.JoinHostPort(ip, strconv.Itoa(l.Addr().(*net.TCPAddr).Port)) + "/"
		v.escuta = e
	})
	return v.escuta
}

func (v *varredura) testar(p *vPonto, nome string) {
	m := v.m
	ex := &m.Expressoes
	pl := &m.Payloads
	pr := &m.Precisao
	lim := m.Limites
	orig, _ := p.Params.Valor(nome)
	onde := m.Msg("pontoParametro", "metodo", p.Metodo, "url", p.URL, "nome", nome)
	ponto := p.jsonAchado(nome)
	addP := func(id, ev string) { v.add(id, onde, ev, nil, ponto) }
	addPC := func(id, ev, certeza string) { v.addC(id, onde, ev, nil, ponto, certeza) }
	marca := func(s string) string { return regras.Preencher(s, "marca", v.marca) }
	base := v.enviar(p, nome, orig)
	corpoBase := ""
	if base != nil {
		corpoBase = base.Corpo
	}
	// ataque: um teste de ataque (conta para saber se um firewall barrou os testes).
	ataque := func(valor string) *Resposta {
		r := v.enviar(p, nome, valor)
		v.notarAtaque(base, r)
		return r
	}

	if x := ataque(marca(pl.XSS)); x != nil && x.EhHtml() {
		if eco, err := regexp.Compile(marca(pl.XSSEco)); err == nil && eco.MatchString(x.Corpo) {
			addP("xss_refletido", v.trecho(x.Corpo, strings.Index(x.Corpo, v.marca)))
		}
	}

	// SQLi por erro: a aspa dá erro de banco; se as aspas fechadas ('') não dão, a montagem do SQL está provada.
	if s := ataque(orig + pl.SQLiErro); s != nil {
		if se := ex.SQLErro.FindStringIndex(s.Corpo); se != nil && !ex.SQLErro.MatchString(corpoBase) {
			certeza := ""
			if pr.SQLiErroControle != "" {
				if c := ataque(orig + pr.SQLiErroControle); c != nil && c.Corpo != "" && !ex.SQLErro.MatchString(c.Corpo) {
					certeza = regras.CertezaConfirmada
				}
			}
			addPC("sqli", v.trecho(s.Corpo, se[0]), certeza)
		}
	}

	if t := ataque(marca(pl.SSTI)); t != nil && strings.Contains(t.Corpo, marca(pl.SSTIEco)) {
		addP("ssti", v.trecho(t.Corpo, strings.Index(t.Corpo, marca(pl.SSTITrecho))))
	}

	if ex.NomesRedir.MatchString(nome) {
		if o := ataque(marca(pl.Redirecionamento)); o != nil && o.Status >= 300 && o.Status < 400 {
			if loc := o.Cabecalho(vCabLocal); ex.RedirExterno.MatchString(loc) {
				addP("open_redirect", m.Msg("redirLocation", "location", loc))
			}
		}
	}
	if ex.NomesSSRF.MatchString(nome) || ex.URLAbsoluta.MatchString(orig) {
		if e := v.abrirEscuta(); e != nil {
			v.mu.Lock()
			v.nSsrf++
			id := regras.Preencher(pl.SSRFId, "marca", v.marca, "n", strconv.Itoa(v.nSsrf))
			v.mu.Unlock()
			alvo := e.base + id
			r := ataque(alvo)
			if r != nil && strings.Contains(r.Corpo, regras.Preencher(pl.SSRFResposta, "id", id)) {
				addP("ssrf", m.Msg("ssrfDireto", "alvo", alvo))
			} else {
				v.mu.Lock()
				v.pendentes = append(v.pendentes, vSsrfPendente{id: id, alvo: alvo, addP: addP})
				v.mu.Unlock()
			}
		}
	}
	if ex.NomesArq.MatchString(nome) {
		for _, t := range pl.Travessia {
			a := ataque(t)
			if a == nil {
				continue
			}
			if l := ex.ArquivoLido.FindStringIndex(a.Corpo); l != nil && !ex.ArquivoLido.MatchString(corpoBase) {
				addP("path_traversal", v.trecho(a.Corpo, l[0]))
				break
			}
		}
	}

	// CRLF: uma quebra de linha no parâmetro criou um cabeçalho de resposta novo.
	if cr := ataque(orig + marca(pl.CRLF)); cr.Cabecalho(pl.CRLFCabecalho) == v.marca {
		addP("crlf_injection", m.Msg("crlf"))
	}

	// SQLi cego booleano: condição verdadeira deixa a página igual à normal, condição falsa muda bastante.
	// Todos os pares de payload têm de concordar, e a mudança tem de passar com folga a variação natural da página
	// (token, horário, anúncio), medida pedindo a página normal mais vezes.
	if b := m2Tam16(corpoBase); b > lim.CorpoMinimoBool && len(pl.SQLiBool) > 0 {
		acertos, abortar := 0, false
		var dfMin float64 = -1
		for _, par := range pl.SQLiBool {
			rt := ataque(orig + par[0])
			rf := ataque(orig + par[1])
			if rt == nil || rt.Corpo == "" || rf == nil || rf.Corpo == "" {
				abortar = true
				break
			}
			dt, df := math.Abs(float64(m2Tam16(rt.Corpo)-b)), math.Abs(float64(m2Tam16(rf.Corpo)-b))
			if dt <= float64(b)*lim.BoolIgual && df >= float64(b)*lim.BoolDiferente {
				acertos++
				if dfMin < 0 || df < dfMin {
					dfMin = df
				}
			}
		}
		if !abortar && acertos == len(pl.SQLiBool) {
			if variacao := v.variacao(p, nome, orig, b); variacao >= 0 && dfMin >= variacao*pr.VariacaoFator {
				addP("sqli_cego_bool", m.Msg("sqliBool"))
			} else {
				v.descartar()
			}
		}
	}

	// SQLi/comando cego por tempo: o payload pede espera de Atraso s; confirma com espera de 0 s.
	// Caro (espera real): limitado aos primeiros parâmetros e só se a página normal é rápida.
	v.mu.Lock()
	cego := v.cegos < lim.TestesCegos
	if cego {
		v.cegos++
	}
	v.mu.Unlock()
	if !cego {
		return
	}
	atraso := m.Tempo.Atraso
	ms := func(fator int) time.Duration { return time.Duration(atraso*fator) * time.Millisecond }
	t0 := time.Now()
	v.enviar(p, nome, orig)
	if time.Since(t0) >= ms(lim.TempoBaseFator) {
		return
	}
	// medir: quanto o pedido com espera de s segundos demorou (nil = sem resposta).
	medir := func(tpl string, s int) (*Resposta, time.Duration) {
		a0 := time.Now()
		r := ataque(orig + m.ComTempo(tpl, s))
		return r, time.Since(a0)
	}
	// atrasou: a espera pedida aconteceu e a espera 0 voltou rápido.
	atrasou := func(tpl string) (bool, time.Duration, time.Duration) {
		r1, d1 := medir(tpl, atraso)
		if r1 == nil || d1 < ms(lim.TempoAtrasoFator) {
			return false, d1, 0
		}
		_, d0 := medir(tpl, 0)
		return d1-d0 >= ms(lim.TempoDiferencaFator), d1, d0
	}
	porTempo := func(lista []string, id string) {
		for _, tpl := range lista {
			if v.ctx.Err() != nil {
				return
			}
			ok, d1, d0 := atrasou(tpl)
			if !ok {
				continue
			}
			// Confirmação: o atraso tem de se repetir; lentidão passageira da rede não repete.
			for i := 0; ok && i < pr.ConfirmacoesTempo; i++ {
				ok, _, _ = atrasou(tpl)
			}
			if !ok {
				v.descartar()
				continue
			}
			addP(id, m.Msg("atrasoControlado", "comAtraso", vSegundos(d1), "atraso", strconv.Itoa(atraso), "semAtraso", vSegundos(d0)))
			return
		}
	}
	porTempo(m.Tempo.SQLi, "sqli_cego")
	porTempo(m.Tempo.Comando, "cmd_injection")
}

// variacao: quanto o tamanho da página normal muda sozinho entre pedidos (-1 = algum pedido falhou).
func (v *varredura) variacao(p *vPonto, nome, orig string, tamBase int) float64 {
	maior := 0.0
	for i := 1; i < v.m.Precisao.AmostrasBase; i++ {
		r := v.enviar(p, nome, orig)
		if r == nil || r.Corpo == "" {
			return -1
		}
		maior = math.Max(maior, math.Abs(float64(m2Tam16(r.Corpo)-tamBase)))
	}
	return maior
}

// vSegundos: (ms / 1000).toFixed(1).
func vSegundos(d time.Duration) string {
	return strconv.FormatFloat(float64(d.Milliseconds())/1000, 'f', 1, 64)
}

// pontoDoItem: no reteste, o ponto onde a falha apareceu (relatórios antigos: lido do texto do local).
func (v *varredura) pontoDoItem(a banco.Achado) (*vPonto, string) {
	if p := vPontoDe(a.Ponto); p != nil {
		return p, p.Nome
	}
	x := v.m.Expressoes.PontoAntigo.FindStringSubmatch(a.URL)
	if x == nil {
		return nil, ""
	}
	return &vPonto{Metodo: x[1], URL: x[2], Params: Campos{{x[3], ""}}}, x[3]
}

type vTarefa struct {
	p    *vPonto
	nome string
}

func (v *varredura) testarParametros() error {
	m := v.m
	lim := m.Limites
	var tarefas []vTarefa
	switch {
	case v.reteste():
		for _, a := range v.op.Reteste.Itens {
			if p, n := v.pontoDoItem(a); p != nil && v.dentroTexto(p.URL) && len(tarefas) < lim.PontosReteste {
				tarefas = append(tarefas, vTarefa{p, n})
			}
		}
	case v.pf.Parametros != nil && !*v.pf.Parametros:
	default:
		for i, p := range v.pontos {
			if i >= lim.Pontos {
				break
			}
			for j, c := range p.Params {
				if j >= lim.ParametrosPorPonto {
					break
				}
				tarefas = append(tarefas, vTarefa{p, c.Nome})
			}
		}
	}
	v.totalTeste = len(tarefas)
	total := strconv.Itoa(len(tarefas))
	if err := v.fase(m.Msg("faseParametros", "n", "0", "total", total)); err != nil {
		return err
	}
	paralelo(len(tarefas), func(i int) {
		v.testar(tarefas[i].p, tarefas[i].nome)
		v.mu.Lock()
		v.feitas++
		n := v.feitas
		v.mu.Unlock()
		v.fase(m.Msg("faseParametros", "n", strconv.Itoa(n), "total", total))
	})
	return v.ctx.Err()
}

// recuperacao: recuperação de senha que revela quem tem conta. Só com "Testar formulários POST": pede de verdade a
// recuperação do usuário de teste (ele recebe o e-mail) e a de um endereço que não existe, e compara as respostas.
func (v *varredura) recuperacao() {
	m := v.m
	ex := &m.Expressoes
	if v.login == nil || v.login.Usuario == "" {
		return
	}
	var rec *vPonto
	if v.reteste() {
		if v.so != "recuperacao_revela" {
			return
		}
		for _, a := range v.op.Reteste.Itens {
			if rec = vPontoDe(a.Ponto); rec != nil {
				break
			}
		}
	} else {
		if !v.op.TestarPost {
			return
		}
		for _, p := range v.pontos {
			if p.Metodo != vMetodoPost || !ex.PaginaRecuperacao.MatchString(p.URL) {
				continue
			}
			for _, c := range p.Params {
				if ex.CampoConta.MatchString(c.Nome) {
					rec = p
					break
				}
			}
			if rec != nil {
				break
			}
		}
	}
	if rec == nil {
		return
	}
	campo := rec.Nome
	if campo == "" {
		for _, c := range rec.Params {
			if ex.CampoConta.MatchString(c.Nome) {
				campo = c.Nome
				break
			}
		}
	}
	if campo == "" {
		return
	}
	falso := regras.Preencher(m.Payloads.UsuarioFalso, "marca", v.marca)
	if strings.Contains(v.login.Usuario, "@") {
		falso = regras.Preencher(m.Payloads.EmailFalso, "marca", v.marca)
	}
	a := v.enviar(rec, campo, falso)
	b := v.enviar(rec, campo, v.login.Usuario)
	if a == nil || b == nil {
		return
	}
	if dif := RespostasDiferentes(a, b, falso, v.login.Usuario); dif != nil {
		v.add("recuperacao_revela", rec.URL, m.Msg("recuperacao", "a", dif.A, "b", dif.B), nil, rec.jsonAchado(campo))
	}
}

// ssrfCego: o sistema buscou o endereço da Sonda, mas não mostrou o conteúdo. Espera os pedidos atrasados chegarem.
func (v *varredura) ssrfCego() {
	e := v.escuta
	if e == nil {
		return
	}
	defer e.srv.Close()
	if len(v.pendentes) == 0 || !v.esperar(time.Duration(v.m.Limites.SSRFEsperaMs)*time.Millisecond) {
		return
	}
	e.mu.Lock()
	visitas := make(map[string]string, len(e.visitas))
	for k, x := range e.visitas {
		visitas[k] = x
	}
	e.mu.Unlock()
	for _, x := range v.pendentes {
		de, ok := visitas[x.id]
		if !ok {
			continue
		}
		if de == "" {
			de = v.m.Msg("ssrfIpDesconhecido")
		}
		x.addP("ssrf", v.m.Msg("ssrfCego", "alvo", x.alvo, "ip", de))
	}
}

// ---------- Nuclei (opcional): milhares de checagens de CVEs e painéis conhecidos ----------

func (v *varredura) rodarNuclei() {
	var cookies []string
	if v.cookieFixo != "" {
		cookies = append(cookies, v.cookieFixo)
	}
	for _, p := range v.pote.Lista() {
		cookies = append(cookies, p[0]+"="+p[1])
	}
	var cab [][2]string
	for _, k := range vChavesOrdenadas(v.outros) {
		cab = append(cab, [2]string{k, v.outros[k]})
	}
	if len(cookies) > 0 {
		cab = append(cab, [2]string{"Cookie", strings.Join(cookies, "; ")})
	}
	add := func(a AchadoNuclei) {
		info := &banco.Info{Sev: a.Sev, Titulo: a.Titulo, Risco: a.Risco, Correcao: a.Correcao, Tags: a.Tags, CWEs: a.CWEs}
		for _, c := range a.CVEs {
			info.CVEs = append(info.CVEs, banco.CVE{ID: c.ID, Sev: c.Sev, Resumo: c.Resumo, CVSS: c.CVSS})
		}
		v.add(a.ID, a.URL, a.Evidencia, info, nil)
	}
	switch {
	case !v.reteste():
		if v.pf.Nuclei != nil && !*v.pf.Nuclei {
			return
		}
		usou := Nuclei(v.ctx, v.inicio.String(), cab, add, "")
		v.usouNuclei = &usou
	case strings.HasPrefix(v.so, vIdNuclei):
		alvo := v.inicio.String()
		if len(v.itensURL) > 0 {
			alvo = v.itensURL[0]
		}
		Nuclei(v.ctx, alvo, cab, add, strings.TrimPrefix(v.so, vIdNuclei))
	}
}
