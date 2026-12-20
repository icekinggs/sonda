package motor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// Prefixos dos ids de falha que não estão no catálogo (texto próprio em Info).
const (
	vIdComponente = "componente:"
	vIdNuclei     = "nuclei:"
)

// varredura: o estado de uma chamada de Varrer.
type varredura struct {
	interna  bool
	redeUma  sync.Once
	ctx      context.Context
	op       OpcoesVarrer
	m        *regras.RegrasMotor
	cat      *regras.Conjunto
	pf       regras.Perfil
	lim      *Limite
	inicio   *url.URL
	origem   string
	https    bool
	prefixo  string
	marca    string
	login    *Credencial
	so       string // reteste: o id da falha
	itensURL []string

	mu      sync.Mutex // achados, chaves, fontes, sessão e contadores dos testes
	achados []banco.Achado
	chaves  map[string]bool
	fontes  map[string]bool

	pote       *vPote
	cookieFixo string
	outros     map[string]string

	loginMu    sync.Mutex // um login por vez
	sessao     *Sessao
	sessao2    *Sessao
	relogins   int
	passoUsado int64

	// Rastreamento (mexido só pelo roteiro, nunca ao mesmo tempo)
	maxPaginas       int
	fila             []string
	vistas           *vConjunto
	formas           *vConjunto
	pontos           []*vPonto
	idxPontos        map[string]int
	pastas           *vConjunto
	scripts          *vConjunto
	formasCsrf       *vConjunto
	paginasLogadas   []string
	tamLogadas       map[string]int
	cabecalhosVistos bool
	spaVisto         bool

	// Testes nos parâmetros
	cegos      int
	escutaUma  sync.Once
	escuta     *vEscuta
	nSsrf      int
	pendentes  []vSsrfPendente
	feitas     int
	totalTeste int

	// Precisão: testes de ataque enviados, barrados por firewall e alarmes descartados na confirmação
	enviados    int
	bloqueados  int
	descartados int
	firewall    string

	usouNuclei    *bool
	infoApi       *Sessao
	infoNavegador *Sessao
}

// Varrer: a varredura do sistema (ver OpcoesVarrer). Erro só se o endereço for inválido ou se o ctx for cancelado.
func Varrer(ctx context.Context, op OpcoesVarrer) (Resultado, error) {
	m := regras.Motor()
	inicio := vURL(op.Alvo, "")
	if inicio == nil {
		return Resultado{}, errors.New("Invalid URL")
	}
	if op.Base == "" {
		op.Base = op.Alvo
	}
	base := vURL(op.Base, "")
	if base == nil {
		return Resultado{}, errors.New("Invalid URL")
	}
	caminhoBase := vCaminho(base)
	prefixo := caminhoBase
	if !strings.HasSuffix(prefixo, "/") {
		prefixo += "/"
	}
	aleatorio := make([]byte, max(m.MarcaBytes, 1))
	rand.Read(aleatorio)
	v := &varredura{ctx: ctx, op: op, m: m, cat: regras.Atual(), inicio: inicio, origem: m3Origem(inicio), https: inicio.Scheme == "https",
		prefixo: prefixo, marca: m.Payloads.MarcaPrefixo + hex.EncodeToString(aleatorio), login: op.Login,
		chaves: map[string]bool{}, fontes: map[string]bool{}, pote: novoPote(), outros: map[string]string{},
		lim: Limitador(m.Limites.RequisicoesSimultaneas), maxPaginas: op.MaxPaginas,
		vistas: novoConjunto(), formas: novoConjunto(), idxPontos: map[string]int{}, pastas: novoConjunto(), scripts: novoConjunto(),
		formasCsrf: novoConjunto(), tamLogadas: map[string]int{}}
	if v.maxPaginas <= 0 {
		v.maxPaginas = 80
	}
	if p, ok := v.cat.Perfis[op.Perfil]; ok && op.Perfil != "" {
		v.pf = p
	} else {
		v.pf = v.cat.Perfis["padrao"]
	}
	if v.pf.Navegador != nil && !*v.pf.Navegador {
		v.op.Navegador = NavegadorNunca
	}
	for k, x := range op.Cabecalhos {
		if strings.EqualFold(k, vCabCookie) {
			v.cookieFixo = x
		} else {
			v.outros[k] = x
		}
	}
	if op.Reteste != nil {
		v.so = op.Reteste.ID
		visto := novoConjunto()
		for _, a := range op.Reteste.Itens {
			if m.Expressoes.URLAbsoluta.MatchString(a.URL) && visto.Por(a.URL) {
				v.itensURL = append(v.itensURL, a.URL)
			}
		}
	}

	if v.login != nil {
		if op.TestarForca {
			if err := v.fase(m.Msg("faseForcaBruta")); err != nil {
				return Resultado{}, err
			}
			v.forcaBruta()
			v.pote.Limpar()
		}
		if err := v.fase(m.Msg("faseLogin")); err != nil {
			return Resultado{}, err
		}
		s := v.entrar(v.login, v.pote, true)
		v.mu.Lock()
		v.sessao = &s
		v.mu.Unlock()
		if op.SoLogin {
			if err := ctx.Err(); err != nil {
				return Resultado{}, err
			}
			return Resultado{Sessao: &s}, nil
		}
	}
	if err := v.roteiro(); err != nil {
		return Resultado{}, err
	}
	if err := ctx.Err(); err != nil {
		return Resultado{}, err
	}
	return v.resultado(), nil
}

// quer: no reteste, só os testes da falha pedida.
func (v *varredura) quer(ids ...string) bool {
	if v.so == "" {
		return true
	}
	for _, id := range ids {
		if id == v.so {
			return true
		}
	}
	return false
}

func (v *varredura) reteste() bool { return v.op.Reteste != nil }

// dentro: o endereço é do sistema (mesma origem e dentro do caminho da base).
func (v *varredura) dentro(u *url.URL) bool {
	if u == nil || m3Origem(u) != v.origem {
		return false
	}
	p := vCaminho(u)
	return strings.HasPrefix(p, v.prefixo) || p+"/" == v.prefixo
}

func (v *varredura) dentroTexto(s string) bool { return v.dentro(vURL(s, "")) }

// fase: mostra o andamento; erro se a varredura foi cancelada.
func (v *varredura) fase(f string) error {
	if err := v.ctx.Err(); err != nil {
		return err
	}
	if v.op.AoProgredir != nil {
		v.mu.Lock()
		copia := append([]banco.Achado{}, v.achados...)
		v.mu.Unlock()
		v.op.AoProgredir(f, copia)
	}
	return nil
}

// add: um achado com a certeza padrão da falha (repetido = mesmo id, local e começo da evidência, ignorado).
func (v *varredura) add(id, local, evidencia string, info *banco.Info, ponto []byte) {
	v.addC(id, local, evidencia, info, ponto, "")
}

// addC: um achado com nível de certeza próprio ("" = o padrão da falha nas regras).
func (v *varredura) addC(id, local, evidencia string, info *banco.Info, ponto []byte, certeza string) {
	if certeza == "" {
		certeza = v.cat.CertezaDe(id)
	}
	lim := v.m.Limites
	k := id + "|" + local + "|" + vFatia16(evidencia, 0, lim.ChaveEvidencia)
	corte := lim.Evidencia
	if strings.HasPrefix(id, vIdComponente) {
		corte = lim.EvidenciaComponente
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.chaves[k] {
		return
	}
	v.chaves[k] = true
	v.achados = append(v.achados, banco.Achado{ID: id, URL: local, Evidencia: vFatia16(evidencia, 0, corte), Info: info, Ponto: ponto, Certeza: certeza})
}

// descartar: um alarme que não se repetiu na confirmação (não entra no relatório, só na contagem).
func (v *varredura) descartar() {
	v.mu.Lock()
	v.descartados++
	v.mu.Unlock()
}

// notarAtaque: conta um teste de ataque e se ele foi barrado por firewall (comparando com a resposta normal).
func (v *varredura) notarAtaque(base, r *Resposta) {
	pr := &v.m.Precisao
	barrado := false
	if r != nil {
		statusBase := 0
		corpoBase := ""
		if base != nil {
			statusBase, corpoBase = base.Status, base.Corpo
		}
		for _, s := range pr.StatusBloqueio {
			if r.Status == s && statusBase != s {
				barrado = true
			}
		}
		if ex := v.m.Expressoes.Bloqueio; !barrado && ex.Regexp != nil && ex.MatchString(r.Corpo) && !ex.MatchString(corpoBase) {
			barrado = true
		}
	}
	fw := ""
	if barrado {
		for _, f := range pr.Firewalls {
			if r.Cabecalho(f.Cabecalho) != "" {
				fw = f.Nome
				break
			}
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.enviados++
	if barrado {
		v.bloqueados++
		if v.firewall == "" {
			v.firewall = fw
		}
	}
}

// avaliarBloqueio: se o firewall barrou boa parte dos testes de ataque, o relatório avisa que está incompleto.
func (v *varredura) avaliarBloqueio() {
	pr := v.m.Precisao
	v.mu.Lock()
	env, bl, fw := v.enviados, v.bloqueados, v.firewall
	v.mu.Unlock()
	if v.reteste() || pr.BloqueioMinimo <= 0 || env < pr.BloqueioMinimo || float64(bl) < float64(env)*pr.BloqueioFracao {
		return
	}
	nomeFw := ""
	if fw != "" {
		nomeFw = v.m.Msg("bloqueadosFirewall", "nome", fw)
	}
	v.add("testes_bloqueados", v.origem, v.m.Msg("bloqueados", "bloqueados", strconv.Itoa(bl), "total", strconv.Itoa(env), "firewall", nomeFw), nil, nil)
}

// infoCom: o texto do catálogo com outra gravidade (e outro título, se não for "").
func (v *varredura) infoCom(id, sev, titulo string) *banco.Info {
	c := v.cat.Catalogo[id]
	i := &banco.Info{Sev: sev, Titulo: c.Titulo, Risco: c.Risco, Correcao: c.Correcao}
	if titulo != "" {
		i.Titulo = titulo
	}
	return i
}

// componente: componente com CVE ou sem suporte. O mesmo script de CDN em várias páginas conta uma vez só.
func (v *varredura) componente(c ComponenteAchado, local, visto, fonte string) {
	if fonte != "" {
		k := c.Chave + "|" + fonte
		v.mu.Lock()
		ja := v.fontes[k]
		v.fontes[k] = true
		v.mu.Unlock()
		if ja {
			return
		}
	}
	v.add(vIdComponente+c.Chave, local, EvidenciaComponente(c, visto), InfoComponente(c), nil)
}

func (v *varredura) sessaoOk() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sessao != nil && v.sessao.Ok
}

// esperar: dorme, mas acorda se cancelarem.
func (v *varredura) esperar(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-v.ctx.Done():
		return false
	}
}

// paralelo: faz todas as tarefas ao mesmo tempo (o Promise.all) e espera.
func paralelo(n int, f func(i int)) {
	var g sync.WaitGroup
	for i := 0; i < n; i++ {
		g.Add(1)
		go func() {
			defer g.Done()
			f(i)
		}()
	}
	g.Wait()
}

// roteiro: tudo depois do login.
func (v *varredura) roteiro() error {
	m := v.m
	// 1. HTTPS / certificado
	if err := v.fase(m.Msg("faseHttps")); err != nil {
		return err
	}
	v.conferirHttps()
	// Portas de banco de dados, acesso remoto e afins no servidor do sistema
	if v.quer("porta_exposta", "servico_sem_senha") {
		if err := v.fase(m.Msg("fasePortas")); err != nil {
			return err
		}
		for _, a := range ConferirPortas(v.ctx, v.inicio.Hostname(), v.op.Portas) {
			if !v.quer(a.ID) {
				continue
			}
			if a.ID == "porta_exposta" && v.redeInterna() {
				info := v.infoCom(a.ID, regras.Rede().Portas.SevRedeInterna, m.Msg("portaRedeInterna"))
				info.Risco = m.Msg("portaRedeInternaRisco")
				v.add(a.ID, v.origem, a.Evidencia, info, nil)
			} else {
				v.add(a.ID, v.origem, a.Evidencia, nil, nil)
			}
		}
	}
	// Nome do sistema apontando para serviço de nuvem que não existe mais
	if v.quer("subdominio_tomavel") {
		if t := RiscoTomada(v.ctx, v.inicio.Hostname(), v.op.DNS, v.op.Buscar); t != nil {
			var info *banco.Info
			if t.Sev != v.cat.Catalogo["subdominio_tomavel"].Sev {
				info = v.infoCom("subdominio_tomavel", t.Sev, "")
			}
			v.add("subdominio_tomavel", v.origem, t.Motivo, info, nil)
		}
	}
	// E-mail do domínio: SPF e DMARC (só consulta DNS). Não vale para sistema só da rede interna.
	if v.quer("email_sem_spf", "email_sem_dmarc") && !v.redeInterna() {
		if err := v.fase(m.Msg("faseEmail")); err != nil {
			return err
		}
		for _, a := range ConferirEmail(v.ctx, v.inicio.Hostname(), v.op.DNS) {
			if v.quer(a.ID) {
				var info *banco.Info
				if a.Sev != "" {
					info = v.infoCom(a.ID, a.Sev, "")
				}
				v.add(a.ID, v.origem, a.Evidencia, info, nil)
			}
		}
	}

	// 2. Rastreamento
	if err := v.prepararFila(); err != nil {
		return err
	}
	v.rastrear()
	if err := v.ctx.Err(); err != nil {
		return err
	}
	if !v.reteste() {
		if err := v.lerApi(); err != nil {
			return err
		}
		if err := v.usarNavegador(); err != nil {
			return err
		}
	}
	if err := v.controleDeAcesso(); err != nil {
		return err
	}

	// 3. Arquivos esquecidos, diagnóstico, listagem de pastas, CORS e métodos
	if err := v.fase(m.Msg("faseArquivos")); err != nil {
		return err
	}
	v.extras()
	if err := v.fase(m.Msg("faseJs")); err != nil {
		return err
	}
	v.arquivosJs()

	// 4. Testes ativos em cada parâmetro encontrado
	if err := v.testarParametros(); err != nil {
		return err
	}
	v.recuperacao()
	v.ssrfCego()
	v.avaliarBloqueio()

	// 5. Nuclei (opcional)
	if err := v.fase(m.Msg("faseNuclei")); err != nil {
		return err
	}
	v.rodarNuclei()
	return v.fase(m.Msg("faseFim"))
}

// resultado: o que a varredura devolve (no reteste, só os achados da falha pedida).
func (v *varredura) resultado() Resultado {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.reteste() {
		var so []banco.Achado
		for _, a := range v.achados {
			if a.ID == v.so {
				so = append(so, a)
			}
		}
		return Resultado{Achados: so, Sessao: v.sessao}
	}
	ordem := func(a banco.Achado) int {
		sev := ""
		if a.Info != nil {
			sev = a.Info.Sev
		} else if c, ok := v.cat.Catalogo[a.ID]; ok {
			sev = c.Sev
		}
		for i, g := range v.cat.Gravidades {
			if g == sev {
				return i
			}
		}
		return -1
	}
	achados := append([]banco.Achado{}, v.achados...)
	sort.SliceStable(achados, func(i, j int) bool { return ordem(achados[i]) < ordem(achados[j]) })
	r := Resultado{Achados: achados, Paginas: v.vistas.Tam(), Parametros: v.totalTeste, UsouNuclei: v.usouNuclei, Sessao: v.sessao,
		API: v.infoApi, Navegador: v.infoNavegador, temLogin2: v.op.Login2 != nil,
		Precisao: &banco.Precisao{Enviados: v.enviados, Bloqueados: v.bloqueados, Descartados: v.descartados, Firewall: v.firewall}}
	if v.op.Login2 != nil {
		r.Sessao2 = v.sessao2
	}
	r.Superficie = v.superficie()
	return r
}

// maxSuperficie: quantas entradas do mapa do sistema a varredura guarda.
const maxSuperficie = 200

// superficie: os pontos testados como "MÉTODO /caminho (nomes dos parâmetros)", sem host, sem valores, sem repetir.
// Chamar com v.mu travado.
func (v *varredura) superficie() []string {
	var l []string
	visto := map[string]bool{}
	for _, p := range v.pontos {
		u, err := url.Parse(p.URL)
		if err != nil {
			continue
		}
		caminho := u.EscapedPath()
		if caminho == "" {
			caminho = "/"
		}
		x := p.Metodo + " " + caminho
		if nomes := p.Params.nomes(); len(nomes) > 0 {
			x += " (" + strings.Join(nomes, ", ") + ")"
		}
		if p.JSON {
			x += " [JSON]"
		}
		if !visto[x] {
			visto[x] = true
			l = append(l, x)
			if len(l) >= maxSuperficie {
				break
			}
		}
	}
	return l
}
