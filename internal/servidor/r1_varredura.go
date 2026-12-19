package servidor

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// Varreduras: começar (pela tela, pela agenda ou pela API), acompanhar, cancelar e, ao desligar,
// marcar como interrompida a que estava rodando.

// ---------- Ganchos para módulos ainda não portados ----------

// avisoAgendaNaoComecou: a varredura agendada não começou (limite, horário...). O recurso de avisos
// preenche: manda pelos canais ligados e ao responsável do sistema. nil = sem avisos (como sem avisos.js).
var avisoAgendaNaoComecou func(s *Servidor, sis *banco.Sistema, titulo string, linhas []string)

// ---------- Estado de cada servidor (o que está rodando) ----------

type r1Controle struct {
	ctx          context.Context
	cancelar     context.CancelFunc
	interrompida bool // a Sonda está desligando: o fim já foi gravado como "interrompida"
}

type r1Estado struct {
	mu          sync.Mutex
	rodando     map[string]*r1Controle // id da varredura → controle de cancelamento
	retestando  map[string]bool        // varredura+falha sendo testadas de novo
	novoSegredo map[string]string      // sessão → segredo sendo ligado (duas etapas)
	agendaUma   sync.Once
}

var r1Estados sync.Map // *Servidor → *r1Estado

func r1Est(s *Servidor) *r1Estado {
	if e, ok := r1Estados.Load(s); ok {
		return e.(*r1Estado)
	}
	e, _ := r1Estados.LoadOrStore(s, &r1Estado{rodando: map[string]*r1Controle{}, retestando: map[string]bool{}, novoSegredo: map[string]string{}})
	return e.(*r1Estado)
}

// varredurasRodando: quantas varreduras estão rodando agora (a restauração de backup e a troca de
// certificado esperam chegar a zero).
func varredurasRodando(s *Servidor) int {
	e := r1Est(s)
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.rodando)
}

func r1Rodando(s *Servidor, id string) *r1Controle {
	e := r1Est(s)
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rodando[id]
}

// ---------- Ajudantes (quem chama segura s.D.Mu) ----------

// r1Lista: todas as varreduras, da mais nova para a mais antiga (o lista() do JavaScript).
func r1Lista(d *banco.Dados) []*banco.Varredura {
	l := make([]*banco.Varredura, 0, len(d.Varreduras))
	for _, v := range d.Varreduras {
		l = append(l, v)
	}
	sort.SliceStable(l, func(a, b int) bool {
		if l[a].Inicio != l[b].Inicio {
			return l[a].Inicio > l[b].Inicio
		}
		return l[a].ID < l[b].ID
	})
	return l
}

// Quem começa as varreduras agendadas.
var r1Agenda = &banco.Usuario{ID: "agenda", Login: "agenda", Nome: "Agenda automática"}

// r1Nomes: id de quem iniciou → nome para mostrar (o nomes() do JavaScript).
func r1Nomes(d *banco.Dados) map[string]string {
	m := map[string]string{"agenda": r1Agenda.Nome, "retencao": "Retenção automática"}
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

func r1Sistema(d *banco.Dados, id string) *banco.Sistema {
	for _, x := range d.Sistemas {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// r1Local: o fuso da Sonda sem travar (quem chama segura s.D.Mu ou não precisa).
func r1Local(d *banco.Dados) *time.Location {
	nome := d.Preferencias.Fuso
	if nome == "" {
		nome = banco.FusoPadrao()
	}
	if l, err := time.LoadLocation(nome); err == nil {
		return l
	}
	return time.UTC
}

func r1LerISO(iso string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return time.Time{}
	}
	return t
}

// r1DataBR: o toLocaleDateString('pt-BR') ("09/12/2026").
func r1DataBR(d *banco.Dados, iso string) string {
	t := r1LerISO(iso).In(r1Local(d))
	return t.Format("02/01/2006")
}

// r1DataHoraBR: o toLocaleString('pt-BR') ("09/12/2026, 19:56:12").
func r1DataHoraBR(d *banco.Dados, t time.Time) string {
	return t.In(r1Local(d)).Format("02/01/2006, 15:04:05")
}

// r1Ancora: o id da falha como âncora do relatório (#f-...).
var r1ReAncora = regexp.MustCompile(`[^a-z0-9_-]+`)

func r1Ancora(fid string) string {
	return "f-" + r1ReAncora.ReplaceAllString(strings.ToLower(fid), "-")
}

// r1ParseInt: o parseInt(texto, 10) do JavaScript (0, false = NaN).
func r1ParseInt(t string) (int, bool) {
	t = strings.TrimLeft(t, " \t\n\r\v\f")
	i, neg := 0, false
	if i < len(t) && (t[i] == '+' || t[i] == '-') {
		neg = t[i] == '-'
		i++
	}
	ini := i
	n := 0
	for i < len(t) && t[i] >= '0' && t[i] <= '9' {
		if n < 1e9 {
			n = n*10 + int(t[i]-'0')
		}
		i++
	}
	if i == ini {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}

// r1Perfil: o perfil pedido, o do sistema ou o padrão.
func r1Perfil(pedido, doSistema string) (string, regras.Perfil) {
	r := regras.Atual()
	if p, ok := r.Perfis[pedido]; ok && pedido != "" {
		return pedido, p
	}
	if p, ok := r.Perfis[doSistema]; ok && doSistema != "" {
		return doSistema, p
	}
	if p, ok := r.Perfis["padrao"]; ok {
		return "padrao", p
	}
	if len(r.OrdemPerfis) > 0 {
		return r.OrdemPerfis[0], r.Perfis[r.OrdemPerfis[0]]
	}
	return "padrao", regras.Perfil{}
}

// r1LoginDe: o login automático do sistema com a senha aberta (o loginDe do JavaScript).
func r1LoginDe(d *banco.Dados, s *banco.Sistema) map[string]any {
	if s.Login == nil {
		return nil
	}
	senha, _ := d.Cofre.Decifrar(s.Login.Senha)
	var totp any
	if s.Login.Totp != "" {
		t, _ := d.Cofre.Decifrar(s.Login.Totp)
		totp = t
	}
	return map[string]any{"url": s.Login.URL, "usuario": s.Login.Usuario, "senha": senha, "totp": totp, "navegador": s.Login.Navegador}
}

// r1LoginDe2: o usuário comum (controle de acesso entre perfis).
func r1LoginDe2(d *banco.Dados, s *banco.Sistema) map[string]any {
	if s.Login == nil || s.Login2 == nil {
		return nil
	}
	senha, _ := d.Cofre.Decifrar(s.Login2.Senha)
	return map[string]any{"usuario": s.Login2.Usuario, "senha": senha}
}

var r1ReCabecalho = regexp.MustCompile(`^([A-Za-z0-9-]+):\s*(.+)$`)
var r1ReLinhas = regexp.MustCompile(`\r?\n`)

// ---------- Começar uma varredura ----------

// iniciarVarredura: confere o pedido, grava a varredura e põe o motor para rodar.
// f: sistema, caminho, cabecalhos, perfil, max, post, forca. Devolve a varredura ou a mensagem de erro.
func iniciarVarredura(s *Servidor, u *banco.Usuario, f url.Values, ip string, agendada bool) (*banco.Varredura, string) {
	d := s.D
	agora := time.Now()
	d.Mu.Lock()
	sis := r1Sistema(d, f.Get("sistema"))
	if sis == nil {
		d.Mu.Unlock()
		return nil, "Escolha um sistema cadastrado."
	}
	caminho := strings.TrimSpace(f.Get("caminho"))
	base, err1 := url.Parse(sis.URL + "/")
	rel, err2 := url.Parse(strings.TrimLeft(caminho, "/"))
	if err1 != nil || err2 != nil {
		d.Mu.Unlock()
		return nil, "Caminho inválido."
	}
	alvo := base.ResolveReference(rel).String()
	if !dentroDoSistema(alvo, sis.URL) {
		d.Mu.Unlock()
		d.Auditar(u.Login, "varredura_recusada", alvo, ip)
		return nil, "O caminho precisa ficar dentro do endereço do sistema."
	}
	if m := telas.Impedimento(sis, agora); m != "" {
		d.Mu.Unlock()
		return nil, m
	}
	cabecalhos := map[string]string{}
	for _, linha := range r1ReLinhas.Split(f.Get("cabecalhos"), -1) {
		if strings.TrimSpace(linha) == "" {
			continue
		}
		m := r1ReCabecalho.FindStringSubmatch(strings.TrimSpace(linha))
		if m == nil {
			d.Mu.Unlock()
			return nil, `Cabeçalho inválido: "` + cortarJS(linha, 40) + `". Use o formato Nome: valor.`
		}
		cabecalhos[m[1]] = m[2]
	}
	e := r1Est(s)
	e.mu.Lock()
	if n := len(e.rodando); n >= d.Config.MaxSimultaneas {
		e.mu.Unlock()
		d.Mu.Unlock()
		return nil, "Já há " + strconv.Itoa(n) + " varreduras rodando (limite " + strconv.Itoa(d.Config.MaxSimultaneas) + "). Espere uma terminar."
	}
	perfil, pf := r1Perfil(f.Get("perfil"), sis.Perfil)
	usarLogin := len(cabecalhos) == 0 && sis.Login != nil
	v := &banco.Varredura{ID: banco.NovoID(), Sistema: sis.Nome, SistemaID: sis.ID, Alvo: alvo, UsuarioID: u.ID, Inicio: banco.ISO(agora), Situacao: "rodando", Fase: "Começando",
		Achados: []banco.Achado{}, Logado: usarLogin || len(cabecalhos) > 0, Perfil: perfil, Agendada: agendada}
	ctx, cancelar := context.WithCancel(context.Background())
	ctl := &r1Controle{ctx: ctx, cancelar: cancelar}
	e.rodando[v.ID] = ctl
	e.mu.Unlock()
	d.Varreduras[v.ID] = v

	paginas := pf.Max
	if paginas == 0 {
		if n, ok := r1ParseInt(f.Get("max")); ok && n != 0 {
			paginas = n
		} else {
			paginas = 80
		}
	}
	paginas = min(max(paginas, 1), 500)
	op := OpcoesVarredura{Perfil: perfil, Alvo: alvo, Base: sis.URL, Navegador: "auto", Cabecalhos: cabecalhos, MaxPaginas: paginas, Inseguro: sis.Inseguro, Rede: sis.Rede}
	if usarLogin {
		op.Login, op.Login2 = r1LoginDe(d, sis), r1LoginDe2(d, sis)
	}
	if sis.OpenAPI != nil {
		op.OpenAPI = *sis.OpenAPI
	}
	if sis.Navegador {
		op.Navegador = true
	}
	if pf.Post != nil {
		op.TestarPost = *pf.Post
	} else {
		op.TestarPost = f.Get("post") == "1"
	}
	op.TestarForca = !(pf.Forca != nil && !*pf.Forca) && f.Get("forca") == "1"
	dv := diarioNovo(v.ID)
	op.AoProgredir = func(fase string, achados []banco.Achado) {
		d.Mu.Lock()
		v.Fase, v.Achados = fase, achados
		d.Mu.Unlock()
		dv.fase(fase)
	}
	op.AoPedir = dv.pedido
	logado := v.Logado
	d.Mu.Unlock()

	d.SalvarVarredura(v)
	extra := ""
	if logado {
		extra = " (com login)"
	}
	d.Auditar(u.Login, "varredura_iniciada", sis.Nome+": "+alvo+extra, ip)
	go r1Rodar(s, v, ctl, op)
	return v, ""
}

// r1Rodar: chama o motor e grava o fim (concluída, cancelada ou falhou).
func r1Rodar(s *Servidor, v *banco.Varredura, ctl *r1Controle, op OpcoesVarredura) {
	d := s.D
	var r map[string]any
	var err error
	if motorVarredura == nil {
		err = r1ErrMotorAusente
	} else {
		func() {
			defer func() {
				if p := recover(); p != nil {
					err = r1ErrPanico(p)
				}
			}()
			r, err = motorVarredura(ctl.ctx, op)
		}()
	}
	if err == nil && len(antesDeConcluir) > 0 {
		d.Mu.Lock()
		r1Mesclar(v, r)
		r = nil
		d.Mu.Unlock()
		for _, f := range antesDeConcluir {
			func() {
				defer func() { recover() }() // uma etapa extra nunca derruba a varredura
				f(ctl.ctx, s, v)
			}()
		}
	}
	e := r1Est(s)
	e.mu.Lock()
	delete(e.rodando, v.ID)
	interrompida := ctl.interrompida
	e.mu.Unlock()
	if interrompida { // a Sonda está desligando e já gravou como interrompida
		diarioFim(v.ID)
		return
	}
	d.Mu.Lock()
	switch {
	case err == nil:
		r1Mesclar(v, r)
		v.Situacao = "concluída"
	case ctl.ctx.Err() != nil:
		v.Situacao = "cancelada"
	default:
		v.Situacao, v.Erro = "falhou", err.Error()
	}
	ctl.cancelar()
	v.Fim = banco.AgoraISO()
	v.Fase = ""
	if v.Achados == nil {
		v.Achados = []banco.Achado{}
	}
	d.Mu.Unlock()
	diarioFim(v.ID)
	d.SalvarVarredura(v)
	terminouVarredura(s, v)
}

type r1ErroTexto string

func (e r1ErroTexto) Error() string { return string(e) }

const r1ErrMotorAusente = r1ErroTexto("O motor de varredura ainda não foi portado para esta versão.")

func r1ErrPanico(p any) error {
	if e, ok := p.(error); ok {
		return e
	}
	return r1ErroTexto("erro interno do motor de varredura")
}

// r1Mesclar: o Object.assign(v, r) do JavaScript (os campos que o motor devolve por cima da varredura).
func r1Mesclar(v *banco.Varredura, r map[string]any) {
	if len(r) == 0 {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return
	}
	for k, x := range r {
		if x == nil {
			delete(m, k)
			continue
		}
		if bx, err := json.Marshal(x); err == nil {
			m[k] = bx
		}
	}
	b, _ = json.Marshal(m)
	var nova banco.Varredura
	if json.Unmarshal(b, &nova) == nil {
		*v = nova
	}
}

// ---------- Agenda ----------

// r1IntervaloAgenda: a cada meio minuto; nos testes, SONDA_AGENDA_INTERVALO (milissegundos).
func r1IntervaloAgenda() time.Duration {
	if n, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv("SONDA_AGENDA_INTERVALO")), 64); err == nil && n > 0 {
		return time.Duration(n * float64(time.Millisecond))
	}
	return 30 * time.Second
}

func init() {
	rotinasExtras = append(rotinasExtras, func(ctx context.Context, s *Servidor) {
		t := time.NewTicker(r1IntervaloAgenda())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				verificarAgenda(s, time.Now())
			}
		}
	})
	aoDesligar = append(aoDesligar, r1Desligar)
}

// verificarAgenda: para a varredura que entrou no horário proibido ou na manutenção e começa as agendadas
// que chegaram na hora. Se a Sonda estava desligada na hora, roda assim que voltar (uma vez só).
func verificarAgenda(s *Servidor, agora time.Time) {
	d := s.D
	e := r1Est(s)
	d.Mu.Lock()
	e.mu.Lock()
	for id, ctl := range e.rodando {
		v := d.Varreduras[id]
		if v == nil || ctl.ctx.Err() != nil {
			continue
		}
		sis := r1Sistema(d, v.SistemaID)
		if sis == nil {
			continue
		}
		manut := telas.EmManutencao(sis, agora)
		if manut || telas.BloqueadoEm(sis, agora) {
			v.Motivo = "horario"
			if manut {
				v.Motivo = "manutencao"
			}
			ctl.cancelar()
		}
	}
	e.mu.Unlock()
	sistemas := append([]*banco.Sistema(nil), d.Sistemas...)
	d.Mu.Unlock()

	for _, sis := range sistemas {
		d.Mu.Lock()
		a := sis.Agenda
		if a == nil {
			d.Mu.Unlock()
			continue
		}
		if p := telas.ProximaDoSistema(sis); p != nil && p.After(agora) {
			d.Mu.Unlock()
			continue
		}
		if telas.Impedimento(sis, agora) != "" { // espera o horário proibido ou a manutenção acabar
			d.Mu.Unlock()
			continue
		}
		rodandoDele := false
		for _, v := range d.Varreduras {
			if v.SistemaID == sis.ID && v.Situacao == "rodando" {
				rodandoDele = true
				break
			}
		}
		if rodandoDele { // espera a que está rodando
			d.Mu.Unlock()
			continue
		}
		if varredurasRodando(s) >= d.Config.MaxSimultaneas { // tenta de novo na próxima volta
			d.Mu.Unlock()
			break
		}
		a.Ultima = banco.ISO(agora)
		paginas := a.Max
		if paginas == 0 {
			paginas = 80
		}
		post := ""
		if a.Post {
			post = "1"
		}
		d.Mu.Unlock()
		d.SalvarSistemas()
		_, erro := iniciarVarredura(s, r1Agenda, url.Values{"sistema": {sis.ID}, "caminho": {""}, "max": {strconv.Itoa(paginas)}, "post": {post}}, "", true)
		if erro != "" && avisoAgendaNaoComecou != nil {
			go avisoAgendaNaoComecou(s, sis, sis.Nome+": a varredura agendada não começou", []string{erro})
		}
	}
}

// r1Desligar: o que estava rodando fica como interrompido (para não ficar "rodando" para sempre).
func r1Desligar(s *Servidor) {
	d := s.D
	e := r1Est(s)
	e.mu.Lock()
	var ids []string
	for id, ctl := range e.rodando {
		ctl.interrompida = true
		ctl.cancelar()
		ids = append(ids, id)
	}
	e.mu.Unlock()
	for _, id := range ids {
		d.Mu.Lock()
		v := d.Varreduras[id]
		if v != nil {
			v.Situacao, v.Fim, v.Fase = "interrompida", banco.AgoraISO(), ""
		}
		d.Mu.Unlock()
		if v != nil {
			d.SalvarVarredura(v)
		}
	}
}
