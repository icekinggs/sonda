package servidor

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/ia"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Inteligência artificial (Sonda 2.2): configuração, botões do relatório e segunda opinião automática ----------

func init() {
	registrar(rotaIA)
	aoTerminarVarredura = append(aoTerminarVarredura, r4TriagemDoFim)
}

// r4Cfg: a configuração com a chave aberta (só na hora de usar). ok=false se a IA está desligada.
func (s *Servidor) r4Cfg() (ia.Config, bool, bool) {
	d := s.D
	d.Mu.RLock()
	x := d.Preferencias.IA
	if x == nil || x.Chave == "" {
		d.Mu.RUnlock()
		return ia.Config{}, false, false
	}
	cifrada, modelo, auto := x.Chave, x.Modelo, x.Triagem
	d.Mu.RUnlock()
	chave, err := d.Cofre.Decifrar(cifrada)
	if err != nil || chave == "" {
		return ia.Config{}, false, false
	}
	if !ia.ModeloValido(modelo) {
		modelo = ia.ModeloPadrao()
	}
	return ia.Config{Chave: chave, Modelo: modelo}, auto, true
}

// Um pedido de IA por varredura de cada vez (o botão apertado duas vezes não paga duas vezes).
var (
	r4OcupadoMu sync.Mutex
	r4Ocupado   = map[string]bool{}
)

func r4Ocupar(chave string) bool {
	r4OcupadoMu.Lock()
	defer r4OcupadoMu.Unlock()
	if r4Ocupado[chave] {
		return false
	}
	r4Ocupado[chave] = true
	return true
}

func r4Liberar(chave string) { r4OcupadoMu.Lock(); delete(r4Ocupado, chave); r4OcupadoMu.Unlock() }

// r4Hosts: os nomes do sistema, que a IA recebe como [sistema]. Chamar com d.Mu travado.
func r4Hosts(d *banco.Dados, v *banco.Varredura) []string {
	var l []string
	for _, e := range []string{v.Alvo} {
		if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
			l = append(l, u.Hostname())
		}
	}
	if sis := r3Sistema(d, v.SistemaID); sis != nil {
		if u, err := url.Parse(sis.URL); err == nil && u.Hostname() != "" {
			l = append(l, u.Hostname())
		}
	}
	return l
}

// r4Falha: o tipo de falha no formato que a IA recebe.
func r4Falha(g *telas.Grupo) ia.Falha {
	f := ia.Falha{ID: g.ID, Titulo: g.Info.Titulo, Gravidade: g.Info.Sev, Certeza: telas.CertezaDoGrupo(g), Risco: g.Info.Risco}
	for _, a := range g.Itens {
		f.Locais = append(f.Locais, a.URL)
		f.Evidencias = append(f.Evidencias, a.Evidencia)
	}
	return f
}

// r4Duvidosas: as falhas abertas que o motor não provou e que ainda não têm segunda opinião. Chamar com d.Mu travado.
func r4Duvidosas(v *banco.Varredura) []ia.Falha {
	var l []ia.Falha
	grupos := telas.GruposAbertos(v)
	for i := range grupos {
		g := &grupos[i]
		n := telas.CertezaDoGrupo(g)
		if n != regras.CertezaProvavel && n != regras.CertezaIndicio {
			continue
		}
		if v.IA != nil && v.IA.Triagem[g.ID] != nil {
			continue
		}
		l = append(l, r4Falha(g))
	}
	return l
}

// r4Triagem: pede a segunda opinião e grava na varredura. Devolve quantas falhas receberam veredito.
func (s *Servidor) r4Triagem(ctx context.Context, cfg ia.Config, v *banco.Varredura, quem, ip string) (int, error) {
	d := s.D
	d.Mu.RLock()
	falhas, hosts, nome := r4Duvidosas(v), r4Hosts(d, v), v.Sistema
	d.Mu.RUnlock()
	if len(falhas) == 0 {
		return 0, nil
	}
	op, modelo, err := ia.Triagem(ctx, cfg, falhas, hosts)
	if err != nil {
		d.Auditar(quem, "ia_falhou", nome+": segunda opinião: "+err.Error(), ip)
		return 0, err
	}
	em := banco.AgoraISO()
	d.Mu.Lock()
	if v.IA == nil {
		v.IA = &banco.AnaliseIA{}
	}
	if v.IA.Triagem == nil {
		v.IA.Triagem = map[string]*banco.OpiniaoIA{}
	}
	for id, o := range op {
		v.IA.Triagem[id] = &banco.OpiniaoIA{Veredito: o.Veredito, Motivo: o.Motivo, Modelo: modelo, Em: em}
	}
	v.IA.Erro = ""
	d.Mu.Unlock()
	d.SalvarVarredura(v)
	d.Auditar(quem, "ia_usada", nome+": segunda opinião sobre "+r3Plural(len(op), "falha", "falhas")+" ("+modelo+")", ip)
	return len(op), nil
}

// r4TriagemDoFim: fim de varredura concluída: segunda opinião automática, se ligada.
func r4TriagemDoFim(s *Servidor, v *banco.Varredura) {
	cfg, auto, ok := s.r4Cfg()
	d := s.D
	d.Mu.RLock()
	pular := !ok || !auto || v.Situacao != "concluída"
	d.Mu.RUnlock()
	if pular || !r4Ocupar(v.ID) {
		return
	}
	defer r4Liberar(v.ID)
	ctx, fim := context.WithTimeout(context.Background(), 5*time.Minute)
	defer fim()
	if _, err := s.r4Triagem(ctx, cfg, v, "sonda", ""); err != nil {
		d.Mu.Lock()
		if v.IA == nil {
			v.IA = &banco.AnaliseIA{}
		}
		v.IA.Erro = err.Error()
		d.Mu.Unlock()
		d.SalvarVarredura(v)
	}
}

// r4AcaoIA: os botões do relatório (/ia-explicar, /ia-resumo, /ia-triagem). Responde na hora (leva até um minuto).
func (s *Servidor) r4AcaoIA(w http.ResponseWriter, p *Pedido, v *banco.Varredura, acao string) {
	d, u := s.D, p.U
	erro := func(status int, m string) {
		c := p.C
		c.Erro = m
		s.r1Relatorio(w, status, c, v)
	}
	cfg, _, ok := s.r4Cfg()
	if !ok {
		erro(400, "A inteligência artificial está desligada. Um administrador liga em Inteligência artificial.")
		return
	}
	d.Mu.RLock()
	bloqueada := v.Situacao == "rodando" || v.Enxugada != ""
	d.Mu.RUnlock()
	if bloqueada {
		s.Ir(w, "/varreduras/"+v.ID)
		return
	}
	if !r4Ocupar(v.ID) {
		erro(409, "A IA já está trabalhando nesta varredura. Aguarde um pouco e recarregue.")
		return
	}
	defer r4Liberar(v.ID)
	ctx, fim := context.WithTimeout(p.Req.Context(), 4*time.Minute)
	defer fim()

	switch acao {
	case "/ia-triagem":
		if _, err := s.r4Triagem(ctx, cfg, v, u.Login, p.IP); err != nil {
			erro(502, "A segunda opinião não veio: "+err.Error()+".")
			return
		}
		s.Ir(w, "/varreduras/"+v.ID+"?ok=ia_triagem")

	case "/ia-explicar":
		fid := p.F.Get("falha")
		d.Mu.RLock()
		var g *telas.Grupo
		grupos := telas.Agrupar(v.Achados)
		for i := range grupos {
			if grupos[i].ID == fid {
				g = &grupos[i]
			}
		}
		var dados map[string]any
		if g != nil {
			f := r4Falha(g)
			dados = map[string]any{"titulo": f.Titulo, "gravidade": f.Gravidade, "certeza": f.Certeza, "risco": f.Risco, "correcaoGenerica": g.Info.Correcao,
				"locais": primeiros(f.Locais, 5), "evidencias": primeiros(f.Evidencias, 3), "tecnologias": r4Tecnologias(grupos)}
			if v.IA != nil && v.IA.Triagem[fid] != nil {
				dados["segundaOpiniao"] = v.IA.Triagem[fid].Motivo
			}
		}
		hosts, nome := r4Hosts(d, v), v.Sistema
		d.Mu.RUnlock()
		if g == nil {
			s.Ir(w, "/varreduras/"+v.ID)
			return
		}
		texto, modelo, err := ia.Escrever(ctx, cfg, ia.TextoExplicar, dados, hosts)
		if err != nil {
			d.Auditar(u.Login, "ia_falhou", nome+": explicar "+g.Info.Titulo+": "+err.Error(), p.IP)
			erro(502, "A explicação não veio: "+err.Error()+".")
			return
		}
		d.Mu.Lock()
		if v.IA == nil {
			v.IA = &banco.AnaliseIA{}
		}
		if v.IA.Explicacoes == nil {
			v.IA.Explicacoes = map[string]*banco.TextoIA{}
		}
		v.IA.Explicacoes[fid] = &banco.TextoIA{Texto: texto, Modelo: modelo, Em: banco.AgoraISO(), Por: u.Login}
		d.Mu.Unlock()
		d.SalvarVarredura(v)
		d.Auditar(u.Login, "ia_usada", nome+": explicação de "+g.Info.Titulo+" ("+modelo+")", p.IP)
		s.Ir(w, "/varreduras/"+v.ID+"?ok=ia#"+r1Ancora(fid))

	case "/ia-resumo":
		d.Mu.RLock()
		dados := r4DadosResumo(v)
		hosts, nome := r4Hosts(d, v), v.Sistema
		d.Mu.RUnlock()
		texto, modelo, err := ia.Escrever(ctx, cfg, ia.TextoResumo, dados, hosts)
		if err != nil {
			d.Auditar(u.Login, "ia_falhou", nome+": resumo: "+err.Error(), p.IP)
			erro(502, "O resumo não veio: "+err.Error()+".")
			return
		}
		d.Mu.Lock()
		if v.IA == nil {
			v.IA = &banco.AnaliseIA{}
		}
		v.IA.Resumo = &banco.TextoIA{Texto: texto, Modelo: modelo, Em: banco.AgoraISO(), Por: u.Login}
		d.Mu.Unlock()
		d.SalvarVarredura(v)
		d.Auditar(u.Login, "ia_usada", nome+": resumo para a diretoria ("+modelo+")", p.IP)
		s.Ir(w, "/varreduras/"+v.ID+"?ok=ia")

	default:
		s.Ir(w, "/varreduras/"+v.ID)
	}
}

func primeiros(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

// r4Tecnologias: o que a varredura viu do sistema (componentes e versões), para a correção ser da tecnologia certa.
func r4Tecnologias(grupos []telas.Grupo) []string {
	var l []string
	for _, g := range grupos {
		if strings.HasPrefix(g.ID, "componente:") || g.ID == "versao_exposta" {
			l = append(l, g.Info.Titulo)
			if g.ID == "versao_exposta" && len(g.Itens) > 0 {
				l = append(l, g.Itens[0].Evidencia)
			}
		}
	}
	return primeiros(l, 10)
}

// r4DadosResumo: o que o resumo para a diretoria recebe. Chamar com d.Mu travado.
func r4DadosResumo(v *banco.Varredura) map[string]any {
	grupos := telas.GruposAbertos(v)
	var falhas []map[string]any
	for i := range grupos {
		g := &grupos[i]
		x := map[string]any{"titulo": g.Info.Titulo, "gravidade": g.Info.Sev, "risco": g.Info.Risco, "locais": len(g.Itens)}
		if c := telas.CertezaDoGrupo(g); c != "" {
			x["certeza"] = c
		}
		if v.IA != nil && v.IA.Triagem[g.ID] != nil {
			x["segundaOpiniao"] = v.IA.Triagem[g.ID].Veredito
		}
		falhas = append(falhas, x)
		if len(falhas) >= 25 {
			break
		}
	}
	dados := map[string]any{"situacaoDaVarredura": v.Situacao, "abertasPorGravidade": telas.ContagemAbertas(v), "falhas": falhas}
	if ant := telas.AnteriorDe(v); ant != nil {
		agora := map[string]bool{}
		for _, a := range v.Achados {
			agora[a.ID] = true
		}
		antes := map[string]bool{}
		var corrigidas, novas []string
		for _, g := range telas.GruposAbertos(ant) {
			antes[g.ID] = true
			if !agora[g.ID] {
				corrigidas = append(corrigidas, g.Info.Titulo)
			}
		}
		for _, g := range grupos {
			if !antes[g.ID] {
				novas = append(novas, g.Info.Titulo)
			}
		}
		dados["desdeAAnterior"] = map[string]any{"corrigidas": corrigidas, "novas": novas}
	}
	return dados
}

// ---------- Tela Inteligência artificial ----------

func rotaIA(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/ia" {
		return false
	}
	d, f := s.D, p.F
	tela := func(c telas.Ctx, status int) {
		s.r3Tela(w, status, func() string { return telas.TelaIA(c, d.Preferencias.IA) })
	}
	if f == nil {
		tela(p.C, 200)
		return true
	}
	form := map[string]string{"modelo": umaLinha(f.Get("modelo"), 60), "triagem": umaLinha(f.Get("triagem"), 2)}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400); return true }
	if f.Get("desligar") == "1" {
		d.Mu.Lock()
		tinha := d.Preferencias.IA != nil
		d.Preferencias.IA = nil
		d.Mu.Unlock()
		if tinha {
			d.SalvarPreferencias()
			d.Auditar(p.U.Login, "ia_configurada", "Desligada (chave apagada)", p.IP)
		}
		tela(r3Ctx(p, "Inteligência artificial desligada. A chave foi apagada.", "", nil), 200)
		return true
	}
	modelo := form["modelo"]
	if !ia.ModeloValido(modelo) {
		return erro("Escolha um dos modelos da lista.")
	}
	d.Mu.RLock()
	ant := banco.ConfigIA{}
	if d.Preferencias.IA != nil {
		ant = *d.Preferencias.IA
	}
	d.Mu.RUnlock()
	nova := strings.TrimSpace(f.Get("chave"))
	if tamanhoJS(nova) > 300 || reEspacoJS.MatchString(nova) {
		return erro("Chave inválida.")
	}
	chave := ant.Chave
	if nova != "" {
		chave = d.Cofre.Cifrar(nova)
	}
	if chave == "" {
		return erro("Informe a chave da API da Anthropic.")
	}
	cfg := &banco.ConfigIA{Chave: chave, Modelo: modelo, Triagem: form["triagem"] == "1", Por: p.U.Login, Em: banco.AgoraISO()}
	d.Mu.Lock()
	d.Preferencias.IA = cfg
	d.Mu.Unlock()
	d.SalvarPreferencias()
	det := "Ligada com " + modelo
	if cfg.Triagem {
		det += "; segunda opinião automática"
	}
	if nova != "" {
		det += "; chave nova"
	}
	d.Auditar(p.U.Login, "ia_configurada", det, p.IP)
	if f.Get("testar") == "1" {
		c, _, _ := s.r4Cfg()
		ctx, fim := context.WithTimeout(p.Req.Context(), time.Minute)
		defer fim()
		quem, err := ia.Testar(ctx, c)
		if err != nil {
			tela(r3Ctx(p, "", "Salvo, mas o teste falhou: "+err.Error()+".", nil), 502)
		} else {
			tela(r3Ctx(p, "Salvo. A Anthropic respondeu ("+quem+").", "", nil), 200)
		}
		return true
	}
	tela(r3Ctx(p, "Inteligência artificial salva.", "", nil), 200)
	return true
}
