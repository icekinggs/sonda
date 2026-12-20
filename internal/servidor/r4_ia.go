package servidor

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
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
	antesDeConcluir = append(antesDeConcluir, r4RevisaoNaVarredura)
}

// r4Cfg: a configuração com a chave aberta (só na hora de usar). ok=false se a IA está desligada.
func (s *Servidor) r4Cfg() (ia.Config, bool, bool) {
	d := s.D
	d.Mu.RLock()
	x := d.Preferencias.IA
	if x == nil {
		d.Mu.RUnlock()
		return ia.Config{}, false, false
	}
	c := ia.Config{Provedor: x.Provedor, Endereco: x.Endereco, Modelo: x.Modelo}
	cifrada, auto := x.Chave, x.Triagem
	d.Mu.RUnlock()
	if cifrada != "" {
		chave, err := d.Cofre.Decifrar(cifrada)
		if err != nil || chave == "" {
			return ia.Config{}, false, false
		}
		c.Chave = chave
	} else if !ia.Provedor(c.Provedor).SemChave {
		return ia.Config{}, false, false
	}
	return c, auto, true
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
		d.Auditar(quem, "ia_falhou", nome+": revisão: "+err.Error(), ip)
		return 0, err
	}
	em := banco.AgoraISO()
	duvidosa := map[string]bool{} // só Provável e Indício podem ser descartadas (Confirmada tem prova)
	for _, f := range falhas {
		duvidosa[f.ID] = f.Certeza == regras.CertezaProvavel || f.Certeza == regras.CertezaIndicio
	}
	descartadas := 0
	d.Mu.Lock()
	filtrar := d.Preferencias.IA != nil && d.Preferencias.IA.Filtrar
	if v.IA == nil {
		v.IA = &banco.AnaliseIA{}
	}
	if v.IA.Triagem == nil {
		v.IA.Triagem = map[string]*banco.OpiniaoIA{}
	}
	for id, o := range op {
		x := &banco.OpiniaoIA{Veredito: o.Veredito, Motivo: o.Motivo, Modelo: modelo, Em: em}
		if filtrar && duvidosa[id] && o.Veredito == ia.VereditoFalsoPositivo {
			x.Descartada = true
			descartadas++
		}
		v.IA.Triagem[id] = x
	}
	v.IA.Erro = ""
	d.Mu.Unlock()
	d.SalvarVarredura(v)
	det := nome + ": revisão de " + r3Plural(len(op), "falha", "falhas")
	if descartadas > 0 {
		det += ", " + r3Plural(descartadas, "descartada", "descartadas") + " como alarme falso"
	}
	d.Auditar(quem, "ia_usada", det+" ("+modelo+")", ip)
	return len(op), nil
}

// r4RevisaoNaVarredura: última etapa da varredura, com a IA ligada e a revisão automática marcada. Roda antes
// de a varredura ficar concluída, então relatório, avisos e chamados já saem revisados. Se a IA falhar, a
// varredura conclui do mesmo jeito e o erro aparece no relatório.
func r4RevisaoNaVarredura(ctxVarredura context.Context, s *Servidor, v *banco.Varredura) {
	cfg, auto, ok := s.r4Cfg()
	d := s.D
	d.Mu.RLock()
	var automaticas []string
	if ok {
		automaticas = append(automaticas, d.Preferencias.IA.Automaticas...)
	}
	d.Mu.RUnlock()
	if !ok || (!auto && len(automaticas) == 0) || !r4Ocupar(v.ID) {
		return
	}
	defer r4Liberar(v.ID)
	falhou := func(err error) {
		d.Mu.Lock()
		if v.IA == nil {
			v.IA = &banco.AnaliseIA{}
		}
		v.IA.Erro = err.Error()
		d.Mu.Unlock()
	}
	if auto {
		d.Mu.Lock()
		n := len(r4Duvidosas(v))
		if n > 0 {
			v.Fase = "Revisão pela IA"
		}
		d.Mu.Unlock()
		if n > 0 {
			d.SalvarVarredura(v)
			ctx, fim := context.WithTimeout(ctxVarredura, 5*time.Minute)
			_, err := s.r4Triagem(ctx, cfg, v, "sonda", "")
			fim()
			if err != nil {
				falhou(err)
			}
		}
	}
	for _, id := range automaticas {
		def, existe := telas.AnaliseIADe(id)
		if !existe || ctxVarredura.Err() != nil {
			continue
		}
		d.Mu.Lock()
		v.Fase = "IA: " + def.Titulo
		d.Mu.Unlock()
		d.SalvarVarredura(v)
		ctx, fim := context.WithTimeout(ctxVarredura, 4*time.Minute)
		err := s.r4Analise(ctx, cfg, v, def, "sonda", "")
		fim()
		if err != nil {
			falhou(err)
		}
	}
}

// r4Analise: roda uma análise (pronta ou própria) e grava na varredura.
func (s *Servidor) r4Analise(ctx context.Context, cfg ia.Config, v *banco.Varredura, def telas.AnaliseDef, quem, ip string) error {
	d := s.D
	d.Mu.RLock()
	dados, hosts, nome := r4DadosAnalise(v), r4Hosts(d, v), v.Sistema
	d.Mu.RUnlock()
	texto, modelo, err := ia.Analisar(ctx, cfg, def.Instrucoes, dados, hosts)
	if err != nil {
		d.Auditar(quem, "ia_falhou", nome+": "+def.Titulo+": "+err.Error(), ip)
		return err
	}
	d.Mu.Lock()
	if v.IA == nil {
		v.IA = &banco.AnaliseIA{}
	}
	if v.IA.Analises == nil {
		v.IA.Analises = map[string]*banco.TextoIA{}
	}
	v.IA.Analises[def.ID] = &banco.TextoIA{Texto: texto, Modelo: modelo, Em: banco.AgoraISO(), Por: quem}
	d.Mu.Unlock()
	d.SalvarVarredura(v)
	d.Auditar(quem, "ia_usada", nome+": "+def.Titulo+" ("+modelo+")", ip)
	return nil
}

// maxPerguntas: quantas perguntas livres cada varredura guarda (as mais antigas saem).
const maxPerguntas = 30

// r4DadosAnalise: o que as análises e a pergunta livre recebem (mascarado depois, em ia.Analisar).
// Chamar com d.Mu travado.
func r4DadosAnalise(v *banco.Varredura) map[string]any {
	grupos := telas.GruposAbertos(v)
	var falhas []map[string]any
	for i := range grupos {
		g := &grupos[i]
		f := r4Falha(g)
		x := map[string]any{"titulo": g.Info.Titulo, "gravidade": g.Info.Sev, "risco": g.Info.Risco, "locais": len(g.Itens), "exemplos": primeiros(f.Locais, 3)}
		if c := telas.CertezaDoGrupo(g); c != "" {
			x["certeza"] = c
		}
		if v.IA != nil && v.IA.Triagem[g.ID] != nil {
			x["revisaoIA"] = v.IA.Triagem[g.ID].Veredito
		}
		falhas = append(falhas, x)
		if len(falhas) >= 40 {
			break
		}
	}
	return map[string]any{"perfilDaVarredura": v.Perfil, "comLogin": v.Logado, "paginas": v.Paginas, "abertasPorGravidade": telas.ContagemAbertas(v),
		"falhas": falhas, "tecnologias": r4Tecnologias(telas.Agrupar(v.Achados)), "mapaDoSistema": v.Superficie}
}

// r4AcaoIA: os botões do relatório (/ia-explicar, /ia-resumo, /ia-triagem). Responde na hora (leva até um minuto).
func (s *Servidor) r4AcaoIA(w http.ResponseWriter, p *Pedido, v *banco.Varredura, acao string) {
	d, u := s.D, p.U
	erro := func(status int, m string) {
		c := p.C
		c.Erro = m
		s.r1Relatorio(w, status, c, v)
	}
	if acao == "/ia-manter" {
		s.r4Manter(w, p, v)
		return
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
	case "/ia-analise":
		def, existe := telas.AnaliseIADe(p.F.Get("analise"))
		if !existe {
			s.Ir(w, "/varreduras/"+v.ID)
			return
		}
		if err := s.r4Analise(ctx, cfg, v, def, u.Login, p.IP); err != nil {
			erro(502, def.Titulo+": a IA não respondeu: "+err.Error()+".")
			return
		}
		s.Ir(w, "/varreduras/"+v.ID+"?ok=ia#analise-"+def.ID)

	case "/ia-pergunta":
		q := strings.TrimSpace(strings.ReplaceAll(p.F.Get("pergunta"), "\r", ""))
		if tamanhoJS(q) < 5 || tamanhoJS(q) > 1000 {
			erro(400, "Escreva uma pergunta de 5 a 1000 letras.")
			return
		}
		d.Mu.RLock()
		dados, hosts, nome := r4DadosAnalise(v), r4Hosts(d, v), v.Sistema
		d.Mu.RUnlock()
		texto, modelo, err := ia.Analisar(ctx, cfg, "Responda à pergunta da equipe sobre esta varredura. Se os dados não bastarem para responder, diga o que falta.\n\nPergunta: "+q, dados, hosts)
		if err != nil {
			d.Auditar(u.Login, "ia_falhou", nome+": pergunta: "+err.Error(), p.IP)
			erro(502, "A resposta não veio: "+err.Error()+".")
			return
		}
		d.Mu.Lock()
		if v.IA == nil {
			v.IA = &banco.AnaliseIA{}
		}
		v.IA.Perguntas = append(v.IA.Perguntas, banco.PerguntaIA{Pergunta: q, Texto: texto, Modelo: modelo, Em: banco.AgoraISO(), Por: u.Login})
		if len(v.IA.Perguntas) > maxPerguntas {
			v.IA.Perguntas = v.IA.Perguntas[len(v.IA.Perguntas)-maxPerguntas:]
		}
		n := len(v.IA.Perguntas)
		d.Mu.Unlock()
		d.SalvarVarredura(v)
		d.Auditar(u.Login, "ia_usada", nome+": pergunta livre ("+modelo+")", p.IP)
		s.Ir(w, "/varreduras/"+v.ID+"?ok=ia#pergunta-"+strconv.Itoa(n))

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

// r4Manter: "Manter no relatório" numa falha que a IA descartou (funciona com a IA desligada também).
func (s *Servidor) r4Manter(w http.ResponseWriter, p *Pedido, v *banco.Varredura) {
	d, u := s.D, p.U
	fid := p.F.Get("falha")
	d.Mu.Lock()
	var o *banco.OpiniaoIA
	if v.IA != nil {
		o = v.IA.Triagem[fid]
	}
	if o != nil && o.Descartada && o.MantidaPor == "" {
		o.MantidaPor, o.MantidaEm = u.Login, banco.AgoraISO()
	} else {
		o = nil
	}
	titulo := fid
	for _, g := range telas.Agrupar(v.Achados) {
		if g.ID == fid {
			titulo = g.Info.Titulo
		}
	}
	d.Mu.Unlock()
	if o != nil {
		d.SalvarVarredura(v)
		d.Auditar(u.Login, "ia_mantida", v.Sistema+": "+titulo+" volta ao relatório (a IA tinha descartado)", p.IP)
	}
	s.Ir(w, "/varreduras/"+v.ID+"#"+r1Ancora(fid))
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
	var automaticas []string
	for _, id := range f.Campos["auto"] {
		if _, existe := telas.AnaliseIADe(id); existe && !contemTexto(automaticas, id) {
			automaticas = append(automaticas, id)
		}
	}
	form := map[string]string{"auto": strings.Join(automaticas, ","), "provedor": umaLinha(f.Get("provedor"), 40), "endereco": strings.TrimSpace(umaLinha(f.Get("endereco"), 300)), "modelo": strings.TrimSpace(umaLinha(f.Get("modelo"), 120)), "triagem": umaLinha(f.Get("triagem"), 2), "filtrar": umaLinha(f.Get("filtrar"), 2)}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400); return true }
	switch f.Get("acao") {
	case "propria-nova", "propria-remover":
		d.Mu.Lock()
		x := d.Preferencias.IA
		msg, det := "", ""
		if x == nil {
			d.Mu.Unlock()
			return erro("Ligue a IA antes de criar análises.")
		}
		if f.Get("acao") == "propria-nova" {
			titulo := strings.TrimSpace(umaLinha(f.Get("titulo"), 80))
			instr := strings.TrimSpace(strings.ReplaceAll(f.Get("instrucoes"), "\r", ""))
			switch {
			case tamanhoJS(titulo) < 3:
				d.Mu.Unlock()
				return erro("Dê um nome à análise (3 letras ou mais).")
			case tamanhoJS(instr) < 20 || tamanhoJS(instr) > 3000:
				d.Mu.Unlock()
				return erro("Descreva o que a IA deve fazer (de 20 a 3000 letras).")
			case len(x.Proprias) >= 20:
				d.Mu.Unlock()
				return erro("Limite de 20 análises próprias. Apague alguma antes.")
			}
			x.Proprias = append(x.Proprias, banco.AnaliseIAPropria{ID: "p-" + banco.NovoID()[:8], Titulo: titulo, Instrucoes: instr})
			msg, det = "Análise criada: "+titulo+". Ela já aparece como botão nos relatórios.", "Análise própria criada: "+titulo
		} else {
			id := f.Get("id")
			for i, a := range x.Proprias {
				if a.ID == id {
					x.Proprias = append(x.Proprias[:i], x.Proprias[i+1:]...)
					msg, det = "Análise apagada: "+a.Titulo+".", "Análise própria apagada: "+a.Titulo
					break
				}
			}
			var auto []string
			for _, a := range x.Automaticas {
				if a != id {
					auto = append(auto, a)
				}
			}
			x.Automaticas = auto
		}
		d.Mu.Unlock()
		if det != "" {
			d.SalvarPreferencias()
			d.Auditar(p.U.Login, "ia_configurada", det, p.IP)
		}
		tela(r3Ctx(p, msg, "", nil), 200)
		return true
	}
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
	prov, ok := regras.ServicosExternos().IA.ProvedorIADe(form["provedor"])
	if !ok {
		return erro("Escolha um dos provedores da lista.")
	}
	endereco := strings.TrimRight(form["endereco"], "/")
	if endereco == prov.URL {
		endereco = ""
	}
	if prov.Protocolo == regras.ProtocoloAnthropic {
		endereco = ""
	} else if endereco == "" && prov.URL == "" {
		return erro("Informe o endereço da API (algo como https://ia.empresa.com.br/v1).")
	}
	if endereco != "" {
		if err := ia.EnderecoValido(endereco); err != nil {
			return erro("Endereço da API: " + err.Error() + ".")
		}
	}
	modelo := form["modelo"]
	if modelo != "" && !ia.ModeloValido(modelo) {
		return erro("Nome de modelo inválido. Use o nome exato que o provedor mostra (ex.: " + prov.Modelo + ").")
	}
	d.Mu.RLock()
	ant := banco.ConfigIA{}
	if d.Preferencias.IA != nil {
		ant = *d.Preferencias.IA
	}
	d.Mu.RUnlock()
	if ant.Provedor == "" && ant.Chave != "" {
		ant.Provedor = regras.ProtocoloAnthropic
	}
	mesmo := ant.Provedor == prov.ID && ant.Endereco == endereco
	nova := strings.TrimSpace(f.Get("chave"))
	if tamanhoJS(nova) > 300 || reEspacoJS.MatchString(nova) {
		return erro("Chave inválida.")
	}
	chave := ""
	if mesmo {
		chave = ant.Chave // a chave salva só vale para o mesmo provedor e endereço
	}
	if nova != "" {
		chave = d.Cofre.Cifrar(nova)
	}
	if chave == "" && !prov.SemChave {
		if ant.Chave != "" && !mesmo {
			return erro("Mudou o provedor ou o endereço: informe a chave de novo.")
		}
		return erro("Informe a chave da API.")
	}
	modelos := []string(nil)
	if mesmo {
		modelos = ant.Modelos
	}
	proprias := ant.Proprias
	cfg := &banco.ConfigIA{Provedor: prov.ID, Endereco: endereco, Chave: chave, Modelo: modelo, Modelos: modelos, Triagem: form["triagem"] == "1" || form["filtrar"] == "1", Filtrar: form["filtrar"] == "1", Automaticas: automaticas, Proprias: proprias, Por: p.U.Login, Em: banco.AgoraISO()}
	d.Mu.Lock()
	d.Preferencias.IA = cfg
	d.Mu.Unlock()
	d.SalvarPreferencias()
	nomeModelo := modelo
	if nomeModelo == "" && prov.Protocolo == regras.ProtocoloAnthropic {
		nomeModelo = ia.ModeloPadrao()
	}
	det := "Ligada: " + prov.Nome
	if endereco != "" {
		det += " em " + endereco
	}
	if nomeModelo != "" {
		det += ", " + nomeModelo
	}
	if cfg.Filtrar {
		det += "; revisa cada varredura e tira alarmes falsos"
	} else if cfg.Triagem {
		det += "; revisa cada varredura"
	}
	if len(automaticas) > 0 {
		det += "; análises em toda varredura: " + strings.Join(automaticas, ", ")
	}
	if nova != "" {
		det += "; chave nova"
	}
	d.Auditar(p.U.Login, "ia_configurada", det, p.IP)
	if f.Get("testar") == "1" {
		c, _, _ := s.r4Cfg()
		ctx, fim := context.WithTimeout(p.Req.Context(), time.Minute)
		defer fim()
		quem, lista, err := ia.Testar(ctx, c)
		if len(lista) > 0 {
			d.Mu.Lock()
			if d.Preferencias.IA == cfg {
				cfg.Modelos = lista
			}
			d.Mu.Unlock()
			d.SalvarPreferencias()
		}
		switch {
		case err == ia.ErrSemModelo && len(lista) > 0:
			tela(r3Ctx(p, "Salvo. O provedor respondeu e mostrou "+r3Plural(len(lista), "modelo", "modelos")+": escolha um no campo Modelo e salve de novo.", "", nil), 200)
		case err == ia.ErrSemModelo:
			tela(r3Ctx(p, "", "Salvo, mas falta o modelo: escreva o nome exato que o provedor usa.", nil), 400)
		case err != nil:
			tela(r3Ctx(p, "", "Salvo, mas o teste falhou: "+err.Error()+".", nil), 502)
		default:
			tela(r3Ctx(p, "Salvo. A IA respondeu ("+quem+").", "", nil), 200)
		}
		return true
	}
	if modelo == "" && prov.Protocolo != regras.ProtocoloAnthropic {
		tela(r3Ctx(p, "Salvo. Falta o modelo: use Salvar e testar para ver a lista do provedor.", "", nil), 200)
		return true
	}
	tela(r3Ctx(p, "Inteligência artificial salva.", "", nil), 200)
	return true
}

func contemTexto(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}
