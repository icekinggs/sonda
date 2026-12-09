package servidor

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Integrações (chaves do pipeline), configurações, auditoria e a retenção dos detalhes (LGPD).

func init() {
	registrar(rotaIntegracoes, rotaConfiguracoes, rotaAuditoria)
	// Retenção: 90 segundos depois de subir e uma vez por dia.
	rotinasExtras = append(rotinasExtras, func(ctx context.Context, s *Servidor) {
		espera := time.NewTimer(90 * time.Second)
		defer espera.Stop()
		select {
		case <-ctx.Done():
			return
		case <-espera.C:
		}
		s.r3AplicarRetencao(time.Now())
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.r3AplicarRetencao(time.Now())
			}
		}
	})
}

// ---------- Integrações ----------

func rotaIntegracoes(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/integracoes" && p.Caminho != "/integracoes/revogar" {
		return false
	}
	d, f := s.D, p.F
	base := s.r3BaseDe(p.Req)
	tela := func(c telas.Ctx, status int, novo *telas.ChaveNova) {
		s.r3Tela(w, status, func() string {
			return telas.TelaIntegracoes(c, telas.OpcoesIntegracoes{Tokens: d.Preferencias.Integracoes, Sistemas: d.Sistemas, Base: base, Novo: novo})
		})
	}
	if f == nil {
		if p.Caminho == "/integracoes" {
			tela(p.C, 200, nil)
		} else {
			s.Ir(w, "/integracoes")
		}
		return true
	}
	if p.Caminho == "/integracoes/revogar" {
		d.Mu.Lock()
		nome, achou := "", false
		for i, t := range d.Preferencias.Integracoes {
			if t.ID == f.Get("id") {
				nome, achou = t.Nome, true
				d.Preferencias.Integracoes = append(d.Preferencias.Integracoes[:i:i], d.Preferencias.Integracoes[i+1:]...)
				break
			}
		}
		d.Mu.Unlock()
		if achou {
			d.SalvarPreferencias()
			d.Auditar(p.U.Login, "integracao_revogada", nome, p.IP)
		}
		s.Ir(w, "/integracoes?ok=revogada")
		return true
	}
	nome := umaLinha(f.Get("nome"), 60)
	sistemaID := r3UUIDOuVazio(f.Get("sistema"))
	form := map[string]string{"nome": nome, "sistema": sistemaID}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400, nil); return true }
	if nome == "" {
		return erro("Dê um nome à chave.")
	}
	d.Mu.RLock()
	repetido := false
	for _, t := range d.Preferencias.Integracoes {
		repetido = repetido || strings.ToLower(t.Nome) == strings.ToLower(nome)
	}
	var sis *banco.Sistema
	if sistemaID != "" {
		sis = r3Sistema(d, sistemaID)
	}
	n := len(d.Preferencias.Integracoes)
	d.Mu.RUnlock()
	if repetido {
		return erro("Já existe uma chave com esse nome.")
	}
	if sistemaID != "" && sis == nil {
		return erro("Escolha um sistema cadastrado.")
	}
	if n >= 50 {
		return erro("Limite de 50 chaves. Revogue as que não usa mais.")
	}
	b := make([]byte, 32)
	rand.Read(b)
	chave := "sonda_" + base64.RawURLEncoding.EncodeToString(b)
	d.Mu.Lock()
	d.Preferencias.Integracoes = append(d.Preferencias.Integracoes, banco.Integracao{ID: banco.NovoID(), Nome: nome, SistemaID: sistemaID, Hash: hashSessao(chave), CriadoEm: banco.AgoraISO(), Por: p.U.Login})
	d.Mu.Unlock()
	d.SalvarPreferencias()
	alvo := "todos os sistemas"
	if sis != nil {
		d.Mu.RLock()
		alvo = sis.Nome
		d.Mu.RUnlock()
	}
	d.Auditar(p.U.Login, "integracao_criada", nome+": "+alvo, p.IP)
	tela(p.C, 200, &telas.ChaveNova{Nome: nome, Chave: chave})
	return true
}

// ---------- Configurações ----------

var r3Prazos = [][2]string{{"crítica", "critica"}, {"alta", "alta"}, {"média", "media"}, {"baixa", "baixa"}}

// r3TextoPrazos: "crítica 7, alta 30, média 90, baixa 180" (quem chama segura a trava).
func r3TextoPrazos(pz map[string]int) string {
	var p []string
	for _, k := range r3Prazos {
		p = append(p, k[0]+" "+strconv.Itoa(pz[k[0]]))
	}
	return strings.Join(p, ", ")
}

func rotaConfiguracoes(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/configuracoes" && p.Caminho != "/configuracoes/prazos-sugeridos" {
		return false
	}
	d, f := s.D, p.F
	tela := func(c telas.Ctx, status int) {
		s.r3Tela(w, status, func() string {
			n := 0
			for _, u := range d.Usuarios {
				if u.Ativo {
					n++
				}
			}
			resumo := telas.ResumoConfiguracoes{Usuarios: &n, HTTPS: s.HTTPS, Porta: d.Config.Porta, Avisos: []string{}}
			if av := d.Preferencias.Avisos; av != nil {
				for _, k := range [][2]string{{"email", "e-mail"}, {"teams", "Teams"}, {"telegram", "Telegram"}} {
					if c := r3Canal(av, k[0]); c != nil && c.Ativo {
						resumo.Avisos = append(resumo.Avisos, k[1])
					}
				}
			}
			if ch := d.Preferencias.Chamados; ch != nil {
				resumo.Chamados = ch.Tipo
			}
			return telas.TelaConfiguracoes(&c, resumo)
		})
	}
	if f == nil {
		if p.Caminho == "/configuracoes" {
			tela(p.C, 200)
		} else {
			s.Ir(w, "/configuracoes")
		}
		return true
	}
	// Só volta os prazos: nome da empresa e fuso ficam como estão.
	if p.Caminho == "/configuracoes/prazos-sugeridos" {
		d.Mu.Lock()
		for k, v := range banco.PrazosPadrao {
			d.Preferencias.Prazos[k] = v
		}
		texto := r3TextoPrazos(d.Preferencias.Prazos)
		d.Mu.Unlock()
		d.SalvarPreferencias()
		d.Auditar(p.U.Login, "config_alterada", "Prazos (dias) de volta aos sugeridos: "+texto, p.IP)
		tela(r3Ctx(p, "Prazos de volta aos sugeridos.", "", nil), 200)
		return true
	}
	form := map[string]string{}
	for _, k := range []string{"empresa", "fuso", "exigirDuasEtapas", "retencao", "prazo-critica", "prazo-alta", "prazo-media", "prazo-baixa"} {
		form[k] = cortarJS(f.Get(k), 100)
	}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400); return true }
	d.Mu.RLock()
	antes := d.Preferencias.Empresa
	prazosAntes := r3TextoPrazos(d.Preferencias.Prazos)
	exigiaAntes := d.Preferencias.ExigirDuasEtapas
	fusoAntes := d.Preferencias.Fuso
	retencaoAntes := 0
	if d.Preferencias.Retencao != nil {
		retencaoAntes = d.Preferencias.Retencao.Meses
	}
	d.Mu.RUnlock()
	prazos := map[string]int{}
	for _, k := range r3Prazos {
		n, ok := r3Inteiro(r3Num(f.Get("prazo-" + k[1])))
		if !f.Has("prazo-"+k[1]) || !ok || n < 1 || n > 3650 {
			return erro("Cada prazo precisa ser um número inteiro de dias, entre 1 e 3650.")
		}
		prazos[k[0]] = n
	}
	exigir := f.Get("exigirDuasEtapas") == "1"
	if exigir && !exigiaAntes && (p.U.DuasEtapas == nil || !p.U.DuasEtapas.Ativo) {
		return erro("Ligue a verificação em duas etapas na sua conta antes de exigir dos outros.")
	}
	fuso := f.Get("fuso")
	if fuso != "" && fuso != banco.FusoServidor() {
		ok := false
		for _, x := range banco.Fusos {
			ok = ok || x[0] == fuso
		}
		if !ok {
			return erro("Escolha um fuso horário da lista.")
		}
	}
	if fuso != fusoAntes {
		d.Mu.Lock()
		d.Preferencias.Fuso = fuso
		d.Mu.Unlock()
		d.Auditar(p.U.Login, "config_alterada", "Fuso horário: "+d.FusoAtual(), p.IP)
	}
	if exigir != exigiaAntes {
		d.Mu.Lock()
		d.Preferencias.ExigirDuasEtapas = exigir
		d.Mu.Unlock()
		t := "opcional"
		if exigir {
			t = "exigida de todos"
		}
		d.Auditar(p.U.Login, "config_alterada", "Verificação em duas etapas "+t, p.IP)
	}
	retTxt := f.Get("retencao")
	if retTxt == "" {
		retTxt = "0"
	}
	meses, ok := r3Inteiro(r3Num(retTxt))
	if !ok || !r3Contem([]string{"0", "6", "12", "24", "36"}, strconv.Itoa(meses)) {
		return erro("Escolha por quanto tempo guardar os detalhes na lista.")
	}
	if meses != retencaoAntes {
		d.Mu.Lock()
		if d.Preferencias.Retencao == nil {
			d.Preferencias.Retencao = &banco.Retencao{}
		}
		d.Preferencias.Retencao.Meses = meses
		d.Mu.Unlock()
		t := "guardados para sempre"
		if meses != 0 {
			t = "guardados por " + strconv.Itoa(meses) + " meses"
		}
		d.Auditar(p.U.Login, "config_alterada", "Detalhes das varreduras: "+t, p.IP)
	}
	d.Mu.Lock()
	for k, v := range prazos {
		d.Preferencias.Prazos[k] = v
	}
	d.Preferencias.Empresa = nomeEmpresa(f.Get("empresa"))
	empresa := d.Preferencias.Empresa
	prazosDepois := r3TextoPrazos(d.Preferencias.Prazos)
	d.Mu.Unlock()
	d.SalvarPreferencias()
	if meses != 0 && meses != retencaoAntes {
		if n := s.r3AplicarRetencao(time.Now()); n > 0 {
			t := strconv.Itoa(n) + " varreduras antigas perderam"
			if n == 1 {
				t = "1 varredura antiga perdeu"
			}
			tela(r3Ctx(p, "Configurações salvas. "+t+" os detalhes agora.", "", nil), 200)
			return true
		}
	}
	if prazosAntes != prazosDepois {
		d.Auditar(p.U.Login, "config_alterada", "Prazos (dias): "+prazosDepois, p.IP)
	}
	if antes != empresa {
		d.Auditar(p.U.Login, "config_alterada", `Empresa: "`+antes+`" → "`+empresa+`"`, p.IP)
	}
	tela(r3Ctx(p, "Configurações salvas.", "", nil), 200)
	return true
}

// ---------- Retenção (LGPD) ----------
// Varredura mais velha que o prazo perde evidências, endereços e parâmetros. Fica só um registro por tipo de
// falha, que é o que a evolução, o tempo de correção e as notas usam. A última concluída de cada sistema fica inteira.

func (s *Servidor) r3AplicarRetencao(agora time.Time) int {
	d := s.D
	lista := d.ListaVarreduras()
	d.Mu.Lock()
	r := d.Preferencias.Retencao
	if r == nil || r.Meses == 0 {
		d.Mu.Unlock()
		return 0
	}
	meses := r.Meses
	limite := float64(agora.UnixMilli()) - float64(meses)*30*864e5
	ultimas := map[string]bool{}
	for _, sis := range d.Sistemas {
		for _, v := range lista {
			if v.SistemaID == sis.ID && v.Situacao == "concluída" {
				ultimas[v.ID] = true
				break
			}
		}
	}
	var mudadas []*banco.Varredura
	for _, v := range d.Varreduras {
		ini := r3LerISO(v.Inicio)
		if v.Enxugada != "" || v.Situacao == "rodando" || ultimas[v.ID] || !ini.IsZero() && float64(ini.UnixMilli()) >= limite {
			continue
		}
		vistos := map[string]bool{}
		novos := []banco.Achado{}
		for _, a := range v.Achados {
			if vistos[a.ID] {
				continue
			}
			vistos[a.ID] = true
			novos = append(novos, banco.Achado{ID: a.ID, URL: "", Evidencia: "", Apagado: true, Info: a.Info})
		}
		v.Achados = novos
		v.Enxugada = banco.ISO(agora)
		mudadas = append(mudadas, v)
	}
	r.Ultima = banco.ISO(agora)
	d.Mu.Unlock()
	for _, v := range mudadas {
		d.SalvarVarredura(v)
	}
	d.SalvarPreferencias()
	if n := len(mudadas); n > 0 {
		d.Auditar("retencao", "varreduras_enxugadas", r3Plural(n, "varredura", "varreduras")+" com mais de "+strconv.Itoa(meses)+" meses: evidências e endereços apagados", "")
	}
	return len(mudadas)
}

// ---------- Auditoria ----------

var (
	reSoMinusculas = regexp.MustCompile(`[^a-z]`)
	reSoPeriodo    = regexp.MustCompile(`[^0-9dh]`)
	reSoDigitos    = regexp.MustCompile(`[^0-9]`)
)

func rotaAuditoria(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/auditoria" && p.Caminho != "/auditoria/exportar" || p.F != nil {
		return false
	}
	d := s.D
	q := p.Req.URL.Query()
	filtro := telas.FiltroAuditoria{
		Busca:   cortarJS(strings.TrimSpace(q.Get("busca")), 80),
		Pessoa:  cortarJS(q.Get("pessoa"), 40),
		Acao:    reSoMinusculas.ReplaceAllString(q.Get("acao"), ""),
		Periodo: reSoPeriodo.ReplaceAllString(q.Get("periodo"), ""),
		Pagina:  cortarJS(reSoDigitos.ReplaceAllString(q.Get("pagina"), ""), 6),
	}
	registros := d.Auditoria.Ler(50000)
	if p.Caminho == "/auditoria/exportar" {
		loc := s.r3Local()
		d.Mu.RLock()
		l := telas.FiltrarAuditoria(registros, filtro, d.Usuarios, time.Now())
		resumo := telas.ResumoFiltroAuditoria(filtro, d.Usuarios)
		csv := telas.AuditoriaCsv(l, d.Usuarios)
		d.Mu.RUnlock()
		det := strconv.Itoa(len(l)) + " registros"
		if resumo != "" {
			det += " (" + resumo + ")"
		}
		d.Auditar(p.U.Login, "auditoria_exportada", det, p.IP)
		dia := time.Now().In(loc).Format("2006-01-02")
		s.Responder(w, 200, csv, [2]string{"Content-Type", "text/csv; charset=utf-8"}, [2]string{"Content-Disposition", `attachment; filename="sonda-auditoria-` + dia + `.csv"`}, [2]string{"Cache-Control", "no-store"})
		return true
	}
	integridade := d.Auditoria.Conferir()
	s.r3Tela(w, 200, func() string {
		c := p.C
		return telas.TelaAuditoria(&c, registros, telas.OpcoesAuditoria{Filtro: filtro, Usuarios: d.Usuarios, Integridade: &integridade})
	})
	return true
}
