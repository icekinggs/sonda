package servidor

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/chamados"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Chamados: Jira, GLPI e Azure DevOps ----------

func init() {
	registrar(rotaChamados)
	aoTerminarVarredura = append(aoTerminarVarredura, r3ChamadosDoFim)
	chamadosConfigurado = func(s *Servidor) bool { _, ok := s.r3CfgChamados(); return ok }
	abrirChamadoFalha = func(s *Servidor, v *banco.Varredura, fid, login, nome, ip, base string) (bool, error) {
		return s.r3AbrirChamadoDaFalha(v, fid, login, nome, ip, base, false)
	}
	comentarFalhaSumiu = func(s *Servidor, v *banco.Varredura, fid, quando string) { s.r3ComentarSumiu(v, fid, quando) }
}

// r3CfgChamados: a configuração com os segredos abertos (só na hora de usar). ok=false se não há.
func (s *Servidor) r3CfgChamados() (chamados.Config, bool) {
	d := s.D
	d.Mu.RLock()
	x := d.Preferencias.Chamados
	if x == nil || x.Tipo == "" {
		d.Mu.RUnlock()
		return chamados.Config{}, false
	}
	c := chamados.Config{Tipo: x.Tipo, URL: x.URL, Projeto: x.Projeto, TipoItem: x.TipoItem, Usuario: x.Usuario, Inseguro: x.Inseguro}
	tok, app := x.Token, x.AppToken
	d.Mu.RUnlock()
	c.Token, _ = d.Cofre.Decifrar(tok)
	if app != "" {
		c.AppToken, _ = d.Cofre.Decifrar(app)
	}
	return c, true
}

var (
	r3AbrindoMu sync.Mutex
	r3Abrindo   = map[string]bool{}
)

func r3DestinoFalha(v *banco.Varredura, fid string) string {
	return "/varreduras/" + v.ID + "#f-" + regexp.MustCompile(`[^a-z0-9_-]+`).ReplaceAllString(strings.ToLower(fid), "-")
}

// r3AbrirChamadoDaFalha: abre o chamado (à mão ou sozinho). aberto=false se já havia um (ou outro pedido está
// abrindo); erro se o sistema de chamados recusar.
func (s *Servidor) r3AbrirChamadoDaFalha(v *banco.Varredura, fid, login, nome, ip, base string, automatico bool) (bool, error) {
	d := s.D
	cfg, ok := s.r3CfgChamados()
	if !ok {
		return false, errors.New("Nenhum sistema de chamados configurado.")
	}
	loc := s.r3Local()
	chave := v.SistemaID + fid
	d.Mu.RLock()
	var itens []banco.Achado
	for _, a := range v.Achados {
		if a.ID == fid {
			itens = append(itens, a)
		}
	}
	ja := d.Tratamentos[v.SistemaID][fid] != nil && d.Tratamentos[v.SistemaID][fid].Chamado != nil
	d.Mu.RUnlock()
	if len(itens) == 0 || ja {
		return false, nil
	}
	r3AbrindoMu.Lock()
	if r3Abrindo[chave] {
		r3AbrindoMu.Unlock()
		return false, nil
	}
	r3Abrindo[chave] = true
	r3AbrindoMu.Unlock()
	defer func() { r3AbrindoMu.Lock(); delete(r3Abrindo, chave); r3AbrindoMu.Unlock() }()

	d.Mu.RLock()
	info := telas.Agrupar(itens)[0].Info
	sis := r3Sistema(d, v.SistemaID)
	ondeSis := ""
	if sis != nil {
		ondeSis = " (" + sis.URL + ")"
	}
	nomeSis, inicio := v.Sistema, v.Inicio
	d.Mu.RUnlock()
	rot := telas.Rotulo[info.Sev]
	if rot == "" {
		rot = info.Sev
	}
	linhas := []string{
		"Falha encontrada pela Sonda no sistema " + nomeSis + ondeSis + ", na varredura de " + r3DataBR(r3LerISO(inicio), loc) + ".",
		"Gravidade: " + rot, "", "O risco:", info.Risco, "", "Como corrigir:", info.Correcao, "",
		"Onde (" + r3Plural(len(itens), "local", "locais") + "):",
	}
	for i, a := range itens {
		if i >= 15 {
			linhas = append(linhas, "- e mais "+strconv.Itoa(len(itens)-15))
			break
		}
		linhas = append(linhas, "- "+a.URL)
	}
	if base != "" {
		linhas = append(linhas, "", "Relatório completo: "+base+r3DestinoFalha(v, fid))
	}
	linhas = append(linhas, "", `Depois de corrigir, use "Testar de novo só esta falha" no relatório da Sonda.`)
	if automatico {
		linhas = append(linhas, "", "Chamado aberto automaticamente pela Sonda.")
	}
	r, err := chamados.Abrir(cfg, chamados.Item{Titulo: cortarJS("[Sonda] "+nomeSis+": "+info.Titulo, 250), Texto: strings.Join(linhas, "\n"), Sev: info.Sev})
	if err != nil {
		d.Auditar(login, "chamado_falhou", nomeSis+": "+err.Error(), ip)
		return false, err
	}
	d.Mu.Lock()
	if d.Tratamentos[v.SistemaID] == nil {
		d.Tratamentos[v.SistemaID] = map[string]*banco.Tratamento{}
	}
	d.Tratamentos[v.SistemaID][fid] = &banco.Tratamento{Estado: "em_correcao", Nota: "Chamado " + r.Chave, Por: login, Nome: nome, Em: banco.AgoraISO(),
		Chamado: &banco.Chamado{Tipo: cfg.Tipo, Chave: r.Chave, URL: r.URL, Automatico: automatico}}
	d.Mu.Unlock()
	d.SalvarTratamentos()
	auto := ""
	if automatico {
		auto = " (automático)"
	}
	d.Auditar(login, "chamado_aberto", nomeSis+": "+info.Titulo+" → "+chamados.Nome(cfg.Tipo)+" "+r.Chave+auto, ip)
	return true, nil
}

const r3MaxChamadosAuto = 10

// r3ChamadosDoFim: fim de varredura: abre chamado para as falhas novas (se ligado) e comenta nos chamados das
// falhas que sumiram.
func r3ChamadosDoFim(s *Servidor, v *banco.Varredura) {
	d := s.D
	cfg, ok := s.r3CfgChamados()
	if !ok {
		return
	}
	loc := s.r3Local()
	d.Mu.RLock()
	ch := d.Preferencias.Chamados
	if ch == nil || v.Situacao != "concluída" || v.SistemaID == "" || telas.EmManutencao(r3Sistema(d, v.SistemaID), time.Now()) {
		d.Mu.RUnlock()
		return
	}
	base := ""
	if d.Preferencias.Avisos != nil {
		base = d.Preferencias.Avisos.Endereco
	}
	var novas []telas.Nova
	if ch.Auto != nil && ch.Auto.Ativo {
		minimo := ch.Auto.Minimo
		if minimo == "" {
			minimo = "alta"
		}
		for _, n := range telas.NovasDaVarredura(v, minimo) {
			if d.Tratamentos[v.SistemaID][n.ID] == nil {
				novas = append(novas, n)
			}
		}
	}
	sumiram := telas.SumiramNaVarredura(v)
	_ = cfg
	d.Mu.RUnlock()
	for i, n := range novas {
		if i >= r3MaxChamadosAuto {
			break
		}
		s.r3AbrirChamadoDaFalha(v, n.ID, "sonda", "Sonda (automático)", "", base, true)
	}
	if len(novas) > r3MaxChamadosAuto {
		d.Auditar("sonda", "chamado_falhou", v.Sistema+": "+strconv.Itoa(len(novas))+" falhas novas; abri chamado só para as "+strconv.Itoa(r3MaxChamadosAuto)+" mais graves", "")
	}
	for _, fid := range sumiram {
		s.r3ComentarSumiu(v, fid, "na varredura de "+r3DataHoraBR(r3LerISO(v.Inicio), loc))
	}
}

// r3ComentarSumiu: comenta no chamado da falha que não apareceu mais (uma vez só), se a opção estiver ligada.
func (s *Servidor) r3ComentarSumiu(v *banco.Varredura, fid, quando string) {
	d := s.D
	cfg, ok := s.r3CfgChamados()
	if !ok {
		return
	}
	d.Mu.RLock()
	ch := d.Preferencias.Chamados
	comentar := ch != nil && ch.Auto != nil && ch.Auto.Comentar
	var x *banco.Chamado
	if t := d.Tratamentos[v.SistemaID][fid]; t != nil {
		x = t.Chamado
	}
	base := ""
	if d.Preferencias.Avisos != nil {
		base = d.Preferencias.Avisos.Endereco
	}
	pular := !comentar || x == nil || x.SumiuEm != "" || x.Tipo != cfg.Tipo
	chave := ""
	if x != nil {
		chave = x.Chave
	}
	d.Mu.RUnlock()
	if pular {
		return
	}
	rel := ""
	if base != "" {
		rel = " Relatório: " + base + "/varreduras/" + v.ID
	}
	err := chamados.Comentar(cfg, chave, "A Sonda não encontrou mais esta falha "+quando+"."+rel+"\nSe a correção foi feita, o chamado pode ser fechado.")
	if err != nil {
		d.Auditar("sonda", "chamado_falhou", v.Sistema+": comentar "+chave+": "+err.Error(), "")
		return
	}
	d.Mu.Lock()
	x.SumiuEm = banco.AgoraISO()
	d.Mu.Unlock()
	d.SalvarTratamentos()
	d.Auditar("sonda", "chamado_comentado", v.Sistema+": "+chamados.Nome(cfg.Tipo)+" "+chave+": a falha não apareceu mais", "")
}

// ---------- Tela Chamados ----------

var reEspacoJS = regexp.MustCompile(`[\t\n\x0B\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`)

func rotaChamados(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.Caminho != "/chamados" {
		return false
	}
	d, f := s.D, p.F
	tela := func(c telas.Ctx, status int) {
		s.r3Tela(w, status, func() string { return telas.TelaChamados(c, d.Preferencias.Chamados) })
	}
	if f == nil {
		tela(p.C, 200)
		return true
	}
	form := map[string]string{}
	for _, k := range []string{"tipo", "url", "projeto", "tipoItem", "usuario", "inseguro", "autoAtivo", "autoMinimo", "autoComentar"} {
		form[k] = umaLinha(f.Get(k), 300)
	}
	erro := func(m string) bool { tela(r3Ctx(p, "", m, form), 400); return true }
	d.Mu.RLock()
	ant := banco.ConfigChamados{}
	if d.Preferencias.Chamados != nil {
		ant = *d.Preferencias.Chamados
	}
	d.Mu.RUnlock()
	tipo := form["tipo"]
	if tipo == "" {
		if ant.Tipo != "" {
			d.Mu.Lock()
			d.Preferencias.Chamados = nil
			d.Mu.Unlock()
			d.SalvarPreferencias()
			d.Auditar(p.U.Login, "chamados_configurados", "Desligado", p.IP)
		}
		tela(r3Ctx(p, "Abertura de chamados desligada.", "", nil), 200)
		return true
	}
	if !chamados.TipoValido(tipo) {
		return erro("Escolha o sistema de chamados.")
	}
	endereco := chamados.URLValida(form["url"])
	if endereco == "" {
		return erro("Endereço inválido. Use https://, sem usuário, senha ou ? no endereço.")
	}
	if fim := chamados.FimEndereco(tipo); fim != "" && !strings.HasSuffix(strings.ToLower(endereco), strings.ToLower(fim)) {
		return erro("No " + chamados.Nome(tipo) + ", use o endereço da API, que termina em " + fim + ".")
	}
	semProjeto := chamados.FimEndereco(tipo) != "" // o GLPI não usa projeto nem tipo de item
	if !semProjeto && !chamados.ProjetoValido(tipo, form["projeto"]) {
		if tipo == "jira" {
			return erro("Informe a chave do projeto do Jira, em maiúsculas, como SEG.")
		}
		return erro("Informe o nome do projeto do Azure DevOps.")
	}
	if form["tipoItem"] != "" && !chamados.TipoItemValido(form["tipoItem"]) {
		return erro("Tipo de item inválido. Use só letras, números e espaço, como Bug ou Tarefa.")
	}
	// Trocou o sistema ou o endereço: o token salvo não vai para o destino novo. Precisa digitar de novo.
	mesmoDestino := ant.Tipo == tipo && ant.URL == endereco
	novo, novoApp := strings.TrimSpace(f.Get("token")), strings.TrimSpace(f.Get("appToken"))
	if tamanhoJS(novo) > 1000 || tamanhoJS(novoApp) > 200 || reEspacoJS.MatchString(novo+novoApp) {
		return erro("Token inválido.")
	}
	token := ""
	if novo != "" {
		token = d.Cofre.Cifrar(novo)
	} else if mesmoDestino {
		token = ant.Token
	}
	if token == "" {
		if mesmoDestino {
			return erro("Informe o token.")
		}
		return erro("Informe o token de novo: o sistema ou o endereço mudou.")
	}
	minimo := form["autoMinimo"]
	if !r3Contem(r3Gravidades, minimo) {
		minimo = "alta"
	}
	cfg := &banco.ConfigChamados{Tipo: tipo, URL: endereco, Token: token, Inseguro: form["inseguro"] == "1", Por: p.U.Login, Em: banco.AgoraISO(),
		Auto: &banco.AutoChamados{Ativo: form["autoAtivo"] == "1", Minimo: minimo, Comentar: form["autoComentar"] == "1"}}
	if !semProjeto {
		cfg.Projeto, cfg.TipoItem = form["projeto"], form["tipoItem"]
	} else if novoApp != "" {
		cfg.AppToken = d.Cofre.Cifrar(novoApp)
	} else if mesmoDestino {
		cfg.AppToken = ant.AppToken
	}
	if tipo == "jira" {
		cfg.Usuario = cortarJS(form["usuario"], 200)
	}
	d.Mu.Lock()
	d.Preferencias.Chamados = cfg
	d.Mu.Unlock()
	d.SalvarPreferencias()
	det := chamados.Nome(tipo) + " em " + endereco
	if form["projeto"] != "" && !semProjeto {
		det += " (projeto " + form["projeto"] + ")"
	}
	if form["autoAtivo"] == "1" {
		det += "; abre sozinho a partir de " + minimo
	}
	if form["autoComentar"] == "1" {
		det += "; comenta quando a falha some"
	}
	d.Auditar(p.U.Login, "chamados_configurados", det, p.IP)
	if f.Get("testar") == "1" {
		c, _ := s.r3CfgChamados()
		t, err := chamados.Testar(c)
		if err != nil {
			tela(r3Ctx(p, "", "Salvo, mas o teste falhou: "+err.Error(), nil), 502)
		} else {
			tela(r3Ctx(p, "Salvo. "+t, "", nil), 200)
		}
		return true
	}
	tela(r3Ctx(p, "Chamados salvos.", "", nil), 200)
	return true
}
