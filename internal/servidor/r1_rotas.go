package servidor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

// Telas de quem está logado: visão geral, relatório executivo, evolução, varreduras, planilha das falhas
// e as ações de cada varredura (relatório, impressão, conformidade, tratar, chamado, testar de novo,
// compartilhar, cancelar, excluir).

// ---------- Ganchos para módulos ainda não portados ----------

// chamadosConfigurado: há um sistema de chamados (Jira, GLPI, Azure DevOps) configurado.
// nil = recurso de chamados ausente (como sem chamados.js).
var chamadosConfigurado func(s *Servidor) bool

// abrirChamadoFalha: abre o chamado de uma falha (o abrirChamadoDaFalha do JavaScript). Devolve aberto=false
// se já havia um (ou outro pedido está abrindo) e erro se o sistema de chamados recusar.
var abrirChamadoFalha func(s *Servidor, v *banco.Varredura, fid, login, nome, ip, base string) (aberto bool, err error)

// comentarFalhaSumiu: comenta no chamado da falha que não apareceu mais (o comentarSumiu do JavaScript).
var comentarFalhaSumiu func(s *Servidor, v *banco.Varredura, fid, quando string)

// OpcoesReteste: testar de novo só uma falha, nos locais onde ela apareceu. O motor decide pela falha
// quais testes refazer (inclusive os de força bruta).
type OpcoesReteste struct {
	Alvo     string
	Base     string
	Login    map[string]any // nil = sem login
	Inseguro bool
	Falha    string
	Itens    []banco.Achado
}

// ResultadoReteste: o que o motor achou de novo. SessaoFalhou = não conseguiu entrar no sistema.
type ResultadoReteste struct {
	SessaoFalhou  bool
	SessaoDetalhe string
	Locais        int // quantos locais ainda têm a falha
}

// motorReteste: o motor de varredura no modo reteste. nil = motor ainda não portado.
var motorReteste func(ctx context.Context, op OpcoesReteste) (ResultadoReteste, error)

// ---------- Rotas ----------

var (
	r1ReEvolucao   = regexp.MustCompile(`^/evolucao/([0-9a-f-]{36})$`)
	r1ReVarredura  = regexp.MustCompile(`^/varreduras/([0-9a-f-]{36})(\.json|/imprimir|/cancelar|/excluir|/tratar|/retestar|/chamado|/conformidade|/compartilhar|/compartilhar/revogar|/ia-explicar|/ia-resumo|/ia-triagem|/ia-manter|/ia-analise|/ia-pergunta)?$`)
	r1ReUUID       = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	r1ReHostLivre  = regexp.MustCompile(`(?i)^[a-z0-9.-]{1,253}(:\d{1,5})?$`)
	r1ReHostBase   = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,260}$`)
	r1SituacoesOk  = []string{"rodando", "concluída", "cancelada", "falhou", "interrompida"}
	r1Gravidades   = []string{"crítica", "alta", "média", "baixa"}
	r1EstadosFalha = []string{"aberta", "em_correcao", "risco_aceito", "falso_positivo"}
	r1NomeEstado   = map[string]string{"aberta": "aberta", "em_correcao": "em correção", "risco_aceito": "risco aceito", "falso_positivo": "falso positivo"}
)

func r1UuidOuVazio(x string) string {
	if r1ReUUID.MatchString(x) {
		return x
	}
	return ""
}

// r1BaseDe: o endereço da Sonda como quem pediu enxerga (para links).
func (s *Servidor) r1BaseDe(req *http.Request) string {
	esq := "http"
	if s.HTTPS {
		esq = "https"
	}
	h := req.Host
	if !r1ReHostBase.MatchString(h) {
		h = "localhost"
	}
	return esq + "://" + h
}

func init() {
	registrar(r1Inicio, r1Varreduras, r1DaVarredura)
}

// r1Inicio: visão geral, relatório executivo e evolução de um sistema.
func r1Inicio(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	if p.F != nil {
		return false
	}
	d := s.D
	switch {
	case p.Caminho == "/":
		d.Mu.RLock()
		h := telas.TelaVisaoGeral(p.C, telas.OpVisaoGeral{Sistemas: d.Sistemas, Lista: r1Lista(d), Nomes: r1Nomes(d)})
		d.Mu.RUnlock()
		s.Responder(w, 200, h)
		return true
	case p.Caminho == "/executivo":
		dias, err := strconv.ParseFloat(strings.TrimSpace(p.Req.URL.Query().Get("dias")), 64)
		n := 30
		if err == nil && slices.Contains(telas.Periodos, int(dias)) && float64(int(dias)) == dias {
			n = int(dias)
		}
		d.Mu.RLock()
		h := telas.TelaExecutivo(p.C, telas.ResumoExecutivo(d.Sistemas, r1Lista(d), n, p.C.Agora))
		d.Mu.RUnlock()
		s.Responder(w, 200, h)
		return true
	}
	if m := r1ReEvolucao.FindStringSubmatch(p.Caminho); m != nil {
		d.Mu.RLock()
		defer d.Mu.RUnlock()
		sis := r1Sistema(d, m[1])
		if sis == nil {
			s.Responder(w, 404, telas.TelaErro(p.C, 404, "Sistema não encontrado.", "Ele pode ter sido removido. Volte para a visão geral."))
			return true
		}
		s.Responder(w, 200, telas.TelaEvolucao(p.C, sis, r1Lista(d)))
		return true
	}
	return false
}

// r1Varreduras: histórico e nova varredura; planilha das falhas.
func r1Varreduras(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	d := s.D
	q := p.Req.URL.Query()
	if p.Caminho == "/varreduras" && p.F == nil {
		situacao := q.Get("situacao")
		if !slices.Contains(r1SituacoesOk, situacao) {
			situacao = ""
		}
		d.Mu.RLock()
		h := telas.TelaVarreduras(p.C, telas.OpVarreduras{Lista: r1Lista(d), Sistemas: d.Sistemas, Nomes: r1Nomes(d), Filtro: telas.FiltroVarreduras{Sistema: r1UuidOuVazio(q.Get("sistema")), Situacao: situacao}})
		d.Mu.RUnlock()
		s.Responder(w, 200, h)
		return true
	}
	if p.Caminho == "/varreduras" && p.F != nil {
		v, erro := iniciarVarredura(s, p.U, p.F.Campos, p.IP, false)
		if erro == "" {
			s.Ir(w, "/varreduras/"+v.ID)
			return true
		}
		c := p.C
		c.Erro = erro
		d.Mu.RLock()
		h := telas.TelaVarreduras(c, telas.OpVarreduras{Lista: r1Lista(d), Sistemas: d.Sistemas, Nomes: r1Nomes(d), Form: telas.FormVarredura{Sistema: p.F.Get("sistema"), Caminho: p.F.Get("caminho"), Perfil: p.F.Get("perfil")}})
		d.Mu.RUnlock()
		s.Responder(w, 400, h)
		return true
	}
	if p.Caminho == "/falhas.csv" && p.F == nil {
		vid := q.Get("varredura")
		d.Mu.RLock()
		var varredura *banco.Varredura
		if vid != "" {
			varredura = d.Varreduras[vid]
			if varredura == nil {
				d.Mu.RUnlock()
				s.Responder(w, 404, telas.TelaErro(p.C, 404, "Varredura não encontrada.", "O relatório pode ter sido excluído."))
				return true
			}
		}
		filtro := telas.FiltroFalhas{Sistema: q.Get("sistema"), Gravidade: "baixa"}
		if slices.Contains(r1Gravidades, q.Get("gravidade")) {
			filtro.Gravidade = q.Get("gravidade")
		}
		if q.Get("situacao") == "todas" {
			filtro.Situacao = "todas"
		}
		base := ""
		if av := d.Preferencias.Avisos; av != nil {
			base = av.Endereco
		}
		if base == "" {
			base = s.r1BaseDe(p.Req)
		}
		csv := telas.FalhasCsv(telas.OpcoesFalhasCsv{Sistemas: d.Sistemas, Lista: r1Lista(d), Base: base, Varredura: varredura, Filtro: filtro}, p.C.Agora)
		linhas := len(strings.Split(csv, "\r\n")) - 2
		nomeSis := ""
		if varredura != nil {
			nomeSis = varredura.Sistema
		}
		if nomeSis == "" {
			if x := r1Sistema(d, filtro.Sistema); x != nil {
				nomeSis = x.Nome
			}
		}
		det := strconv.Itoa(linhas) + " falhas"
		if linhas == 1 {
			det = "1 falha"
		}
		if nomeSis != "" {
			det += " de " + nomeSis
		} else {
			det += " de todos os sistemas"
		}
		if varredura != nil {
			det += " (varredura de " + r1DataBR(d, varredura.Inicio) + ")"
		}
		if filtro.Gravidade != "baixa" {
			det += ", a partir de " + filtro.Gravidade
		}
		dia := p.C.Agora.In(r1Local(d)).Format("2006-01-02")
		d.Mu.RUnlock()
		d.Auditar(p.U.Login, "falhas_exportadas", det, p.IP)
		s.Responder(w, 200, csv, [2]string{"Content-Type", "text/csv; charset=utf-8"}, [2]string{"Content-Disposition", `attachment; filename="sonda-falhas-` + dia + `.csv"`}, [2]string{"Cache-Control", "no-store"})
		return true
	}
	return false
}

// r1Extra: links, cadastro do sistema e a varredura anterior (última concluída do mesmo sistema antes desta).
func r1Extra(d *banco.Dados, v *banco.Varredura) telas.OpRelatorio {
	op := telas.OpRelatorio{Sistema: r1Sistema(d, v.SistemaID)}
	for _, x := range d.Preferencias.Compartilhados {
		if x.VarreduraID == v.ID {
			op.Links = append(op.Links, x)
		}
	}
	for _, x := range r1Lista(d) {
		if x.SistemaID == v.SistemaID && x.Situacao == "concluída" && x.Inicio < v.Inicio {
			op.Anterior = x
			break
		}
	}
	return op
}

func r1Quem(d *banco.Dados, v *banco.Varredura) string {
	if n := r1Nomes(d)[v.UsuarioID]; n != "" {
		return n
	}
	return "—"
}

// r1Relatorio: responde o relatório (com erro ou link novo em c).
func (s *Servidor) r1Relatorio(w http.ResponseWriter, status int, c telas.Ctx, v *banco.Varredura, filtro ...telas.FiltroRelatorio) {
	d := s.D
	d.Mu.RLock()
	op := r1Extra(d, v)
	if len(filtro) > 0 {
		op.Filtro = filtro[0]
	}
	h := telas.TelaRelatorio(&c, v, r1Quem(d, v), op)
	d.Mu.RUnlock()
	s.Responder(w, status, h)
}

// r1JSON: o JSON.stringify(o, null, 2) do JavaScript.
func r1JSON(o any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if e.Encode(o) != nil {
		return []byte("null")
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

// r1DaVarredura: as ações de uma varredura.
func r1DaVarredura(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	mv := r1ReVarredura.FindStringSubmatch(p.Caminho)
	if mv == nil {
		return false
	}
	d := s.D
	d.Mu.RLock()
	v := d.Varreduras[mv[1]]
	d.Mu.RUnlock()
	if v == nil {
		s.Responder(w, 404, telas.TelaErro(p.C, 404, "Varredura não encontrada.", "O endereço pode ter sido digitado errado, ou o relatório foi excluído. Exclusões aparecem na auditoria."))
		return true
	}
	acao, f, u := mv[2], p.F, p.U
	admin := u.Papel == "admin"
	voltar := func() { s.Ir(w, "/varreduras/"+v.ID) }
	switch {
	case acao == "" && f == nil:
		s.r1Relatorio(w, 200, p.C, v, r1Filtro(p.Req))
		return true

	case acao == "/compartilhar" && f != nil && admin:
		d.Mu.RLock()
		concluida := v.Situacao == "concluída"
		d.Mu.RUnlock()
		if !concluida {
			return false
		}
		dias := 7
		if n, err := strconv.Atoi(strings.TrimSpace(f.Get("dias"))); err == nil && slices.Contains([]int{1, 3, 7, 30}, n) {
			dias = n
		}
		agora := time.Now()
		d.Mu.Lock()
		var validos []banco.Compartilhado
		for _, x := range d.Preferencias.Compartilhados {
			if r1LerISO(x.Expira).After(agora) {
				validos = append(validos, x)
			}
		}
		if len(validos) >= 100 {
			d.Mu.Unlock()
			c := p.C
			c.Erro = "Já há 100 links válidos. Revogue alguns antes de criar outro."
			s.r1Relatorio(w, 400, c, v)
			return true
		}
		bt := make([]byte, 24)
		rand.Read(bt)
		token := base64.RawURLEncoding.EncodeToString(bt)
		h := sha256.Sum256([]byte(token))
		x := banco.Compartilhado{ID: banco.NovoID(), Hash: hex.EncodeToString(h[:]), VarreduraID: v.ID, Expira: banco.ISO(agora.Add(time.Duration(dias) * 24 * time.Hour)),
			SemEvidencia: f.Get("evidencia") != "1", Por: u.Login, CriadoEm: banco.ISO(agora)}
		d.Preferencias.Compartilhados = append(validos, x)
		det := v.Sistema + ": varredura de " + r1DataBR(d, v.Inicio) + ", vale " + strconv.Itoa(dias) + " dias"
		if dias == 1 {
			det = v.Sistema + ": varredura de " + r1DataBR(d, v.Inicio) + ", vale 1 dia"
		}
		d.Mu.Unlock()
		if !x.SemEvidencia {
			det += ", com evidências"
		}
		d.SalvarPreferencias()
		d.Auditar(u.Login, "link_criado", det, p.IP)
		c := p.C
		c.LinkNovo = s.r1BaseDe(p.Req) + "/r/" + token
		s.r1Relatorio(w, 200, c, v)
		return true

	case acao == "/compartilhar/revogar" && f != nil && admin:
		id := p.Req.URL.Query().Get("link")
		d.Mu.Lock()
		var achou *banco.Compartilhado
		var resto []banco.Compartilhado
		for i, l := range d.Preferencias.Compartilhados {
			if achou == nil && l.ID == id && l.VarreduraID == v.ID {
				achou = &d.Preferencias.Compartilhados[i]
				continue
			}
			resto = append(resto, l)
		}
		det := ""
		if achou != nil {
			det = v.Sistema + ": link que valia até " + r1DataHoraBR(d, r1LerISO(achou.Expira))
			d.Preferencias.Compartilhados = resto
		}
		d.Mu.Unlock()
		if achou != nil {
			d.SalvarPreferencias()
			d.Auditar(u.Login, "link_revogado", det, p.IP)
		}
		s.Ir(w, "/varreduras/"+v.ID+"?ok=link_revogado")
		return true

	case acao == "/imprimir" && f == nil:
		d.Mu.RLock()
		e := r1Extra(d, v)
		h := telas.TelaImpressao(&p.C, v, r1Quem(d, v), telas.OpImpressao{Anterior: e.Anterior, Sistema: e.Sistema})
		d.Mu.RUnlock()
		s.Responder(w, 200, h)
		return true

	case acao == "/conformidade" && f == nil:
		d.Mu.RLock()
		h := telas.TelaConformidade(&p.C, v, r1Quem(d, v), telas.OpConformidade{Sistema: r1Sistema(d, v.SistemaID)})
		d.Mu.RUnlock()
		s.Responder(w, 200, h)
		return true

	case acao == ".json" && f == nil:
		d.Mu.RLock()
		b := r1JSON(v)
		d.Mu.RUnlock()
		s.Responder(w, 200, string(b), [2]string{"Content-Type", "application/json; charset=utf-8"}, [2]string{"Content-Disposition", `attachment; filename="sonda-` + v.ID + `.json"`})
		return true

	case acao == "/cancelar" && f != nil:
		if ctl := r1Rodando(s, v.ID); ctl != nil && (v.UsuarioID == u.ID || admin) {
			ctl.cancelar()
			d.Auditar(u.Login, "varredura_cancelada", v.Alvo, p.IP)
		}
		s.Ir(w, "/varreduras/"+v.ID+"?ok=cancelada")
		return true

	case acao == "/tratar" && f != nil:
		s.r1Tratar(w, p, v)
		return true
	}

	d.Mu.RLock()
	enxugada := v.Enxugada != ""
	d.Mu.RUnlock()
	if enxugada && (acao == "/chamado" || acao == "/retestar") && f != nil {
		voltar()
		return true
	}
	switch {
	case acao == "/chamado" && f != nil:
		s.r1Chamado(w, p, v)
		return true
	case acao == "/retestar" && f != nil:
		s.r1Retestar(w, p, v)
		return true
	case strings.HasPrefix(acao, "/ia-") && f != nil:
		s.r4AcaoIA(w, p, v, acao)
		return true
	case acao == "/excluir" && f != nil && admin && r1Rodando(s, v.ID) == nil:
		d.ExcluirVarredura(v.ID)
		d.Auditar(u.Login, "varredura_excluida", v.Alvo, p.IP)
		s.Ir(w, "/varreduras?ok=excluida")
		return true
	}
	return false
}

// r1Itens: os achados de uma falha na varredura.
func r1Itens(v *banco.Varredura, fid string) []banco.Achado {
	var l []banco.Achado
	for _, a := range v.Achados {
		if a.ID == fid {
			l = append(l, a)
		}
	}
	return l
}

func r1Titulo(a banco.Achado, fid string) string {
	if a.Info != nil && a.Info.Titulo != "" {
		return a.Info.Titulo
	}
	if x, ok := regras.Atual().Catalogo[fid]; ok && x.Titulo != "" {
		return x.Titulo
	}
	return fid
}

// r1Tratar: situação de um tipo de falha neste sistema (vale para as próximas varreduras).
func (s *Servidor) r1Tratar(w http.ResponseWriter, p *Pedido, v *banco.Varredura) {
	d, f, u := s.D, p.F, p.U
	fid, estado, nota := f.Get("falha"), f.Get("estado"), umaLinha(f.Get("nota"), 300)
	d.Mu.Lock()
	itens := r1Itens(v, fid)
	if v.SistemaID == "" || len(itens) == 0 || !slices.Contains(r1EstadosFalha, estado) || v.Situacao == "rodando" {
		d.Mu.Unlock()
		s.Ir(w, "/varreduras/"+v.ID)
		return
	}
	mapa := d.Tratamentos[v.SistemaID]
	antes := "aberta"
	var atual *banco.Tratamento
	if mapa != nil && mapa[fid] != nil {
		atual = mapa[fid]
		antes = atual.Estado
	}
	if estado == "risco_aceito" && u.Papel != "admin" && antes != "risco_aceito" {
		d.Mu.Unlock()
		s.Responder(w, 403, telas.TelaErro(p.C, 403, "Só administradores aceitam risco.", "Aceitar um risco é uma decisão da gestão. Marque como Em correção ou peça a um administrador."))
		return
	}
	if (estado == "risco_aceito" || estado == "falso_positivo") && nota == "" {
		d.Mu.Unlock()
		c := p.C
		c.Erro = "Para marcar como " + r1NomeEstado[estado] + ", escreva o motivo no campo ao lado."
		s.r1Relatorio(w, 400, c, v)
		return
	}
	if mapa == nil {
		mapa = map[string]*banco.Tratamento{}
		d.Tratamentos[v.SistemaID] = mapa
	}
	if estado == "aberta" {
		delete(mapa, fid)
	} else {
		t := &banco.Tratamento{Estado: estado, Nota: nota, Por: u.Login, Nome: u.Nome, Em: banco.AgoraISO()}
		if atual != nil && atual.Chamado != nil {
			t.Chamado = atual.Chamado
		}
		mapa[fid] = t
	}
	if len(mapa) == 0 {
		delete(d.Tratamentos, v.SistemaID)
	}
	titulo := r1Titulo(itens[0], fid)
	d.Mu.Unlock()
	d.SalvarTratamentos()
	det := v.Sistema + ": " + titulo + " (" + r1NomeEstado[antes] + " → " + r1NomeEstado[estado] + ")"
	if nota != "" {
		det += ": " + nota
	}
	d.Auditar(u.Login, "falha_tratada", det, p.IP)
	s.Ir(w, "/varreduras/"+v.ID+"?ok=tratada#"+r1Ancora(fid))
}

// r1Chamado: abre um chamado no Jira, GLPI ou Azure DevOps com o risco, a correção e os locais da falha.
func (s *Servidor) r1Chamado(w http.ResponseWriter, p *Pedido, v *banco.Varredura) {
	d, f, u := s.D, p.F, p.U
	fid := f.Get("falha")
	destino := "/varreduras/" + v.ID + "#" + r1Ancora(fid)
	d.Mu.RLock()
	ok := len(r1Itens(v, fid)) > 0 && v.SistemaID != "" && v.Situacao == "concluída"
	base := ""
	if av := d.Preferencias.Avisos; av != nil {
		base = av.Endereco
	}
	d.Mu.RUnlock()
	if !ok {
		s.Ir(w, "/varreduras/"+v.ID)
		return
	}
	voltar := func(erro string, status int) { c := p.C; c.Erro = erro; s.r1Relatorio(w, status, c, v) }
	if chamadosConfigurado == nil || abrirChamadoFalha == nil || !chamadosConfigurado(s) {
		voltar("Nenhum sistema de chamados configurado. Um administrador configura em Chamados.", 409)
		return
	}
	if h := p.Req.Host; base == "" && r1ReHostLivre.MatchString(h) {
		esq := "http"
		if s.HTTPS {
			esq = "https"
		}
		base = esq + "://" + h
	}
	aberto, err := abrirChamadoFalha(s, v, fid, u.Login, u.Nome, p.IP, base)
	if err != nil {
		voltar("Não consegui abrir o chamado: "+err.Error(), 502)
		return
	}
	if aberto {
		destino = strings.Replace(destino, "#", "?ok=chamado#", 1)
	}
	s.Ir(w, destino)
}

// Resultado do teste de novo, gravado em v.retestes[falha] (mesma ordem de campos do JavaScript).
type r1ResultadoErro struct {
	Em   string `json:"em"`
	Por  string `json:"por"`
	Nome string `json:"nome"`
	Erro string `json:"erro"`
}
type r1ResultadoOk struct {
	Em       string `json:"em"`
	Por      string `json:"por"`
	Nome     string `json:"nome"`
	Continua bool   `json:"continua"`
	Locais   int    `json:"locais"`
}

// r1Retestar: testar de novo só uma falha (depois de corrigir), nos locais onde ela apareceu.
func (s *Servidor) r1Retestar(w http.ResponseWriter, p *Pedido, v *banco.Varredura) {
	d, f, u := s.D, p.F, p.U
	fid := f.Get("falha")
	voltar := func(erro string, status int) { c := p.C; c.Erro = erro; s.r1Relatorio(w, status, c, v) }
	agora := time.Now()
	d.Mu.RLock()
	itens := r1Itens(v, fid)
	concluida := v.Situacao == "concluída"
	sis := r1Sistema(d, v.SistemaID)
	impedimento := ""
	var op OpcoesReteste
	if sis != nil {
		impedimento = telas.Impedimento(sis, agora)
		op = OpcoesReteste{Alvo: sis.URL, Base: sis.URL, Login: r1LoginDe(d, sis), Inseguro: sis.Inseguro, Falha: fid, Itens: itens}
	}
	d.Mu.RUnlock()
	if len(itens) == 0 || !concluida {
		s.Ir(w, "/varreduras/"+v.ID)
		return
	}
	if sis == nil {
		voltar("O sistema desta varredura não está mais cadastrado.", 409)
		return
	}
	if impedimento != "" {
		voltar(impedimento, 409)
		return
	}
	e := r1Est(s)
	chave := v.ID + fid
	e.mu.Lock()
	if e.retestando[chave] {
		e.mu.Unlock()
		voltar("Esta falha já está sendo testada de novo. Aguarde um pouco e recarregue.", 409)
		return
	}
	if len(e.retestando) >= 3 {
		e.mu.Unlock()
		voltar("Já há 3 testes de falha rodando. Aguarde um pouco.", 409)
		return
	}
	e.retestando[chave] = true
	e.mu.Unlock()

	em := banco.AgoraISO()
	var resultado any
	erro, continua := "", false
	func() {
		defer func() { e.mu.Lock(); delete(e.retestando, chave); e.mu.Unlock() }()
		if motorReteste == nil {
			erro = string(r1ErrMotorAusente)
			return
		}
		ctx, fim := context.WithTimeout(context.Background(), 150*time.Second)
		defer fim()
		r, err := motorReteste(ctx, op)
		switch {
		case errors.Is(err, context.DeadlineExceeded) || (err != nil && ctx.Err() != nil):
			erro = "passou de 2,5 minutos"
		case err != nil:
			erro = cortarJS(err.Error(), 200)
		case r.SessaoFalhou:
			erro = "não consegui entrar no sistema (" + r.SessaoDetalhe + ")"
		default:
			continua = r.Locais > 0
			resultado = r1ResultadoOk{Em: em, Por: u.Login, Nome: u.Nome, Continua: continua, Locais: r.Locais}
		}
	}()
	if erro != "" {
		resultado = r1ResultadoErro{Em: em, Por: u.Login, Nome: u.Nome, Erro: erro}
	}
	b, _ := banco.JSONCompacto(resultado)
	d.Mu.Lock()
	if v.Retestes == nil {
		v.Retestes = map[string]json.RawMessage{}
	}
	v.Retestes[fid] = b
	d.Mu.Unlock()
	d.SalvarVarredura(v)
	if erro == "" && !continua && comentarFalhaSumiu != nil {
		d.Mu.RLock()
		quando := "no teste de novo feito por " + u.Nome + " em " + r1DataHoraBR(d, r1LerISO(em))
		d.Mu.RUnlock()
		comentarFalhaSumiu(s, v, fid, quando)
	}
	res := "não apareceu mais"
	if erro != "" {
		res = "erro: " + erro
	} else if continua {
		res = "continua"
	}
	d.Auditar(u.Login, "falha_retestada", v.Sistema+": "+r1Titulo(itens[0], fid)+": "+res, p.IP)
	s.Ir(w, "/varreduras/"+v.ID+"?ok=retestada#"+r1Ancora(fid))
}

// r1Filtro: os filtros da lista de falhas que vêm no endereço; valor desconhecido é ignorado.
func r1Filtro(r *http.Request) telas.FiltroRelatorio {
	var f telas.FiltroRelatorio
	if r == nil {
		return f
	}
	q := r.URL.Query()
	for _, g := range regras.Atual().Gravidades {
		if q.Get("gravidade") == g {
			f.Gravidade = g
		}
	}
	for _, c := range regras.OrdemCertezas {
		if q.Get("certeza") == c {
			f.Certeza = c
		}
	}
	f.Novas = q.Get("novas") == "1"
	return f
}
