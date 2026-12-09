package telas

import (
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Configurações ----------

// admNomesChamado: nome de cada sistema de chamados (o NOMES_CHAMADO do JavaScript).
var admNomesChamado = map[string]string{"jira": "Jira", "glpi": "GLPI", "azure": "Azure DevOps"}

// ResumoConfiguracoes: o estado dos outros ajustes, mostrado nos atalhos. Usuarios nil = não informado.
type ResumoConfiguracoes struct {
	Usuarios *int
	HTTPS    bool
	Porta    int
	Avisos   []string // canais ligados ("e-mail", "Teams"...)
	Chamados string   // tipo do sistema de chamados ("" = não configurado)
}

// TelaConfiguracoes: ajustes que valem para todos (empresa, fuso, duas etapas, guarda dos detalhes, prazos).
// Com erro, c.Form traz o que a pessoa digitou.
func TelaConfiguracoes(c *Ctx, resumo ResumoConfiguracoes) string {
	f := c.Form
	p := &D.Preferencias
	empresaV, fusoAtual := p.Empresa, p.Fuso
	if f != nil {
		empresaV, fusoAtual = f["empresa"], f["fuso"]
	}
	prazo := func(k string) string {
		if f != nil {
			return f["prazo-"+cl[k]]
		}
		return strconv.Itoa(p.Prazos[k])
	}
	nomeFuso := map[string]string{}
	for _, x := range banco.Fusos {
		nomeFuso[x[0]] = x[1]
	}
	padrao, servidor := banco.FusoPadrao(), banco.FusoServidor()
	opcoesFuso := [][2]string{{"", "Automático: " + admOu(nomeFuso[padrao], padrao)}}
	opcoesFuso = append(opcoesFuso, banco.Fusos...)
	if nomeFuso[servidor] == "" {
		opcoesFuso = append(opcoesFuso, [2]string{servidor, "O do servidor (" + servidor + ")"})
	}
	agora := diaHora(isoJS(c.Agora))
	ehPadrao := true
	for _, k := range sev4 {
		if p.Prazos[k] != banco.PrazosPadrao[k] {
			ehPadrao = false
		}
	}
	bloco := func(id, titulo, texto, corpo string) string {
		return `<section class="ajuste" aria-labelledby="` + id + `"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="` + id + `">` + titulo + `</h2><p>` + texto + `</p></div><div class="ajuste-campos">` + corpo + `</div></section>`
	}

	// Atalhos para os outros ajustes, com o estado de cada um.
	atalho := func(href, icone, titulo, estado string, pendente bool) string {
		cls := ""
		if pendente {
			cls = " atalho-ajuste-estado--pendente"
		}
		return `<a class="atalho-ajuste" href="` + href + `">` + ic(icone) + `<span class="atalho-ajuste-texto"><span class="atalho-ajuste-titulo">` + titulo + `</span><span class="atalho-ajuste-estado` + cls + `">` + estado + `</span></span>` + ic("direita", "icone--14") + `</a>`
	}
	usuarios := "Quem pode entrar"
	if resumo.Usuarios != nil {
		usuarios = plural(*resumo.Usuarios, "pessoa com acesso", "pessoas com acesso")
	}
	https := "Sem HTTPS: configure antes de usar em rede"
	if resumo.HTTPS {
		https = "HTTPS ligado"
		if resumo.Porta != 0 {
			https += ", porta " + strconv.Itoa(resumo.Porta)
		}
	}
	avisosTxt := "Nenhum canal ligado"
	if len(resumo.Avisos) > 0 {
		avisosTxt = "Ligado: " + Esc(strings.Join(resumo.Avisos, ", "))
	}
	chamados := "Não configurado"
	if resumo.Chamados != "" {
		chamados = "Ligado ao " + Esc(admOu(admNomesChamado[resumo.Chamados], resumo.Chamados))
	}
	integracoes := "Varredura no pipeline (CI/CD)"
	if n := admTamanho(admPref("integracoes")); n > 0 {
		integracoes = plural(n, "chave de pipeline", "chaves de pipeline")
	}
	b := p.Backup
	backup := "Automático desligado"
	backupOk := false
	if b != nil && b.Ativo {
		falhou := b.Ultimo != nil && !b.Ultimo.OK
		backupOk = !falhou
		if falhou {
			backup = "O último automático falhou"
		} else {
			backup = "Automático todo dia às " + Esc(b.Hora)
		}
	}
	versao := "Versão " + Esc(admOu(Versao.Numero, "de desenvolvimento"))
	if TemNovidade() {
		versao += ", há uma nova"
	}
	atalhos := atalho("/usuarios", "usuarios", "Usuários", usuarios, false) +
		atalho("/endereco", "globo", "Endereço e HTTPS", https, !resumo.HTTPS) +
		atalho("/avisos", "sino", "Avisos", avisosTxt, len(resumo.Avisos) == 0) +
		atalho("/chamados", "chamado", "Chamados", chamados, false) +
		atalho("/integracoes", "terminal", "Integrações", integracoes, false) +
		atalho("/backup", "caixa", "Backup", backup, !backupOk) +
		atalho("/atualizacoes", "atualizar", "Atualizações", versao, TemNovidade())

	var fusos strings.Builder
	for _, o := range opcoesFuso {
		s := ""
		if o[0] == fusoAtual {
			s = " selected"
		}
		fusos.WriteString(`<option value="` + Esc(o[0]) + `"` + s + `>` + Esc(o[1]) + `</option>`)
	}
	exigir := p.ExigirDuasEtapas
	if f != nil {
		exigir = f["exigirDuasEtapas"] == "1"
	}
	exigirMarca := ""
	if exigir {
		exigirMarca = " checked"
	}
	minha := `<a href="/conta/duas-etapas">Ligar na minha conta</a>.`
	if c.U.DuasEtapas != nil && c.U.DuasEtapas.Ativo {
		minha = "A sua já está ligada."
	}
	retAtual := "0"
	if f != nil {
		retAtual = admOu(f["retencao"], "0")
	} else if p.Retencao != nil {
		retAtual = strconv.Itoa(p.Retencao.Meses)
	}
	var ret strings.Builder
	for _, o := range [][2]string{{"0", "Para sempre"}, {"6", "6 meses"}, {"12", "12 meses"}, {"24", "24 meses"}, {"36", "36 meses"}} {
		s := ""
		if o[0] == retAtual {
			s = " selected"
		}
		ret.WriteString(`<option value="` + o[0] + `"` + s + `>` + o[1] + `</option>`)
	}
	conferido := "Conferido uma vez por dia."
	if p.Retencao != nil && p.Retencao.Ultima != "" {
		conferido = "Conferido pela última vez em " + diaHora(p.Retencao.Ultima) + "."
	}
	var prazos strings.Builder
	var sugeridos []string
	for _, k := range sev4 {
		prazos.WriteString(`<div class="campo"><label class="campo-rotulo" for="prazo-` + cl[k] + `">` + gravidade(k) + `</label><span class="entrada-sufixo"><input class="entrada num" id="prazo-` + cl[k] + `" name="prazo-` + cl[k] + `" type="number" inputmode="numeric" min="1" max="3650" required value="` + Esc(prazo(k)) + `"><span class="entrada-sufixo-texto" aria-hidden="true">dias</span></span></div>`)
		sugeridos = append(sugeridos, minusc[k][0]+" "+strconv.Itoa(banco.PrazosPadrao[k]))
	}
	padraoTxt := "Usando os prazos sugeridos."
	if !ehPadrao {
		padraoTxt = "Sugeridos: " + strings.Join(sugeridos, ", ") + " dias." + ` <button class="botao-link" type="submit" form="form-prazos-padrao">Voltar aos sugeridos</button>`
	}

	corpo := cabecalho("Configurações", opCabecalho{Sub: "Ajustes que valem para todos que usam esta Sonda. Cada mudança fica registrada na auditoria."}) + avisos(c) + `
<form class="ajustes" method="post" action="/configuracoes">` + campoCsrf(c) + `
  ` + bloco("t-empresa", "Nome da empresa", "Aparece no menu lateral, nas telas de entrada e no topo do relatório impresso ou salvo em PDF.",
		campo("campo-empresa", "Nome", `<input class="entrada" name="empresa" type="text" maxlength="60" autocomplete="organization" placeholder="Ex.: Minha Empresa Ltda" value="`+Esc(empresaV)+`">`, opCampo{Opc: true, Dica: "Deixe em branco para não mostrar nome nenhum."})) + `
  ` + bloco("t-fuso", "Fuso horário", "Vale para as horas das telas, dos relatórios, da auditoria e da agenda das varreduras.",
		`<div class="campo"><label class="campo-rotulo" for="campo-fuso">Fuso</label><span class="selecao"><select class="entrada" id="campo-fuso" name="fuso" aria-describedby="campo-fuso-dica">`+fusos.String()+`</select>`+ic("baixo")+`</span><p class="campo-dica" id="campo-fuso-dica">Agora são `+agora+` neste fuso.</p></div>`) + `
  ` + bloco("t-duas-etapas", "Verificação em duas etapas", "Além da senha, pede o código de 6 dígitos de um app autenticador no celular. Quem descobrir a senha de alguém não entra sem o celular da pessoa.",
		`<label class="caixa-selecao"><input type="checkbox" name="exigirDuasEtapas" value="1"`+exigirMarca+`><span class="caixa-selecao-texto">Exigir de todos</span><span class="campo-dica">Quem ainda não ligou fica preso na tela de ligar até ligar. Para exigir, ligue primeiro na sua conta. `+minha+`</span></label>`) + `
  ` + bloco("t-retencao", "Guardar os detalhes das varreduras", "Evidências e endereços testados podem ter dados pessoais (LGPD). Passado o prazo, eles são apagados; ficam o tipo de cada falha e as contagens, então a evolução, o tempo de correção e as notas continuam certos. A última varredura de cada sistema fica sempre inteira.",
		`<div class="campo"><label class="campo-rotulo" for="campo-retencao">Guardar por</label><span class="selecao"><select class="entrada" id="campo-retencao" name="retencao" aria-describedby="campo-retencao-dica">`+ret.String()+`</select>`+ic("baixo")+`</span><p class="campo-dica" id="campo-retencao-dica">`+conferido+`</p></div>`) + `
  ` + bloco("t-prazos", "Prazo para corrigir", "Contado da primeira varredura que encontrou a falha. Passou do prazo, ela aparece como atrasada no relatório e na visão geral. Falha em correção continua contando; falso positivo e risco aceito não têm prazo.",
		`<fieldset class="formulario-grupo"><legend class="visualmente-oculto">Prazo para corrigir, em dias</legend>
      <div class="prazos-linha">`+prazos.String()+`</div>
    </fieldset>
    <p class="campo-dica prazos-padrao">`+padraoTxt+`</p>`) + `
  <div class="ajustes-rodape"><button class="botao botao--primario" type="submit">Salvar ajustes</button></div>
</form>
<form id="form-prazos-padrao" method="post" action="/configuracoes/prazos-sugeridos" hidden>` + campoCsrf(c) + `</form>
<section class="secao" aria-labelledby="t-outros">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-outros">Outros ajustes</h2></div>
  <nav class="atalhos-ajuste" aria-labelledby="t-outros">` + atalhos + `</nav>
</section>`
	return Layout("Configurações", corpo, c, "configuracoes", "")
}
