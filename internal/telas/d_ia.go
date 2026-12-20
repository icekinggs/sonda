package telas

import (
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Inteligência artificial (Sonda 2.2) ----------

// IALigada: o administrador ligou a IA.
func IALigada() bool { return D != nil && D.Preferencias.IA != nil }

// TelaIA: a configuração da inteligência artificial. cfg nil = desligada.
func TelaIA(c Ctx, cfg *banco.ConfigIA) string {
	sv := regras.ServicosExternos().IA
	ligada := cfg != nil
	if cfg == nil {
		cfg = &banco.ConfigIA{}
	}
	provID := dOuForm(&c, "provedor", cfg.Provedor)
	if provID == "" {
		provID = regras.ProtocoloAnthropic
	}
	prov, _ := sv.ProvedorIADe(provID)
	var ops strings.Builder
	for _, p := range sv.Provedores {
		ops.WriteString(`<option value="` + Esc(p.ID) + `"` + dSelected(p.ID == provID) + `>` + Esc(p.Nome) + `</option>`)
	}
	modelo := dOuForm(&c, "modelo", cfg.Modelo)
	endereco := dOuForm(&c, "endereco", cfg.Endereco)
	// Sugestões do campo Modelo: os da Anthropic e os que o provedor listou no último teste.
	var sug strings.Builder
	if prov.Protocolo == regras.ProtocoloAnthropic {
		for _, m := range sv.Modelos {
			sug.WriteString(`<option value="` + Esc(m.ID) + `">` + Esc(m.Nome) + `</option>`)
		}
	}
	for _, m := range cfg.Modelos {
		sug.WriteString(`<option value="` + Esc(m) + `"></option>`)
	}
	ph := ""
	if cfg.Chave != "" {
		ph = ` placeholder="••••••••  (salva)"`
	}
	situacao := alerta("info", `<strong>Desligada.</strong> Nada é enviado para fora da Sonda enquanto a IA não for ligada aqui.`)
	if ligada {
		auto := "revisão automática desligada"
		switch {
		case cfg.Triagem && cfg.Filtrar:
			auto = "revisa cada varredura e tira do relatório os alarmes falsos"
		case cfg.Triagem:
			auto = "revisa cada varredura (só opina, não tira nada do relatório)"
		}
		qual := Esc(prov.Nome)
		if m := nomeModeloIA(cfg.Modelo); m != "" && (cfg.Modelo != "" || prov.Protocolo == regras.ProtocoloAnthropic) {
			qual += ", " + Esc(m)
		}
		if cfg.Modelo == "" && prov.Protocolo != regras.ProtocoloAnthropic {
			situacao = alerta("aviso", `<strong>Falta o modelo.</strong> `+qual+` está salvo, mas sem modelo escolhido. Use <strong>Salvar e testar</strong> para ver a lista.`)
		} else {
			situacao = alerta("sucesso", `<strong>Ligada</strong> com `+qual+`; `+auto+`.`)
		}
	}
	desligar := ""
	if ligada {
		desligar = `<button class="botao botao--fantasma" type="submit" name="desligar" value="1">` + ic("x") + `Desligar e apagar a chave</button>`
	}
	dicaEnd := "Em branco: o endereço padrão do provedor escolhido. Preencha para usar um servidor da empresa ou outro endereço (https://; http só na própria máquina ou na rede interna)."
	exModelo := prov.Modelo
	if exModelo == "" {
		exModelo = "nome-do-modelo"
	}
	dicaChave := "Onde criar: " + prov.Chave + ". Use uma chave só para a Sonda, com limite de gasto. Em branco mantém a chave salva."
	if prov.SemChave {
		dicaChave = prov.Chave + "."
	}
	corpo := cabecalho("Inteligência artificial", opCabecalho{Sub: "Revisão das falhas duvidosas durante a varredura, explicação de cada falha para quem vai corrigir e resumo para a diretoria. Funciona com Claude, ChatGPT, Gemini, DeepSeek, Mistral, Groq, OpenRouter, Ollama e qualquer serviço compatível com OpenAI."}) + avisos(&c) + situacao + `
<div class="grade-lateral grade-lateral--larga">
<form class="formulario" method="post" action="/ia">` + campoCsrf(&c) + `
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Provedor</legend>
    <div class="campo"><label class="campo-rotulo" for="ia-provedor">Serviço de IA</label><span class="selecao"><select class="entrada" id="ia-provedor" name="provedor">` + ops.String() + `</select>` + ic("baixo") + `</span><span class="campo-dica">Ao trocar de serviço, salve uma vez: a dica da chave e as sugestões de modelo se ajustam.</span></div>
    ` + campo("ia-endereco", "Endereço da API", `<input class="entrada entrada--mono" id="ia-endereco" name="endereco" type="url" maxlength="300" spellcheck="false" value="`+Esc(endereco)+`" placeholder="`+Esc(prov.URL)+`">`, opCampo{Dica: dicaEnd}) + `
    ` + campo("ia-chave", "Chave da API", `<input class="entrada entrada--mono" id="ia-chave" name="chave" type="password" maxlength="300" autocomplete="new-password" spellcheck="false"`+ph+`>`, opCampo{Dica: dicaChave}) + `
    ` + campo("ia-modelo", "Modelo", `<input class="entrada entrada--mono" id="ia-modelo" name="modelo" maxlength="120" spellcheck="false" autocomplete="off" list="ia-modelos" value="`+Esc(modelo)+`" placeholder="ex.: `+Esc(exModelo)+`"><datalist id="ia-modelos">`+sug.String()+`</datalist>`, opCampo{Dica: "O nome exato que o provedor usa. Salvar e testar mostra os modelos disponíveis para a sua chave."}) + `
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Automático</legend>
    <label class="caixa-selecao"><input type="checkbox" name="triagem" value="1"` + dChecked(dMarcadoForm(&c, "triagem", cfg.Triagem || !ligada)) + `><span class="caixa-selecao-texto">Revisar com IA em cada varredura</span><span class="campo-dica">Última etapa da varredura, antes do relatório sair. A IA confere as falhas Provável e Indício (as Confirmadas já têm prova) e diz se a evidência sustenta a falha.</span></label>
    <label class="caixa-selecao"><input type="checkbox" name="filtrar" value="1"` + dChecked(dMarcadoForm(&c, "filtrar", cfg.Filtrar || !ligada)) + `><span class="caixa-selecao-texto">Tirar do relatório o que a IA julgar alarme falso</span><span class="campo-dica">A falha vai para Desconsideradas, com o motivo, e sai da contagem, do risco geral, dos avisos e dos chamados. Qualquer pessoa da equipe desfaz com Manter no relatório. Falha Confirmada nunca é tirada.</span></label>
  </fieldset>
  ` + dAutomaticas(&c, cfg) + `
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button><button class="botao botao--secundario" type="submit" name="testar" value="1">` + ic("check") + `Salvar e testar</button>` + desligar + `</div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>No relatório aparecem os botões <strong>Explicar com IA</strong> em cada falha e <strong>Resumo para a diretoria</strong>. O texto fica guardado na varredura: pedir de novo não gasta de novo.</p>
  <p>Com a revisão ligada, a varredura tem uma última etapa, <strong>Revisão pela IA</strong>: o relatório só sai depois dela. Se a IA falhar ou demorar, a varredura termina normalmente e o relatório avisa.</p>
  <p>A IA nunca mexe nas falhas Confirmadas, e o que ela tira fica visível em Desconsideradas para a equipe conferir.</p>
  <h2 class="lado-titulo mt-4">Qual escolher</h2>
  <p>Para análise de segurança, prefira os modelos maiores de cada provedor. Com o <strong>Ollama</strong> a IA roda no próprio servidor e nada sai da rede, mas a qualidade depende do modelo e da máquina.</p>
  <h2 class="lado-titulo mt-4">Privacidade</h2>
  <p>Antes de enviar, a Sonda troca o endereço do sistema por <code>[sistema]</code> e esconde e-mails, IPs, tokens, senhas e cookies. Vão só o tipo da falha, o caminho da página e o trecho da evidência.</p>
  <p>A chave fica cifrada no servidor e nunca volta para a tela. Cada uso fica na auditoria.</p>
  <h2 class="lado-titulo mt-4">Custo</h2>
  <p>O provedor cobra por uso, na conta da chave. Uma explicação ou um resumo custa centavos; a revisão automática é um pedido por varredura.</p>
</aside>
</div>` + dProprias(&c, ligada, cfg)
	return Layout("Inteligência artificial", corpo, &c, "ia", "")
}

// AnaliseDef: uma análise que a IA sabe fazer (pronta, do servicos.json, ou própria, criada pelo administrador).
type AnaliseDef struct {
	ID, Titulo, Descricao, Instrucoes string
	Propria                           bool
}

// AnalisesIA: as análises prontas e as próprias, nessa ordem.
func AnalisesIA() []AnaliseDef {
	var l []AnaliseDef
	for _, a := range regras.ServicosExternos().IA.Analises {
		l = append(l, AnaliseDef{ID: a.ID, Titulo: a.Titulo, Descricao: a.Descricao, Instrucoes: a.Instrucoes})
	}
	if D != nil && D.Preferencias.IA != nil {
		for _, a := range D.Preferencias.IA.Proprias {
			l = append(l, AnaliseDef{ID: a.ID, Titulo: a.Titulo, Descricao: "Análise criada pela equipe.", Instrucoes: a.Instrucoes, Propria: true})
		}
	}
	return l
}

// AnaliseIADe: a análise com esse id.
func AnaliseIADe(id string) (AnaliseDef, bool) {
	for _, a := range AnalisesIA() {
		if a.ID == id {
			return a, true
		}
	}
	return AnaliseDef{}, false
}

func contem(l []string, x string) bool {
	for _, y := range l {
		if y == x {
			return true
		}
	}
	return false
}

// dAutomaticas: as análises que rodam em toda varredura (caixas "auto" do formulário principal).
func dAutomaticas(c *Ctx, cfg *banco.ConfigIA) string {
	marcadas := cfg.Automaticas
	if c.Form != nil {
		marcadas = strings.Split(c.Form["auto"], ",")
	}
	var b strings.Builder
	for _, a := range AnalisesIA() {
		b.WriteString(`<label class="caixa-selecao"><input type="checkbox" name="auto" value="` + Esc(a.ID) + `"` + dChecked(contem(marcadas, a.ID)) + `><span class="caixa-selecao-texto">` + Esc(a.Titulo) + `</span><span class="campo-dica">` + Esc(a.Descricao) + `</span></label>`)
	}
	return `<fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Análises em toda varredura</legend><p class="campo-dica">Marcadas rodam sozinhas no fim de cada varredura e já aparecem prontas no relatório. As outras ficam como botão no relatório. Cada uma é um pedido à IA.</p>` + b.String() + `</fieldset>`
}

// dProprias: as análises criadas pela equipe (criar e apagar). Só com a IA ligada.
func dProprias(c *Ctx, ligada bool, cfg *banco.ConfigIA) string {
	if !ligada {
		return ""
	}
	lista := ""
	for _, a := range cfg.Proprias {
		lista += `<li class="propria-ia"><div><strong>` + Esc(a.Titulo) + `</strong><p class="texto-2 pequeno">` + Esc(dCortar(a.Instrucoes, 220)) + `</p></div><form method="post" action="/ia">` + campoCsrf(c) + `<input type="hidden" name="acao" value="propria-remover"><input type="hidden" name="id" value="` + Esc(a.ID) + `"><button class="botao botao--fantasma botao--pequeno" type="submit">` + ic("x") + `Apagar</button></form></li>`
	}
	if lista != "" {
		lista = `<ul class="proprias-ia">` + lista + `</ul>`
	}
	return `<section class="painel painel-corpo mt-6" aria-labelledby="t-proprias"><h2 class="secao-titulo" id="t-proprias">Análises próprias</h2><p class="secao-descricao mb-4">Escreva o que a IA deve fazer com os dados da varredura (falhas, tecnologias e mapa do sistema). A análise vira um botão no relatório e pode rodar em toda varredura.</p>` + lista + `
<form class="formulario" method="post" action="/ia">` + campoCsrf(c) + `<input type="hidden" name="acao" value="propria-nova">
  ` + campo("ia-propria-titulo", "Nome", `<input class="entrada" id="ia-propria-titulo" name="titulo" maxlength="80" required placeholder="Ex.: Checklist para a auditoria interna">`) + `
  ` + campo("ia-propria-texto", "O que a IA deve fazer", `<textarea class="entrada" name="instrucoes" rows="4" maxlength="3000" required placeholder="Ex.: Monte um checklist do que precisa ser apresentado à auditoria interna sobre estas falhas, com o responsável sugerido para cada item."></textarea>`, opCampo{Dica: "Peça análise e orientação. A Sonda já avisa a IA que o uso é defensivo e esconde endereços e segredos."}) + `
  <div class="formulario-acoes"><button class="botao botao--secundario" type="submit">` + ic("ia") + `Criar análise</button></div>
</form></section>`
}

// nomeModeloIA: o nome do modelo para mostrar ("" vira o padrão).
func nomeModeloIA(id string) string {
	sv := regras.ServicosExternos().IA
	if id == "" {
		id = sv.Padrao
	}
	if m, ok := sv.ModeloIADe(id); ok {
		if i := strings.Index(m.Nome, " ("); i > 0 {
			return m.Nome[:i]
		}
		return m.Nome
	}
	return id
}

// TextoIAHTML: o texto da IA em HTML seguro (parágrafos, listas com "- " e blocos de código entre ```).
func TextoIAHTML(t string) string {
	var b strings.Builder
	var lista, codigo []string
	emCodigo := false
	fecharLista := func() {
		if len(lista) > 0 {
			b.WriteString(`<ul>`)
			for _, x := range lista {
				b.WriteString(`<li>` + Esc(x) + `</li>`)
			}
			b.WriteString(`</ul>`)
			lista = nil
		}
	}
	for _, linha := range strings.Split(strings.ReplaceAll(t, "\r", ""), "\n") {
		l := strings.TrimSpace(linha)
		if strings.HasPrefix(l, "```") {
			if emCodigo {
				b.WriteString(`<pre class="evidencia">` + Esc(strings.Join(codigo, "\n")) + `</pre>`)
				codigo = nil
			} else {
				fecharLista()
			}
			emCodigo = !emCodigo
			continue
		}
		if emCodigo {
			codigo = append(codigo, linha)
			continue
		}
		switch {
		case l == "":
			fecharLista()
		case strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "* "):
			lista = append(lista, strings.TrimSpace(l[2:]))
		default:
			fecharLista()
			b.WriteString(`<p>` + Esc(strings.TrimLeft(l, "# ")) + `</p>`)
		}
	}
	fecharLista()
	if emCodigo && len(codigo) > 0 {
		b.WriteString(`<pre class="evidencia">` + Esc(strings.Join(codigo, "\n")) + `</pre>`)
	}
	return b.String()
}

// GruposAbertos: os tipos de falha que contam (sem falso positivo nem risco aceito), da mais grave para a mais leve.
func GruposAbertos(v *banco.Varredura) []Grupo { return Agrupar(abertos(v)) }

// CertezaDoGrupo: a certeza mais forte entre os locais da falha ("" = relatório anterior à 2.1).
func CertezaDoGrupo(g *Grupo) string { return bCertezaGrupo(g) }

// ContagemAbertas: falhas abertas por gravidade.
func ContagemAbertas(v *banco.Varredura) map[string]int { return contagem(abertos(v)) }

// AnteriorDe: a última varredura concluída do mesmo sistema antes desta (nil se não há).
func AnteriorDe(v *banco.Varredura) *banco.Varredura { return anteriorDe(v) }

// ---------- Peças do relatório ----------

var vereditosIA = map[string][3]string{ // rótulo do selo, classe, frase
	"real":           {"IA: parece real", "selo--erro", "A IA acha que a evidência sustenta a falha."},
	"falso_positivo": {"IA: parece alarme falso", "selo--sucesso", "A IA acha que é alarme falso."},
	"incerto":        {"IA: incerta", "selo--contorno", "A IA não conseguiu concluir só com a evidência."},
}

func iaDe(v *banco.Varredura) *banco.AnaliseIA {
	if v == nil {
		return nil
	}
	return v.IA
}

// bSeloIA: o selo da segunda opinião, se houver.
func bSeloIA(g *Grupo, x *bGestao) string {
	if x == nil || iaDe(x.V) == nil || x.V.IA.Triagem[g.ID] == nil {
		return ""
	}
	o := x.V.IA.Triagem[g.ID]
	r, ok := vereditosIA[o.Veredito]
	if !ok {
		return ""
	}
	if descartadaIA(x.V, g.ID) {
		return `<span class="selo selo--sucesso">` + ic("ia") + `Descartada pela IA</span>`
	}
	return `<span class="selo ` + r[1] + `">` + ic("ia") + r[0] + `</span>`
}

// bSecaoIA: segunda opinião e explicação da IA dentro da falha, com o botão de pedir a explicação.
func bSecaoIA(g *Grupo, x *bGestao) string {
	if x == nil {
		return ""
	}
	a := iaDe(x.V)
	s := ""
	if a != nil && a.Triagem[g.ID] != nil {
		o := a.Triagem[g.ID]
		r := vereditosIA[o.Veredito]
		s += `<p class="ia-opiniao"><strong>Revisão pela IA:</strong> ` + Esc(r[2]) + ` ` + Esc(o.Motivo) + ` <span class="texto-3 minimo">(` + Esc(nomeModeloIA(o.Modelo)) + `, ` + dataCompleta(o.Em) + `)</span></p>`
		switch {
		case descartadaIA(x.V, g.ID):
			s += `<form class="nao-imprimir acoes" method="post" action="/varreduras/` + x.V.ID + `/ia-manter">` + campoCsrf(x.C) + `<input type="hidden" name="falha" value="` + Esc(g.ID) + `"><span class="campo-dica">Fora da contagem e do risco geral porque a IA julgou alarme falso.</span><button class="botao botao--secundario botao--pequeno" type="submit">` + ic("check") + `Manter no relatório</button></form>`
		case o.Descartada && o.MantidaPor != "":
			s += `<p class="texto-3 minimo">A IA tinha descartado; ` + Esc(o.MantidaPor) + ` manteve no relatório em ` + dataCompleta(o.MantidaEm) + `.</p>`
		}
	}
	if a != nil && a.Explicacoes[g.ID] != nil {
		e := a.Explicacoes[g.ID]
		s += `<div class="ia-texto prosa">` + TextoIAHTML(e.Texto) + `</div><p class="texto-3 minimo">Escrito por ` + Esc(nomeModeloIA(e.Modelo)) + ` em ` + dataCompleta(e.Em) + `. Confira antes de aplicar.</p>`
	} else if IALigada() && x.V.Enxugada == "" && x.V.Situacao != "rodando" {
		s += `<form class="nao-imprimir" method="post" action="/varreduras/` + x.V.ID + `/ia-explicar">` + campoCsrf(x.C) + `<input type="hidden" name="falha" value="` + Esc(g.ID) + `"><button class="botao botao--secundario botao--pequeno" type="submit">` + ic("ia") + `Explicar com IA</button><span class="campo-dica">Explicação deste caso e correção passo a passo. Leva até um minuto.</span></form>`
	}
	if s == "" {
		return ""
	}
	return `<div class="falha-secao falha-ia"><h4 class="falha-secao-titulo">Inteligência artificial</h4>` + s + `</div>`
}

// bBlocoIA: o resumo para a diretoria e os botões da IA no topo do relatório.
func bBlocoIA(c *Ctx, v *banco.Varredura, grupos []Grupo) string {
	a := iaDe(v)
	resumo := ""
	if a != nil && a.Resumo != nil {
		resumo = `<section class="painel resumo-ia mb-6" aria-labelledby="t-resumo-ia"><div class="secao-cabecalho"><h2 class="secao-titulo" id="t-resumo-ia">` + ic("ia") + `Resumo para a diretoria</h2><span class="secao-descricao">Escrito por ` + Esc(nomeModeloIA(a.Resumo.Modelo)) + ` em ` + dataCompleta(a.Resumo.Em) + `. Confira antes de repassar.</span></div><div class="prosa">` + TextoIAHTML(a.Resumo.Texto) + `</div></section>`
	}
	if !IALigada() || v.Enxugada != "" || v.Situacao == "rodando" || c == nil || c.U == nil {
		return resumo
	}
	botoes := ""
	if resumo == "" {
		botoes += `<form method="post" action="/varreduras/` + v.ID + `/ia-resumo">` + campoCsrf(c) + `<button class="botao botao--secundario botao--pequeno" type="submit">` + ic("ia") + `Resumo para a diretoria</button></form>`
	}
	duvidosas := 0
	for i := range grupos {
		if n := bCertezaGrupo(&grupos[i]); n == regras.CertezaProvavel || n == regras.CertezaIndicio {
			if a == nil || a.Triagem[grupos[i].ID] == nil {
				duvidosas++
			}
		}
	}
	if duvidosas > 0 {
		botoes += `<form method="post" action="/varreduras/` + v.ID + `/ia-triagem">` + campoCsrf(c) + `<button class="botao botao--secundario botao--pequeno" type="submit">` + ic("ia") + `Revisar com IA ` + plural(duvidosas, "falha duvidosa", "falhas duvidosas") + `</button></form>`
	}
	erro := ""
	if a != nil && a.Erro != "" {
		erro = `<span class="campo-dica">Última tentativa automática: ` + Esc(a.Erro) + `</span>`
	}
	analises := bAnalisesIA(c, v)
	if botoes == "" && erro == "" {
		return resumo + analises
	}
	return resumo + `<div class="acoes acoes-ia nao-imprimir mb-6">` + botoes + erro + `</div>` + analises
}

// bAnalisesIA: as análises e perguntas feitas, os botões das que faltam e a pergunta livre.
func bAnalisesIA(c *Ctx, v *banco.Varredura) string {
	a := iaDe(v)
	feitas := ""
	if a != nil {
		for _, d := range AnalisesIA() {
			if t := a.Analises[d.ID]; t != nil {
				feitas += bTextoIADetalhe("analise-"+d.ID, Esc(d.Titulo), t)
			}
		}
		for i := range a.Perguntas {
			q := &a.Perguntas[i]
			feitas += bTextoIADetalhe("pergunta-"+strconv.Itoa(i+1), `Pergunta: `+Esc(q.Pergunta), &banco.TextoIA{Texto: q.Texto, Modelo: q.Modelo, Em: q.Em, Por: q.Por})
		}
	}
	pode := IALigada() && v.Enxugada == "" && v.Situacao != "rodando" && c != nil && c.U != nil
	acoes := ""
	if pode {
		for _, d := range AnalisesIA() {
			if a != nil && a.Analises[d.ID] != nil {
				continue
			}
			acoes += `<form method="post" action="/varreduras/` + v.ID + `/ia-analise">` + campoCsrf(c) + `<input type="hidden" name="analise" value="` + Esc(d.ID) + `"><button class="botao botao--secundario botao--pequeno" type="submit" title="` + Esc(d.Descricao) + `">` + ic("ia") + Esc(d.Titulo) + `</button></form>`
		}
		if acoes != "" {
			acoes = `<div class="acoes acoes-ia nao-imprimir">` + acoes + `</div>`
		}
		acoes += `<form class="pergunta-ia nao-imprimir" method="post" action="/varreduras/` + v.ID + `/ia-pergunta">` + campoCsrf(c) + `<label class="campo-rotulo" for="ia-pergunta">Pergunte à IA sobre esta varredura</label><div class="pergunta-ia-linha"><textarea class="entrada" id="ia-pergunta" name="pergunta" rows="2" maxlength="1000" required placeholder="Ex.: Quais destas falhas alguém de fora conseguiria usar primeiro? O que muda se colocarmos o sistema atrás de VPN?"></textarea><button class="botao botao--primario" type="submit">Perguntar</button></div><span class="campo-dica">A IA responde com base nesta varredura. Leva até um minuto.</span></form>`
	}
	if feitas == "" && acoes == "" {
		return ""
	}
	return `<section class="painel analises-ia mb-6" aria-labelledby="t-analises-ia"><div class="secao-cabecalho"><h2 class="secao-titulo" id="t-analises-ia">` + ic("ia") + `Análises com IA</h2><span class="secao-descricao">Prontas ou feitas pela equipe, sobre as falhas, as tecnologias e o mapa do sistema. Confira antes de agir.</span></div>` + feitas + acoes + `</section>`
}

func bTextoIADetalhe(ancora, titulo string, t *banco.TextoIA) string {
	return `<details class="analise-ia" id="` + Esc(ancora) + `" open><summary><span class="analise-ia-titulo">` + titulo + `</span><span class="texto-3 minimo">` + Esc(nomeModeloIA(t.Modelo)) + `, ` + dataCompleta(t.Em) + `</span></summary><div class="ia-texto prosa">` + TextoIAHTML(t.Texto) + `</div></details>`
}

// dCortar: no máximo n letras, com reticências.
func dCortar(t string, n int) string {
	r := []rune(t)
	if len(r) <= n {
		return t
	}
	return string(r[:n]) + "…"
}
