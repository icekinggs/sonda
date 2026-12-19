package telas

import (
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Inteligência artificial (Sonda 2.2) ----------

// IALigada: o administrador configurou a IA (há chave salva).
func IALigada() bool {
	return D != nil && D.Preferencias.IA != nil && D.Preferencias.IA.Chave != ""
}

// TelaIA: a configuração da inteligência artificial. cfg nil = desligada.
func TelaIA(c Ctx, cfg *banco.ConfigIA) string {
	sv := regras.ServicosExternos().IA
	if cfg == nil {
		cfg = &banco.ConfigIA{}
	}
	modelo := dOuForm(&c, "modelo", cfg.Modelo)
	if modelo == "" {
		modelo = sv.Padrao
	}
	var ops strings.Builder
	for _, m := range sv.Modelos {
		ops.WriteString(`<option value="` + Esc(m.ID) + `"` + dSelected(modelo == m.ID) + `>` + Esc(m.Nome) + `</option>`)
	}
	ph := ""
	if cfg.Chave != "" {
		ph = ` placeholder="••••••••  (salva)"`
	}
	situacao := alerta("info", `<strong>Desligada.</strong> Nada é enviado para fora da Sonda enquanto não houver chave salva.`)
	if cfg.Chave != "" {
		auto := "segunda opinião automática desligada"
		if cfg.Triagem {
			auto = "segunda opinião automática ligada"
		}
		situacao = alerta("sucesso", `<strong>Ligada</strong> com `+Esc(nomeModeloIA(cfg.Modelo))+`; `+auto+`.`)
	}
	desligar := ""
	if cfg.Chave != "" {
		desligar = `<button class="botao botao--fantasma" type="submit" name="desligar" value="1">` + ic("x") + `Desligar e apagar a chave</button>`
	}
	corpo := cabecalho("Inteligência artificial", opCabecalho{Sub: "Segunda opinião sobre as falhas duvidosas, explicação de cada falha para quem vai corrigir e resumo para a diretoria, com o Claude, da Anthropic."}) + avisos(&c) + situacao + `
<div class="grade-lateral grade-lateral--larga">
<form class="formulario" method="post" action="/ia">` + campoCsrf(&c) + `
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Acesso</legend>
    ` + campo("ia-chave", "Chave da API da Anthropic", `<input class="entrada entrada--mono" id="ia-chave" name="chave" type="password" maxlength="300" autocomplete="new-password" spellcheck="false"`+ph+`>`, opCampo{Dica: "Crie em console.anthropic.com → API Keys. Use uma chave só para a Sonda, num espaço de trabalho com limite de gasto. Em branco mantém a chave salva."}) + `
    <div class="campo"><label class="campo-rotulo" for="ia-modelo">Modelo</label><span class="selecao"><select class="entrada" id="ia-modelo" name="modelo">` + ops.String() + `</select>` + ic("baixo") + `</span></div>
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Automático</legend>
    <label class="caixa-selecao"><input type="checkbox" name="triagem" value="1"` + dChecked(dMarcadoForm(&c, "triagem", cfg.Triagem)) + `><span class="caixa-selecao-texto">Segunda opinião no fim de cada varredura</span><span class="campo-dica">Só para as falhas Provável e Indício (as Confirmadas já têm prova). A IA diz se a evidência sustenta a falha ou parece alarme falso. Nada é marcado sozinho: quem decide é a equipe.</span></label>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button><button class="botao botao--secundario" type="submit" name="testar" value="1">` + ic("check") + `Salvar e testar</button>` + desligar + `</div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>No relatório aparecem os botões <strong>Explicar com IA</strong> em cada falha e <strong>Resumo para a diretoria</strong>. O texto fica guardado na varredura: pedir de novo não gasta de novo.</p>
  <p>A IA é uma segunda opinião. O nível de certeza da Sonda (Confirmada, Provável, Indício) continua valendo, e só a equipe marca falso positivo.</p>
  <h2 class="lado-titulo mt-4">Privacidade</h2>
  <p>Antes de enviar, a Sonda troca o endereço do sistema por <code>[sistema]</code> e esconde e-mails, IPs, tokens, senhas e cookies. Vão só o tipo da falha, o caminho da página e o trecho da evidência.</p>
  <p>A chave fica cifrada no servidor e nunca volta para a tela. Cada uso fica na auditoria.</p>
  <h2 class="lado-titulo mt-4">Custo</h2>
  <p>A Anthropic cobra por uso, na conta da chave. Uma explicação ou um resumo custa centavos; a segunda opinião automática é um pedido por varredura.</p>
</aside>
</div>`
	return Layout("Inteligência artificial", corpo, &c, "ia", "")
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
	"falso_positivo": {"IA: parece alarme falso", "selo--sucesso", "A IA acha que pode ser alarme falso. Confira antes de marcar como falso positivo."},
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
		s += `<p class="ia-opiniao"><strong>Segunda opinião:</strong> ` + Esc(r[2]) + ` ` + Esc(o.Motivo) + ` <span class="texto-3 minimo">(` + Esc(nomeModeloIA(o.Modelo)) + `, ` + dataCompleta(o.Em) + `)</span></p>`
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
		botoes += `<form method="post" action="/varreduras/` + v.ID + `/ia-triagem">` + campoCsrf(c) + `<button class="botao botao--secundario botao--pequeno" type="submit">` + ic("ia") + `Segunda opinião sobre ` + plural(duvidosas, "falha duvidosa", "falhas duvidosas") + `</button></form>`
	}
	erro := ""
	if a != nil && a.Erro != "" {
		erro = `<span class="campo-dica">Última tentativa automática: ` + Esc(a.Erro) + `</span>`
	}
	if botoes == "" && erro == "" {
		return resumo
	}
	return resumo + `<div class="acoes acoes-ia nao-imprimir mb-6">` + botoes + erro + `</div>`
}
