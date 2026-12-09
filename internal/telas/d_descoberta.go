package telas

import (
	"sort"
	"strings"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Descobrir sistemas (nomes do domínio nos certificados públicos) ----------

// DescobertaRodando: a busca em andamento.
type DescobertaRodando struct {
	Dominio string
	Desde   string
}

// OpcoesDescoberta: o que a tela Descobrir sistemas recebe.
type OpcoesDescoberta struct {
	D          *banco.Descoberta  // nil = nunca procurou
	Rodando    *DescobertaRodando // nil = nenhuma busca agora
	Sugerido   string             // domínio sugerido
	Cadastrado func(nome string) bool
}

// TelaDescoberta: procura os nomes do domínio nos certificados públicos e mostra os não cadastrados.
func TelaDescoberta(c Ctx, o OpcoesDescoberta) string {
	d := o.D
	if d == nil {
		d = &banco.Descoberta{}
	}
	cadastrado := o.Cadastrado
	if cadastrado == nil {
		cadastrado = func(string) bool { return false }
	}
	rodando := o.Rodando
	dominio := d.Dominio
	if dominio == "" {
		dominio = o.Sugerido
	}
	dominio = dOuForm(&c, "dominio", dominio)
	nomes := d.Nomes
	var ativos, fora, pendentes, tomaveis []banco.NomeDescoberto
	for _, x := range nomes {
		if x.IP != "" {
			ativos = append(ativos, x)
			if !cadastrado(x.Nome) {
				pendentes = append(pendentes, x)
			}
		} else {
			fora = append(fora, x)
		}
		if x.Tomada != nil {
			tomaveis = append(tomaveis, x)
		}
	}
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	ordem := collate.New(language.BrazilianPortuguese) // o localeCompare do JavaScript
	menor := func(a, b banco.NomeDescoberto) bool {
		if x := b2i(b.Tomada != nil) - b2i(a.Tomada != nil); x != 0 {
			return x < 0
		}
		if x := b2i(b.Novo) - b2i(a.Novo); x != 0 {
			return x < 0
		}
		if x := b2i(b.Atencao) - b2i(a.Atencao); x != 0 {
			return x < 0
		}
		return ordem.CompareString(a.Nome, b.Nome) < 0
	}
	linha := func(x banco.NomeDescoberto) string {
		ja := cadastrado(x.Nome)
		s := `<tr><td><div class="celula-linha"><span class="mono">` + Esc(x.Nome) + `</span>`
		if x.Novo {
			s += `<span class="selo selo--marca">novo</span>`
		}
		if x.Atencao {
			s += `<span class="selo selo--aviso" title="O nome parece de ambiente de teste, antigo ou de administração">` + ic("aviso") + `atenção</span>`
		}
		if x.Tomada != nil {
			s += `<span class="selo selo--erro">` + ic("aviso") + `pode ser tomado</span>`
		}
		s += `</div>`
		if x.Tomada != nil {
			s += `<span class="minimo texto-erro">` + Esc(x.Tomada.Motivo) + `</span>`
		}
		s += `</td>
<td class="mono texto-2">` + dSe(x.IP != "", Esc(x.IP), `<span class="texto-3">não responde</span>`) + `</td>
<td class="texto-2 sem-quebra">`
		if x.Primeiro != "" {
			p := strings.Split(x.Primeiro, "-")
			for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
				p[i], p[j] = p[j], p[i]
			}
			s += Esc(strings.Join(p, "/"))
		} else {
			s += "—"
		}
		s += `</td>
<td>`
		if ja {
			s += `<span class="selo selo--sucesso">` + ic("check") + `Cadastrado</span>`
		} else if x.IP != "" {
			s += `<a class="botao botao--secundario botao--pequeno" href="/sistemas/novo?url=` + dCodificarURI("https://"+x.Nome) + `&amp;nome=` + dCodificarURI(x.Nome) + `">` + ic("mais") + `Cadastrar</a>`
		}
		return s + `</td></tr>`
	}
	tabela := func(lista []banco.NomeDescoberto) string {
		l := append([]banco.NomeDescoberto(nil), lista...)
		sort.SliceStable(l, func(i, j int) bool { return menor(l[i], l[j]) })
		s := `<div class="tabela-envoltorio" tabindex="0" role="region" aria-label="Nomes encontrados"><table class="tabela tabela--densa"><thead><tr><th scope="col">Nome</th><th scope="col">Endereço no DNS</th><th scope="col">Primeiro certificado</th><th scope="col"><span class="visualmente-oculto">Ação</span></th></tr></thead><tbody>`
		for _, x := range l {
			s += linha(x)
		}
		return s + `</tbody></table></div>`
	}
	resultado := ""
	switch {
	case rodando != nil:
		resultado = `<div class="alerta alerta--info" role="status">` + ic("relogio") + `<div><strong>Procurando nomes de ` + Esc(rodando.Dominio) + `…</strong> Pode levar alguns minutos num domínio grande. Esta página recarrega sozinha.</div></div>`
	case d.Erro != "":
		resultado = alerta("erro", `<strong>A busca falhou</strong> (`+relativa(d.ErroEm, c.Agora)+`): `+Esc(d.Erro))
	case len(nomes) == 0:
		if d.Em != "" {
			resultado = `<p class="texto-3">Nenhum nome encontrado nos certificados públicos deste domínio.</p>`
		}
	default:
		pend := ""
		if len(pendentes) > 0 {
			pend = ` · ` + plural(len(pendentes), "não está cadastrado", "não estão cadastrados")
		}
		tom := ""
		if len(tomaveis) > 0 {
			var l []string
			for i, x := range tomaveis {
				if i == 5 {
					break
				}
				l = append(l, `<span class="mono">`+Esc(x.Nome)+`</span>`)
			}
			tom = alerta("erro", `<strong>`+plural(len(tomaveis), "nome pode ser tomado", "nomes podem ser tomados")+` por qualquer pessoa</strong>: `+strings.Join(l, ", ")+dSe(len(tomaveis) > 5, " e outros", "")+`.<span class="alerta-detalhe">O nome aponta para um serviço de nuvem que não existe mais. Quem criar o serviço com esse nome passa a responder pela empresa. Apague o registro CNAME no DNS.</span>`)
		}
		atencao := 0
		for _, x := range pendentes {
			if x.Atencao {
				atencao++
			}
		}
		at := ""
		if atencao > 0 {
			at = alerta("aviso", `<strong>`+plural(atencao, "nome parece", "nomes parecem")+` de homologação, teste, sistema antigo ou administração</strong> e não `+dSe(atencao == 1, "está cadastrado", "estão cadastrados")+`. Esses costumam ser esquecidos, sem atualização e com senha fraca.`)
		}
		foraHTML := ""
		if len(fora) > 0 {
			aberto := false
			for _, x := range fora {
				if x.Tomada != nil {
					aberto = true
				}
			}
			foraHTML = `<details class="mt-4"` + dSe(aberto, " open", "") + `><summary>` + plural(len(fora), "nome não responde mais", "nomes não respondem mais") + ` no DNS</summary>` + tabela(fora) + `</details>`
		}
		resultado = `<section class="secao" aria-labelledby="t-achados">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-achados">` + plural(len(ativos), "nome responde", "nomes respondem") + ` no DNS` + pend + `</h2><span class="minimo texto-3">` + Esc(d.Dominio) + ` · ` + relativa(d.Em, c.Agora) + `</span></div>
  ` + tom + `
  ` + at + `
  ` + dSe(len(ativos) > 0, tabela(ativos), "") + `
  ` + foraHTML + `
</section>`
	}
	crtsh := strings.TrimSuffix(regras.ServicosExternos().Enderecos["crtsh"].URL, "/")
	refresh := ""
	if rodando != nil {
		refresh = "5"
	}
	return Layout("Descobrir sistemas", cabecalho("Descobrir sistemas", opCabecalho{Sobre: migalha("/sistemas", "Sistemas", "Descobrir"), Sub: "Todo site com HTTPS público ganha um registro nos certificados públicos. A Sonda procura os nomes do domínio da empresa e mostra os que ainda não estão cadastrados."})+avisos(&c)+`
<div class="grade-lateral grade-lateral--larga">
<div>
<form class="formulario mb-6" method="post" action="/sistemas/descobrir">`+campoCsrf(&c)+`
  <div class="formulario-linha formulario-linha--botao">
    `+campo("desc-dominio", "Domínio", `<input class="entrada entrada--mono" id="desc-dominio" name="dominio" type="text" maxlength="253" required spellcheck="false" autocapitalize="none" placeholder="empresa.com.br" value="`+Esc(dominio)+`">`)+`
    <button class="botao botao--primario" type="submit"`+dSe(rodando != nil, " disabled", "")+`>`+ic("globo")+`Procurar</button>
  </div>
  <label class="caixa-selecao"><input type="checkbox" name="avisar" value="1"`+dChecked(dMarcadoForm(&c, "avisar", d.Avisar))+`><span class="caixa-selecao-texto">Procurar toda semana e avisar quando aparecer nome novo</span><span class="campo-dica">O aviso vai pelos canais da tela Avisos. <button class="botao-link" type="submit" name="salvar" value="1">Só salvar esta opção</button></span></label>
</form>
`+resultado+`
</div>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>A Sonda consulta o <a href="`+Esc(crtsh)+`" rel="noopener noreferrer" target="_blank">crt.sh</a>, que guarda todos os certificados HTTPS públicos, e pergunta ao DNS se cada nome ainda existe. Ela <strong>não testa</strong> esses sites: só o que for cadastrado.</p>
  <p>Também confere se algum nome aponta para um serviço de nuvem (Azure, AWS, GitHub Pages, Heroku e outros) que não existe mais. Para isso, abre só a página inicial dos nomes que apontam para esses serviços.</p>
  <p>Nomes como <span class="mono">homologacao.</span>, <span class="mono">teste.</span>, <span class="mono">antigo.</span> e <span class="mono">admin.</span> aparecem marcados: costumam ficar esquecidos e sem atualização.</p>
  <h2 class="lado-titulo mt-4">O que não aparece</h2>
  <p>Sistemas só com HTTP, só na rede interna ou com certificado da CA da própria empresa não entram nos certificados públicos.</p>
</aside>
</div>`, &c, "sistemas", refresh)
}
