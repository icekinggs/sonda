package telas

import (
	"math"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- 05 Varreduras ----------

// FiltroVarreduras: o filtro do histórico (vazio = todos).
type FiltroVarreduras struct {
	Sistema  string
	Situacao string
}

// FormVarredura: o que foi enviado no formulário de nova varredura (para mostrar de novo depois de um erro).
type FormVarredura struct {
	Sistema string
	Caminho string
	Perfil  string
}

// OpVarreduras: os dados da tela de varreduras.
type OpVarreduras struct {
	Lista    []*banco.Varredura // da mais recente para a mais antiga
	Sistemas []*banco.Sistema
	Nomes    map[string]string // id de quem iniciou → nome
	Filtro   FiltroVarreduras
	Form     FormVarredura
}

// ordem das situações no filtro (a do objeto SITUACOES do JavaScript)
var aOrdemSituacoes = []string{"rodando", "concluída", "cancelada", "falhou", "interrompida"}

// TelaVarreduras: nova varredura e histórico.
func TelaVarreduras(c Ctx, o OpVarreduras) string {
	agora := c.Agora
	admin := c.U.Papel == "admin"
	lista, filtro, form := o.Lista, o.Filtro, o.Form
	var rodando []*banco.Varredura
	for _, v := range lista {
		if v.Situacao == "rodando" {
			rodando = append(rodando, v)
		}
	}
	doSistema := lista
	if filtro.Sistema != "" {
		doSistema = nil
		for _, v := range lista {
			if v.SistemaID == filtro.Sistema {
				doSistema = append(doSistema, v)
			}
		}
	}
	mostradas := doSistema
	if filtro.Situacao != "" {
		mostradas = nil
		for _, v := range doSistema {
			if v.Situacao == filtro.Situacao {
				mostradas = append(mostradas, v)
			}
		}
	}
	link := func(sistema, situacao string) string {
		var p []string
		if sistema != "" {
			p = append(p, "sistema="+aFormURL(sistema))
		}
		if situacao != "" {
			p = append(p, "situacao="+aFormURL(situacao))
		}
		if len(p) == 0 {
			return "/varreduras"
		}
		return "/varreduras?" + strings.Join(p, "&")
	}
	filtroLink := func(href, texto string, atual bool, n int) string {
		a, cont := "", ""
		if atual {
			a = ` aria-current="true"`
		}
		if n >= 0 {
			cont = ` <span class="contagem">` + itoa(n) + `</span>`
		}
		return `<a class="filtro" href="` + Esc(href) + `"` + a + `>` + texto + cont + `</a>`
	}
	// nomes dos sistemas: o da varredura, trocado pelo do cadastro (na ordem em que aparecem)
	var ordemSis []string
	nomeSis := map[string]string{}
	por := func(id, nome string) {
		if _, ok := nomeSis[id]; !ok {
			ordemSis = append(ordemSis, id)
		}
		nomeSis[id] = nome
	}
	quantas := map[string]int{}
	for _, v := range lista {
		por(v.SistemaID, v.Sistema)
		quantas[v.SistemaID]++
	}
	for _, s := range o.Sistemas {
		por(s.ID, s.Nome)
	}
	filtros := ""
	if len(lista) > 0 {
		sis := ""
		for _, id := range ordemSis {
			if quantas[id] > 0 {
				sis += filtroLink(link(id, filtro.Situacao), Esc(nomeSis[id]), filtro.Sistema == id, quantas[id])
			}
		}
		sit := ""
		for _, k := range aOrdemSituacoes {
			n := 0
			for _, v := range doSistema {
				if v.Situacao == k {
					n++
				}
			}
			if n > 0 {
				sit += filtroLink(link(filtro.Sistema, k), situacoes[k][0], filtro.Situacao == k, n)
			}
		}
		filtros = `<nav class="filtros" aria-label="Filtrar histórico">
  <div class="filtro-grupo"><span class="filtro-grupo-rotulo">Sistema</span>` + filtroLink(link("", filtro.Situacao), "Todos", filtro.Sistema == "", len(lista)) + sis + `</div>
  <div class="filtro-grupo"><span class="filtro-grupo-rotulo">Situação</span>` + filtroLink(link(filtro.Sistema, ""), "Todas", filtro.Situacao == "", -1) + sit + `</div>
</nav>`
	}
	linha := func(v *banco.Varredura) string {
		n := contagem(abertos(v))
		nome := v.Sistema
		if nome == "" {
			nome = semProtocolo(v.Alvo)
		}
		logado := ""
		if loginOk(v) {
			logado = seloLogado
		}
		quem := o.Nomes[v.UsuarioID]
		if quem == "" {
			quem = "—"
		}
		return `<tr>
  <td class="celula-topo"><div class="celula-principal"><div class="celula-linha"><a href="/varreduras/` + v.ID + `">` + Esc(nome) + `</a>` + logado + `</div><span class="endereco">` + Esc(semProtocolo(v.Alvo)) + `</span></div></td>
  <td data-rotulo="Por">` + Esc(quem) + `</td>
  <td data-rotulo="Início">` + quando(agora, v.Inicio) + `</td>
  <td data-rotulo="Situação">` + comSituacao(v) + `</td>
  ` + celulasContagem(n, v.Situacao == "falhou") + `
</tr>`
	}
	const limite = 200
	historico := ""
	if len(lista) > 0 {
		tabela := `<p class="pequeno texto-3">Nenhuma varredura com esse filtro.</p>`
		if len(mostradas) > 0 {
			var corpo strings.Builder
			for _, v := range mostradas[:min(limite, len(mostradas))] {
				corpo.WriteString(linha(v))
			}
			tabela = `<div class="tabela-envoltorio"><table class="tabela tabela--lista">
    <caption class="visualmente-oculto">Histórico de varreduras, da mais recente para a mais antiga</caption>
    <thead><tr><th scope="col">Sistema</th><th scope="col">Por</th><th scope="col">Início</th><th scope="col">Situação</th>` + thContagem + `</tr></thead>
    <tbody>` + corpo.String() + `</tbody>
  </table></div>
  <div class="paginacao"><span>Mostrando ` + itoa(min(limite, len(mostradas))) + ` de ` + itoa(len(mostradas)) + `</span><span></span></div>`
		}
		historico = `<section class="secao" aria-labelledby="t-hist">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-hist">Histórico <span class="contagem">` + itoa(len(lista)) + `</span></h2></div>
  ` + filtros + `
  ` + tabela + `
</section>`
	}

	if len(o.Sistemas) == 0 {
		titulo := "Nenhum sistema liberado ainda"
		fim := `<p class="vazio-texto">Peça a um administrador para cadastrar os sistemas que você vai testar.</p>`
		if admin {
			titulo = "Cadastre os sistemas da empresa para começar"
			fim = `<div class="acoes"><a class="botao botao--primario" href="/sistemas/novo">` + ic("mais") + `Cadastrar sistema</a></div>`
		}
		return Layout("Varreduras", cabecalho("Varreduras")+avisos(&c)+`<div class="vazio"><span class="vazio-icone">`+ic("sistemas")+`</span>
<h2 class="vazio-titulo">`+titulo+`</h2>
<p class="vazio-texto">A Sonda só testa endereços que um administrador cadastrou. Cada sistema define até onde a varredura pode ir, e se ela entra logada.</p>
`+fim+`</div>`+historico, &c, "varreduras", "")
	}
	escolhido := form.Sistema
	if escolhido == "" {
		escolhido = filtro.Sistema
	}
	opcoes := ""
	for _, s := range o.Sistemas {
		sel, lg := "", ""
		if s.ID == escolhido {
			sel = " selected"
		}
		if s.Login != nil {
			lg = " — login automático"
		}
		opcoes += `<option value="` + s.ID + `"` + sel + `>` + Esc(s.Nome) + ` — ` + Esc(semProtocolo(s.URL)) + lg + `</option>`
	}
	// Perfis: vêm das regras, na ordem do arquivo.
	rg := regras.Atual()
	perfil := func(k, nome, desc string) string {
		ch := ""
		if form.Perfil == k {
			ch = " checked"
		}
		return `<label class="perfil-opcao"><input type="radio" name="perfil" value="` + k + `"` + ch + `><span class="perfil-opcao-nome">` + nome + `</span><span class="perfil-opcao-desc">` + desc + `</span></label>`
	}
	perfis := perfil("", "Do sistema", "O perfil escolhido no cadastro do sistema (Padrão, se nenhum).")
	for _, k := range rg.OrdemPerfis {
		p := rg.Perfis[k]
		perfis += perfil(k, p.Nome, p.Descricao)
	}
	maxSim := 0
	if D != nil {
		maxSim = D.Config.MaxSimultaneas
	}
	nomesRod := ""
	if len(rodando) > 0 {
		n := make([]string, len(rodando))
		for i, v := range rodando {
			n[i] = Esc(v.Sistema)
		}
		nomesRod = ` (` + strings.Join(n, ", ") + `)`
	}
	if historico == "" {
		historico = `<div class="vazio"><span class="vazio-icone">` + ic("varredura") + `</span><h2 class="vazio-titulo">Nenhuma varredura ainda</h2><p class="vazio-texto">Escolha um sistema acima e clique em Iniciar varredura. O relatório aparece aqui quando terminar.</p></div>`
	}
	return Layout("Varreduras", cabecalho("Varreduras")+avisos(&c)+`
<section class="painel mb-6" aria-labelledby="t-nova">
  <form class="painel-corpo formulario formulario--compacto" method="post" action="/varreduras">`+campoCsrf(&c)+`
    <h2 class="secao-titulo" id="t-nova">Nova varredura</h2>
    <div class="formulario-linha">
      <div class="campo"><label class="campo-rotulo" for="sistema">Sistema</label>
        <span class="selecao"><select class="entrada" id="sistema" name="sistema" required>`+opcoes+`</select>`+ic("baixo")+`</span></div>
      <div class="campo"><label class="campo-rotulo" for="caminho"><span>Começar em `+opcional+`</span></label>
        <input class="entrada entrada--mono" id="caminho" name="caminho" type="text" maxlength="300" placeholder="/cadastro/clientes" spellcheck="false" autocapitalize="none" aria-describedby="caminho-dica" value="`+Esc(form.Caminho)+`"></div>
      <button class="botao botao--primario" type="submit">`+ic("play")+`Iniciar varredura</button>
    </div>
    <p class="campo-dica" id="caminho-dica">Caminho dentro do sistema escolhido. Vazio: começa pelo endereço cadastrado. A varredura nunca sai do endereço do sistema.</p>
    <fieldset class="perfis"><legend class="campo-rotulo">Perfil</legend>
      <div class="perfis-opcoes">`+perfis+`</div>
    </fieldset>
    <details class="opcoes-avancadas"><summary>`+ic("direita", "icone--14")+`Opções avançadas</summary>
      <div class="opcoes-avancadas-corpo">
        `+campo("cabecalhos", "Cabeçalhos extras", `<textarea class="entrada entrada--mono" name="cabecalhos" rows="3" spellcheck="false" placeholder="Cookie: sessao=…&#10;Authorization: Bearer …" aria-describedby="cabecalhos-dica"></textarea>`, opCampo{Dica: "Um por linha, em vez do login automático: cole o Cookie ou Authorization de uma sessão aberta. Não fica salvo.", Opc: true})+`
        `+campo("max-paginas", "Máximo de páginas", `<input class="entrada num" name="max" type="number" min="1" max="500" value="80">`, opCampo{Dica: "Vale para os perfis Padrão e Só configuração. Os outros têm o seu."})+`
        <div class="largura-total"><label class="caixa-selecao"><input type="checkbox" name="post" value="1" aria-describedby="post-aviso"><span class="caixa-selecao-texto">Testar formulários POST</span>
          <span class="aviso-campo" id="post-aviso">`+ic("aviso")+`Pode criar registros no sistema e pedir a recuperação de senha do usuário de teste: prefira homologação.</span></label></div>
        <div class="largura-total"><label class="caixa-selecao"><input type="checkbox" name="forca" value="1" aria-describedby="forca-aviso"><span class="caixa-selecao-texto">Testar limite de tentativas de login</span>
          <span class="aviso-campo" id="forca-aviso">`+ic("aviso")+`Erra a senha 6 vezes com um usuário inexistente (não bloqueia conta real). Só com login configurado.</span></label></div>
      </div>
    </details>
  </form>
  <div class="painel-rodape">Até `+itoa(maxSim)+` varreduras rodam ao mesmo tempo. Agora: <strong class="num">`+itoa(len(rodando))+` rodando</strong>`+nomesRod+`.</div>
</section>
`+historico, &c, "varreduras", "")
}

// ---------- 06 Andamento ----------

var aEtapas = []string{"Fazendo login", "Verificando HTTPS", "Rastreando páginas", "Procurando arquivos expostos", "Testando parâmetros", "Rodando templates do Nuclei", "Finalizando"}

var aEstadoEtapa = map[string]string{"feita": "concluída", "atual": "em andamento", "pendente": "a fazer"}

const aPrumo = `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><g class="prumo-movel"><path class="prumo-fio" d="M12 0v9"/><path class="prumo-peso" d="M7.6 9.2h8.8a.6.6 0 0 1 .5.92l-4.4 7.1a.6.6 0 0 1-1 0l-4.4-7.1a.6.6 0 0 1 .5-.92z"/></g></svg>`

// aInteiro: o +texto || 0 do JavaScript, como inteiro.
func aInteiro(s string) int {
	f := aNumero(s)
	if math.IsNaN(f) {
		return 0
	}
	return int(f)
}

// TelaAndamento: a varredura rodando (a página se atualiza sozinha). quem: o nome de quem iniciou.
func TelaAndamento(c Ctx, v *banco.Varredura, quem string) string {
	agora := c.Agora
	f := lerFase(v.Fase)
	atual := -1
	for i, e := range aEtapas {
		if e == f.Nome {
			atual = i
			break
		}
	}
	var etapas strings.Builder
	for i, e := range aEtapas {
		if e == "Fazendo login" && !v.Logado {
			continue
		}
		estado := "pendente"
		if atual >= 0 {
			if i < atual {
				estado = "feita"
			} else if i == atual {
				estado = "atual"
			}
		}
		marcador := ""
		switch estado {
		case "feita":
			marcador = ic("check")
		case "atual":
			marcador = aPrumo
		}
		detalhe, corrente, barra := "", "", ""
		if estado == "atual" {
			corrente = ` aria-current="step"`
			barra = strings.Replace(aBarraFase(v), " mt-2", "", 1)
			if f.Detalhe != "" {
				d := f.Detalhe
				if f.Nome == "Rastreando páginas" {
					d = plural(aInteiro(f.Detalhe), "página", "páginas")
				}
				detalhe = `<span class="etapa-detalhe">` + Esc(d) + `</span>`
			}
		}
		etapas.WriteString(`<li class="etapa etapa--` + estado + `"` + corrente + `><span class="etapa-marcador">` + marcador + `</span><div class="etapa-texto"><span class="etapa-nome">` + e + `<span class="visualmente-oculto"> (` + aEstadoEtapa[estado] + `)</span></span>` + detalhe + barra + `</div></li>`)
	}
	grupos := Agrupar(v.Achados)
	var contadores [][2]string
	if f.Nome == "Rastreando páginas" {
		contadores = append(contadores, [2]string{itoa(aInteiro(f.Detalhe)), "Páginas encontradas"})
	}
	if f.Total >= 0 {
		contadores = append(contadores, [2]string{itoa(f.Feito) + `<small> de ` + itoa(f.Total) + `</small>`, "Parâmetros testados"})
	}
	contadores = append(contadores, [2]string{itoa(len(grupos)), "Falhas até agora"})
	cont := ""
	for _, x := range contadores {
		cont += `<div class="contador"><span class="contador-valor">` + x[0] + `</span><span class="contador-rotulo">` + x[1] + `</span></div>`
	}
	vistos := map[string]bool{}
	lista := ""
	i := 0
	for j := len(v.Achados) - 1; j >= 0; j-- {
		a := &v.Achados[j]
		if vistos[a.ID] {
			continue
		}
		vistos[a.ID] = true
		info := infoDe(a)
		qtd := 0
		for _, x := range v.Achados {
			if x.ID == a.ID {
				qtd++
			}
		}
		nova, mais := "", ""
		if i == 0 {
			nova = " falha-ao-vivo--nova"
		}
		if qtd > 1 {
			mais = ` e mais ` + itoa(qtd-1)
		}
		lista += `<li class="falha-ao-vivo` + nova + `">` + gravidade(info.Sev) + `<span class="linha-item-titulo">` + Esc(info.Titulo) + `</span><span class="linha-item-sub mono">` + Esc(a.URL) + mais + `</span></li>`
		i++
	}
	if lista != "" {
		lista = `<ul class="lista-linhas ao-vivo-lista" aria-live="polite">` + lista + `</ul>`
	} else {
		lista = `<p class="pequeno texto-3">Nenhuma ainda.</p>`
	}
	nome := v.Sistema
	if nome == "" {
		nome = v.Alvo
	}
	nomeCurto := v.Sistema
	if nomeCurto == "" {
		nomeCurto = semProtocolo(v.Alvo)
	}
	acoesTopo := ""
	if v.UsuarioID == c.U.ID || c.U.Papel == "admin" {
		acoesTopo = confirmar(&c, `/varreduras/`+v.ID+`/cancelar`, ic("parar")+`Cancelar varredura`, `<strong>Cancelar a varredura de `+Esc(nome)+`?</strong> As falhas já encontradas ficam no relatório; o resto não será testado.`, "Sim, cancelar", "botao botao--perigo")
	}
	return Layout(`Varredura `+nome, cabecalho(Esc(nomeCurto)+` `+selo("rodando"), opCabecalho{
		Sobre: migalha("/varreduras", "Varreduras", "Em andamento"), Sub: `<span class="relatorio-endereco">` + Esc(v.Alvo) + `</span>`, Acoes: acoesTopo,
	})+avisos(&c)+`
<p class="atualizacao-viva mb-6" role="status">`+ic("atualizar")+`Iniciada `+relativa(v.Inicio, agora)+` por `+Esc(quem)+` (`+dataCompleta(v.Inicio)+`). Esta página se atualiza sozinha a cada 4 segundos.</p>
<div class="andamento">
  <section aria-labelledby="t-etapas"><h2 class="secao-titulo mb-4" id="t-etapas">Etapas</h2><ol class="etapas">`+etapas.String()+`</ol></section>
  <section aria-labelledby="t-ao-vivo">
    <div class="contadores">`+cont+`</div>
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-ao-vivo">Falhas encontradas até agora</h2><span class="minimo texto-3">mais recentes primeiro</span></div>
    `+lista+`
    <p class="minimo texto-3 mt-4">O relatório completo, com risco, correção e evidência de cada falha, fica pronto quando a varredura terminar.</p>
  </section>
</div>`+diarioHTML(v.ID), &c, "varreduras", "4")
}
