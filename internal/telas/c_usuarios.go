package telas

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- 10 Usuários ----------

const (
	admDiasParado          = 60 // conta ativa sem entrar há mais que isso merece revisão
	admDiasSenhaProvisoria = 7
)

// SenhaProvisoria: a senha gerada agora, mostrada uma única vez na tela de usuários.
type SenhaProvisoria struct {
	Login, Senha string
}

// admDiasDesde: dias inteiros desde a data (ok = false sem data).
func admDiasDesde(iso string, agora time.Time) (int, bool) {
	if iso == "" {
		return 0, false
	}
	t, ok := ms(iso)
	if !ok {
		return 0, false
	}
	return int(math.Floor((float64(agora.UnixMilli()) - t) / 86400000)), true
}

func admOu(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// TelaUsuarios: quem pode entrar e o que cada pessoa pode fazer. senhaNova: nil = nenhuma senha a mostrar.
func TelaUsuarios(c *Ctx, lista []*banco.Usuario, senhaNova *SenhaProvisoria) string {
	agora := c.Agora
	var ativos, inativos []*banco.Usuario
	for _, u := range lista {
		if u.Ativo {
			ativos = append(ativos, u)
		} else {
			inativos = append(inativos, u)
		}
	}
	duas := func(u *banco.Usuario) bool { return u.DuasEtapas != nil && u.DuasEtapas.Ativo }
	parado := func(u *banco.Usuario) bool {
		d, ok := admDiasDesde(admOu(u.UltimoAcesso, u.CriadoEm), agora)
		return u.Ativo && !u.TrocarSenha && u.ID != c.U.ID && ok && d >= admDiasParado
	}
	senhaVelha := func(u *banco.Usuario) bool {
		d, ok := admDiasDesde(admOu(u.SenhaProvisoriaEm, u.CriadoEm), agora)
		return u.Ativo && u.TrocarSenha && ok && d >= admDiasSenhaProvisoria
	}
	var parados, senhasVelhas []*banco.Usuario
	nAdmin, nTroca, nSemDuas, adminSemDuas := 0, 0, 0, false
	for _, u := range ativos {
		if parado(u) {
			parados = append(parados, u)
		}
		if senhaVelha(u) {
			senhasVelhas = append(senhasVelhas, u)
		}
		if u.Papel == "admin" {
			nAdmin++
		}
		if u.TrocarSenha {
			nTroca++
		}
		if !duas(u) {
			nSemDuas++
			if u.Papel == "admin" {
				adminSemDuas = true
			}
		}
	}
	type item struct {
		n       int
		rotulo  string
		atencao bool
	}
	pessoas := "pessoas com acesso"
	if len(ativos) == 1 {
		pessoas = "pessoa com acesso"
	}
	exigir := D != nil && D.Preferencias.ExigirDuasEtapas
	resumo := []item{
		{len(ativos), pessoas, false},
		{nAdmin, "administradores", false},
		{nTroca, "aguardando 1º acesso", false},
		{len(parados), "sem entrar há " + strconv.Itoa(admDiasParado) + "+ dias", len(parados) > 0},
		{nSemDuas, "sem duas etapas", !exigir && adminSemDuas},
	}
	// Você no topo; depois administradores e analistas por nome.
	ordem := collate.New(language.BrazilianPortuguese)
	ordenar := func(l []*banco.Usuario) []*banco.Usuario {
		o := append([]*banco.Usuario(nil), l...)
		peso := func(u *banco.Usuario) int {
			if u.Papel == "admin" {
				return 0
			}
			return 1
		}
		sort.SliceStable(o, func(i, j int) bool {
			a, b := o[i], o[j]
			if (a.ID == c.U.ID) != (b.ID == c.U.ID) {
				return a.ID == c.U.ID
			}
			if peso(a) != peso(b) {
				return peso(a) < peso(b)
			}
			return ordem.CompareString(a.Nome, b.Nome) < 0
		})
		return o
	}
	linha := func(u *banco.Usuario) string {
		eu := u.ID == c.U.ID
		var situacao string
		switch {
		case !u.Ativo:
			situacao = `<span class="selo">desativado</span>`
		case u.TrocarSenha:
			situacao = `<span class="selo selo--aviso">` + ic("relogio") + `aguardando 1º acesso</span>`
			if senhaVelha(u) {
				d, _ := admDiasDesde(admOu(u.SenhaProvisoriaEm, u.CriadoEm), agora)
				situacao += `<span class="minimo texto-aviso">senha provisória há ` + plural(d, "dia", "dias") + `</span>`
			}
		case parado(u):
			d, _ := admDiasDesde(admOu(u.UltimoAcesso, u.CriadoEm), agora)
			situacao = `<span class="selo selo--aviso">` + ic("aviso") + `parado há ` + plural(d, "dia", "dias") + `</span>`
		default:
			situacao = `<span class="selo selo--sucesso">ativo</span>`
		}
		// Ações num menu: a tabela não estoura na largura e "Desativar" fica separado, com o aviso junto.
		itemMenu := func(acao, texto string, classe ...string) string {
			return formBotao(c, acao, texto, ou(classe, 0, "botao botao--fantasma botao--pequeno"))
		}
		formEmail := `<form class="menu-acoes-email" method="post" action="/usuarios/` + u.ID + `/email">` + campoCsrf(c) + `<label class="campo-rotulo" for="email-` + u.ID + `">E-mail da conta da empresa</label><span class="menu-acoes-email-linha"><input class="entrada" id="email-` + u.ID + `" name="email" type="email" maxlength="200" value="` + Esc(u.Email) + `" placeholder="nome@empresa.com.br"><button class="botao botao--secundario botao--pequeno" type="submit">Salvar</button></span></form>`
		var acoesU string
		switch {
		case eu:
			acoesU = `<a class="botao botao--secundario botao--pequeno" href="/conta">` + ic("cadeado") + `Minha senha</a><details class="confirmar menu-acoes"><summary class="botao botao--fantasma botao--pequeno" aria-label="E-mail de ` + Esc(u.Nome) + `">E-mail` + ic("baixo", "icone--14") + `</summary><div class="confirmar-caixa menu-acoes-caixa">` + formEmail + `</div></details>`
		case !u.Ativo:
			acoesU = formBotao(c, "/usuarios/"+u.ID+"/ativo", "Reativar")
		default:
			papel := "Tornar administrador"
			if u.Papel == "admin" {
				papel = "Tornar analista"
			}
			desligar := ""
			if duas(u) {
				desligar = itemMenu("/usuarios/"+u.ID+"/duasetapas", ic("cadeado")+"Desligar duas etapas (perdeu o celular)")
			}
			acoesU = `<details class="confirmar menu-acoes"><summary class="botao botao--secundario botao--pequeno" aria-label="Ações para ` + Esc(u.Nome) + `">Ações` + ic("baixo", "icone--14") + `</summary>
<div class="confirmar-caixa menu-acoes-caixa" role="menu">
  ` + itemMenu("/usuarios/"+u.ID+"/papel", ic("usuarios")+papel) + `
  ` + itemMenu("/usuarios/"+u.ID+"/senha", ic("cadeado")+"Redefinir senha") + `
  ` + desligar + `
  ` + formEmail + `
  <hr>
  <p><strong>Desativar ` + Esc(u.Nome) + `?</strong> A pessoa sai na hora e não consegue mais entrar. O histórico continua na auditoria.</p>
  ` + itemMenu("/usuarios/"+u.ID+"/ativo", "Desativar", "botao botao--perigo-cheio botao--pequeno") + `
</div></details>`
		}
		classe := ""
		if eu {
			classe = ` class="linha-propria"`
		} else if !u.Ativo {
			classe = ` class="linha-inativa"`
		}
		voce := ""
		if eu {
			voce = `<span class="selo selo--marca">você</span>`
		}
		email := ""
		if u.Email != "" {
			email = ` · ` + Esc(u.Email)
		}
		papel := `<span class="papel">Analista</span>`
		if u.Papel == "admin" {
			papel = `<span class="papel papel--admin">` + ic("cadeado", "icone--14") + `Administrador</span>`
		}
		duasTxt := ""
		if u.Ativo && duas(u) {
			duasTxt = `<span class="minimo texto-sucesso">` + ic("cadeado", "icone--14") + `duas etapas</span>`
		}
		entrou := "nunca entrou"
		if u.UltimoAcesso != "" {
			entrou = `entrou <time datetime="` + Esc(u.UltimoAcesso) + `" title="` + Esc(dataCompleta(u.UltimoAcesso)) + `">` + relativa(u.UltimoAcesso, agora) + `</time>`
		}
		return `<tr` + classe + `>
  <td class="celula-topo"><div class="celula-linha"><span class="avatar" aria-hidden="true">` + Esc(iniciais(u.Nome)) + `</span><div class="celula-principal"><div class="celula-linha"><span class="nome sem-quebra">` + Esc(u.Nome) + `</span>` + voce + `</div><span class="endereco">` + Esc(u.Login) + email + `</span></div></div></td>
  <td data-rotulo="Papel">` + papel + `</td>
  <td data-rotulo="Situação"><div class="usuario-situacao">` + situacao + duasTxt + `<span class="minimo texto-3">` + entrou + `</span></div></td>
  <td class="acoes-linha"><div class="acoes">` + acoesU + `</div></td>
</tr>`
	}
	tabela := func(l []*banco.Usuario, rotulo string) string {
		var b strings.Builder
		for _, u := range ordenar(l) {
			b.WriteString(linha(u))
		}
		return `<div class="tabela-envoltorio"><table class="tabela tabela--lista tabela-usuarios">
      <caption class="visualmente-oculto">` + rotulo + `</caption>
      <thead><tr><th scope="col">Nome</th><th scope="col">Papel</th><th scope="col">Situação</th><th scope="col"><span class="visualmente-oculto">Ações</span></th></tr></thead>
      <tbody>` + b.String() + `</tbody>
    </table></div>`
	}
	nomes := func(l []*banco.Usuario) string {
		var p []string
		for i, u := range l {
			if i == 3 {
				break
			}
			p = append(p, Esc(u.Nome))
		}
		s := strings.Join(p, ", ")
		if len(l) > 3 {
			s += " e mais " + strconv.Itoa(len(l)-3)
		}
		return s
	}
	alertas := ""
	if len(parados) > 0 {
		alertas += alerta("aviso", `<strong>`+plural(len(parados), "conta ativa está parada", "contas ativas estão paradas")+`</strong> há mais de `+strconv.Itoa(admDiasParado)+` dias: `+nomes(parados)+`.<span class="alerta-detalhe">Conta que ninguém usa é porta de entrada. Se a pessoa saiu da equipe, desative em Ações.</span>`)
	}
	if len(senhasVelhas) > 0 {
		alertas += alerta("aviso", `<strong>`+plural(len(senhasVelhas), "senha provisória", "senhas provisórias")+` sem uso há mais de `+strconv.Itoa(admDiasSenhaProvisoria)+` dias</strong>: `+nomes(senhasVelhas)+`.<span class="alerta-detalhe">Ela pode ter ficado em uma conversa ou e-mail. Redefina a senha e passe a nova direto para a pessoa.</span>`)
	}
	sso := admPrefAtivo("sso")
	ligado := ""
	if sso {
		ligado = " (ligado)"
	}
	contaEmpresa := `<a class="botao botao--secundario" href="/usuarios/conta-empresa">` + ic("entrar") + `Conta da empresa` + ligado + `</a>`
	senha := ""
	if senhaNova != nil {
		senha = `<section class="senha-provisoria" role="status" aria-labelledby="t-senha">
  <p class="senha-provisoria-topo" id="t-senha">` + ic("cadeado") + `Senha provisória de ` + Esc(senhaNova.Login) + `</p>
  <div class="senha-valor-linha"><code class="senha-valor" tabindex="0" aria-label="Senha provisória: ` + Esc(senhaNova.Senha) + `">` + Esc(senhaNova.Senha) + `</code><span class="pequeno texto-2">Um clique seleciona tudo. Copie com Ctrl+C.</span></div>
  <p>Passe para a pessoa por um canal seguro. Esta senha <strong>não aparece de novo</strong> e será trocada no primeiro acesso.</p>
</section>`
	}
	var res strings.Builder
	for _, r := range resumo {
		cls := ""
		if r.n == 0 {
			cls += " usuarios-resumo-item--zero"
		}
		if r.atencao {
			cls += " usuarios-resumo-item--atencao"
		}
		res.WriteString(`<div class="usuarios-resumo-item` + cls + `"><dt>` + r.rotulo + `</dt><dd>` + strconv.Itoa(r.n) + `</dd></div>`)
	}
	desativados := ""
	if len(inativos) > 0 {
		desativados = `<details class="usuarios-desativados"><summary>` + ic("direita", "icone--14") + `Desativados <span class="contagem">` + strconv.Itoa(len(inativos)) + `</span><span class="texto-3"> · não conseguem entrar; o histórico continua na auditoria</span></summary>` + tabela(inativos, "Pessoas desativadas") + `</details>`
	}
	sozinho := ""
	if len(lista) == 1 {
		sozinho = `<p class="usuarios-sozinho">` + ic("usuarios") + `<span>Só você tem acesso por enquanto. Crie contas para quem vai rodar varreduras: cada pessoa entra com o próprio usuário, e tudo fica registrado na auditoria.</span></p>`
	}
	dicaEmail := "Serve para entrar com a conta da empresa, se for ligado."
	if sso {
		dicaEmail = "Com ele, a pessoa entra com a conta da empresa."
	}
	analista, admin := " checked", ""
	if c.Papel == "admin" {
		analista, admin = "", " checked"
	}
	corpo := cabecalho("Usuários", opCabecalho{Sub: "Quem pode entrar na Sonda e o que cada pessoa pode fazer.", Acoes: contaEmpresa}) + avisos(c) + `
` + senha + `
<div class="usuarios">
  <section class="usuarios-lista" aria-labelledby="t-lista">
    <h2 class="visualmente-oculto" id="t-lista">Pessoas</h2>
    <dl class="usuarios-resumo">` + res.String() + `</dl>
    ` + alertas + `
    ` + tabela(ativos, "Pessoas com acesso") + `
    ` + desativados + `
    ` + sozinho + `
  </section>
  <aside class="usuarios-lado">
    <section class="painel usuarios-novo" aria-labelledby="t-criar">
      <form class="painel-corpo formulario formulario--compacto" method="post" action="/usuarios">` + campoCsrf(c) + `
        <h2 class="secao-titulo" id="t-criar">Novo usuário</h2>
        ` + campo("campo-nome", "Nome", `<input class="entrada" name="nome" type="text" maxlength="80" autocomplete="off" placeholder="Ex.: Rafael Lima" required value="`+Esc(c.Nome)+`">`) + `
        ` + campo("campo-usuario", "Usuário", `<input class="entrada entrada--mono" name="login" type="text" pattern="[a-zA-Z0-9._-]{3,40}" autocomplete="off" placeholder="rafael.lima" required autocapitalize="none" spellcheck="false" value="`+Esc(c.Login)+`">`, opCampo{Dica: "Letras, números, ponto, hífen ou sublinhado."}) + `
        ` + campo("campo-email", "E-mail", `<input class="entrada" name="email" type="email" maxlength="200" autocomplete="off" placeholder="rafael.lima@empresa.com.br" value="`+Esc(c.Email)+`">`, opCampo{Opc: true, Dica: dicaEmail}) + `
        <fieldset class="campo">
          <legend class="campo-rotulo">Papel</legend>
          <div class="papel-opcoes">
            <label class="papel-opcao"><input type="radio" name="papel" value="analista"` + analista + `><span class="papel-opcao-nome">Analista</span><span class="papel-opcao-texto">Roda varreduras e lê os relatórios.</span></label>
            <label class="papel-opcao"><input type="radio" name="papel" value="admin"` + admin + `><span class="papel-opcao-nome">Administrador</span><span class="papel-opcao-texto">Também cadastra sistemas e usuários, vê a auditoria e atualiza.</span></label>
          </div>
        </fieldset>
        <button class="botao botao--primario botao--bloco" type="submit">` + ic("mais") + `Criar usuário</button>
      </form>
      <div class="painel-rodape usuarios-novo-nota">` + ic("info", "icone--14") + `<span>A Sonda gera uma senha provisória, mostrada uma única vez. A pessoa troca no primeiro acesso. Para tirar o acesso, desative: o histórico continua na auditoria.</span></div>
    </section>
  </aside>
</div>`
	return Layout("Usuários", corpo, c, "usuarios", "")
}
