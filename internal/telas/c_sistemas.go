package telas

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- 09 Sistemas ----------

// TelaSistemas: a lista de sistemas cadastrados. nomes: id do usuário → nome (quem cadastrou); lista: as varreduras.
func TelaSistemas(c *Ctx, sistemas []*banco.Sistema, nomes map[string]string, lista []*banco.Varredura) string {
	agora := c.Agora
	linha := func(s *banco.Sistema) string {
		var daqui []*banco.Varredura
		for _, v := range lista {
			if v.SistemaID == s.ID {
				daqui = append(daqui, v)
			}
		}
		sort.SliceStable(daqui, func(a, b int) bool { return daqui[a].Inicio > daqui[b].Inicio })
		var ultima, conc *banco.Varredura
		if len(daqui) > 0 {
			ultima = daqui[0]
		}
		for _, v := range daqui {
			if v.Situacao == "concluída" {
				conc = v
				break
			}
		}
		pior := ""
		if conc != nil {
			pior = piorSev(contagem(abertos(conc)))
		}
		manut := ""
		if EmManutencao(s, agora) {
			manut = ` <span class="selo selo--aviso" title="` + Esc(s.Manutencao.Motivo) + `">` + ic("relogio", "icone--14") + `manutenção até ` + FimManutencao(s.Manutencao) + `</span>`
		} else if ManutencaoFutura(s, agora) {
			manut = ` <span class="selo selo--contorno" title="` + Esc(s.Manutencao.Motivo) + `">manutenção marcada para ` + diaHora(s.Manutencao.De) + `</span>`
		}
		obs := ""
		if s.Obs != "" {
			obs = `<span class="minimo texto-3">` + Esc(s.Obs) + `</span>`
		}
		resp := ""
		if r := s.Responsavel; r != nil {
			nome := r.Nome
			if nome == "" && len(r.Emails) > 0 {
				nome = r.Emails[0]
			}
			falhou := ""
			if r.Ultimo != nil && !r.Ultimo.OK {
				falhou = ` <span class="texto-erro">· aviso falhou</span>`
			}
			resp = `<span class="minimo texto-2 sistema-responsavel" title="` + Esc(strings.Join(r.Emails, ", ")) + `">` + ic("usuarios", "icone--14") + Esc(nome) + falhou + `</span>`
		}
		login := `<span class="texto-3">—</span>`
		if s.Login != nil {
			login = `<div class="celula-principal"><span>automático</span><span class="endereco">` + Esc(s.Login.Usuario) + `</span>` + formBotao(c, "/sistemas/"+s.ID+"/testar", ic("entrar")+"Testar login", "botao botao--link pequeno") + `</div>`
		}
		cert := "exige válido"
		if s.Inseguro {
			cert = `<span class="selo selo--contorno">interno aceito</span>`
		}
		var ult string
		switch {
		case ultima == nil:
			ult = `<span class="texto-3">nunca</span>`
		case ultima.Situacao == "concluída":
			ult = quando(agora, ultima.Inicio)
		default:
			det := diaMes(ultima.Inicio) + " " + hora(ultima.Inicio)
			if ultima.Situacao == "rodando" {
				det = relativa(ultima.Inicio, agora)
			}
			ult = `<span>` + selo(ultima.Situacao) + `<span class="situacao-detalhe">` + det + `</span></span>`
		}
		if s.Agenda != nil {
			p := isoJS(*ProximaDoSistema(s))
			ult += `<span class="agenda-proxima">` + ic("relogio", "icone--14") + `<span>` + DescricaoAgenda(s.Agenda) + `<span class="texto-3"> · próxima ` + diaMes(p) + ` ` + hora(p) + `</span></span></span>`
		}
		if s.Bloqueio != nil {
			ult += `<span class="agenda-proxima">` + ic("proibido", "icone--14") + `<span>` + TextoBloqueio(s.Bloqueio) + `</span></span>`
		}
		nota := ""
		if conc != nil {
			nota = SeloNota(NotaDe(conc, agora))
		}
		if pior != "" {
			nota += gravidade(pior)
		} else if conc != nil {
			nota += `<span class="texto-3 pequeno">nenhuma falha</span>`
		} else {
			nota += `<span class="texto-3 pequeno">—</span>`
		}
		quem := nomes[s.CriadoPor]
		if quem == "" {
			quem = "—"
		}
		criado := ""
		if s.CriadoEm != "" {
			criado = dataCurta(s.CriadoEm)
		}
		return `<tr id="s-` + s.ID + `">
  <td class="celula-topo"><div class="celula-principal"><span class="nome">` + Esc(s.Nome) + manut + `</span><span class="endereco">` + Esc(semProtocolo(s.URL)) + `</span>` + obs + resp + `</div></td>
  <td data-rotulo="Login">` + login + `</td>
  <td data-rotulo="Certificado" class="sem-quebra">` + cert + `</td>
  <td data-rotulo="Última varredura"><div class="celula-principal">` + ult + `</div></td>
  <td data-rotulo="Nota"><div class="celula-linha">` + nota + `</div></td>
  <td class="coluna-opcional" data-rotulo="Cadastrado"><div class="data"><span class="sem-quebra">` + Esc(quem) + `</span><span class="data-completa">` + criado + `</span></div></td>
  <td class="acoes-linha"><div class="acoes"><a class="botao botao--secundario botao--pequeno" href="/sistemas/` + s.ID + `">` + ic("lapis") + `Editar</a>` + confirmar(c, "/sistemas/"+s.ID+"/remover", ic("lixo")+`<span class="so-movel">Remover</span>`, `<strong>Remover `+Esc(s.Nome)+`?</strong> Ninguém mais poderá iniciar varreduras nele. Os relatórios antigos continuam no histórico.`, "Remover sistema", "botao botao--fantasma botao--pequeno", "Remover "+s.Nome) + `</div></td>
</tr>`
	}
	novo := `<a class="botao botao--secundario" href="/sistemas/descobrir">` + ic("globo") + `Descobrir sistemas</a><a class="botao botao--primario" href="/sistemas/novo">` + ic("mais") + `Cadastrar sistema</a>`
	corpo := cabecalho("Sistemas", opCabecalho{Sub: "Só estes endereços podem ser testados. A varredura nunca sai do caminho cadastrado.", Acoes: novo}) + avisos(c) + "\n"
	if len(sistemas) > 0 {
		var linhas strings.Builder
		for _, s := range sistemas {
			linhas.WriteString(linha(s))
		}
		corpo += `<div class="tabela-envoltorio"><table class="tabela tabela--lista">
  <caption class="visualmente-oculto">Sistemas cadastrados</caption>
  <thead><tr><th scope="col" class="coluna-larga">Sistema</th><th scope="col">Login</th><th scope="col">Certificado</th><th scope="col">Última varredura</th><th scope="col">Nota</th><th scope="col" class="coluna-opcional">Cadastrado por</th><th scope="col"><span class="visualmente-oculto">Ações</span></th></tr></thead>
  <tbody>` + linhas.String() + `</tbody>
</table></div>`
	} else {
		corpo += `<div class="vazio"><span class="vazio-icone">` + ic("sistemas") + `</span><h2 class="vazio-titulo">Nenhum sistema cadastrado</h2><p class="vazio-texto">Cadastre o endereço de cada sistema da empresa, por exemplo https://homologacao.empresa.com.br/portal. A varredura fica presa a esse caminho.</p><div class="acoes">` + novo + `</div></div>`
	}
	return Layout("Sistemas", corpo, c, "sistemas", "")
}

// admSel: a caixa de seleção do formulário da agenda (o "sel" do campoAgenda).
func admSel(id, nome, rotulo string, opcoes [][2]string, atual string) string {
	var b strings.Builder
	for _, o := range opcoes {
		s := ""
		if atual == o[0] {
			s = " selected"
		}
		b.WriteString(`<option value="` + o[0] + `"` + s + `>` + o[1] + `</option>`)
	}
	return `<div class="campo"><label class="campo-rotulo" for="` + id + `">` + rotulo + `</label><span class="selecao"><select class="entrada" id="` + id + `" name="` + nome + `">` + b.String() + `</select>` + ic("baixo") + `</span></div>`
}

// admCampoAgenda: o grupo "Varredura agendada" do formulário do sistema (a nil = sem agenda).
func admCampoAgenda(a *banco.Agenda, agora time.Time) string {
	if a == nil {
		a = &banco.Agenda{}
	}
	dia := "undefined"
	if a.Dia != nil {
		dia = strconv.Itoa(*a.Dia)
	}
	diaSemana, diaMesV := "1", "1"
	if a.Freq == "semanal" {
		diaSemana = dia
	}
	if a.Freq == "mensal" {
		diaMesV = dia
		if a.Dia == nil {
			diaMesV = ""
		}
	}
	horaA := a.Hora
	if horaA == "" {
		horaA = "02:00"
	}
	max := "80"
	if a.Max != 0 {
		max = strconv.Itoa(a.Max)
	}
	post := ""
	if a.Post {
		post = " checked"
	}
	var dias [][2]string
	for i, d := range DiasSemana {
		r := []rune(d)
		dias = append(dias, [2]string{strconv.Itoa(i), strings.ToUpper(string(r[0])) + string(r[1:])})
	}
	return `<fieldset class="formulario-grupo" aria-describedby="agenda-nota">
    <legend class="visualmente-oculto">Varredura agendada</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Varredura agendada ` + opcional + `</p>
    <div class="duas-colunas">
      ` + admSel("agenda-freq", "agendaFreq", "Repetir", [][2]string{{"", "Não agendar"}, {"diaria", "Todo dia"}, {"semanal", "Toda semana"}, {"mensal", "Todo mês"}}, a.Freq) + `
      <div class="so-agenda">` + campo("agenda-hora", "Horário", `<input class="entrada num" name="agendaHora" type="time" value="`+Esc(horaA)+`">`) + `</div>
    </div>
    <div class="so-agenda so-semanal">` + admSel("agenda-dia-semana", "agendaDiaSemana", "Dia da semana", dias, diaSemana) + `</div>
    <div class="so-agenda so-mensal">` + campo("agenda-dia-mes", "Dia do mês", `<input class="entrada num" name="agendaDiaMes" type="number" min="1" max="28" value="`+Esc(diaMesV)+`">`, opCampo{Dica: "De 1 a 28, para existir em todos os meses."}) + `</div>
    <div class="so-agenda"><div class="duas-colunas">
      ` + campo("agenda-max", "Páginas, no máximo", `<input class="entrada num" name="agendaMax" type="number" min="1" max="500" value="`+Esc(max)+`">`) + `
      <label class="caixa-selecao"><input type="checkbox" name="agendaPost" value="1"` + post + `><span class="caixa-selecao-texto">Testar formulários (POST)</span><span class="campo-dica">Pode gravar dados de teste no sistema.</span></label>
    </div></div>
    <p class="campo-dica" id="agenda-nota">Na hora do servidor da Sonda (agora são ` + hora(isoJS(agora)) + `). Usa o login automático, se houver. Falhas novas e erros são avisados pelos canais da tela Avisos.</p>
  </fieldset>`
}

// admCampoResponsavel: quem cuida do sistema (recebe por e-mail os avisos e resumos só dele).
func admCampoResponsavel(r *banco.Responsavel, agora time.Time) string {
	if r == nil {
		r = &banco.Responsavel{}
	}
	situacao := ""
	if !admPrefAtivo("avisos", "email") {
		situacao = alerta("aviso", `O e-mail está desligado na tela <a href="/avisos#canal-email">Avisos</a>. O responsável fica registrado, mas só recebe depois que o e-mail for ligado lá.`)
	} else if r.Ultimo != nil {
		if r.Ultimo.OK {
			situacao = `<p class="minimo texto-sucesso">` + ic("check", "icone--14") + `Último aviso entregue ` + relativa(r.Ultimo.Em, agora) + `.</p>`
		} else {
			situacao = alerta("erro", `<strong>O último aviso ao responsável falhou</strong> (`+relativa(r.Ultimo.Em, agora)+`): `+Esc(r.Ultimo.Detalhe))
		}
	}
	return `<fieldset class="formulario-grupo" aria-describedby="responsavel-nota">
    <legend class="visualmente-oculto">Responsável</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Responsável ` + opcional + `</p>
    <div class="duas-colunas">
      ` + campo("campo-resp-nome", "Nome", `<input class="entrada" name="responsavelNome" type="text" maxlength="80" autocomplete="off" placeholder="Ex.: Equipe do Portal" value="`+Esc(r.Nome)+`">`) + `
      ` + campo("campo-resp-emails", "E-mail", `<input class="entrada" name="responsavelEmails" type="text" maxlength="500" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="portal@empresa.com.br" value="`+Esc(strings.Join(r.Emails, ", "))+`">`) + `
    </div>
    <p class="campo-dica" id="responsavel-nota">Recebe por e-mail só o que é deste sistema: falhas novas, varredura agendada que falhou, certificado perto de vencer, falhas atrasadas (toda segunda) e o resumo do mês. Segue as escolhas da tela Avisos. Até 5 e-mails, separados por vírgula. Apague para parar de enviar.</p>
    ` + situacao + `
  </fieldset>`
}

// dicaPaginaLogin: na versão em JavaScript era só "Apague para desligar o login automático.".
const dicaPaginaLogin = "Em branco, com usuário e senha preenchidos, usa o endereço do sistema. Para desligar o login automático, apague este campo e deixe a senha em branco."

// campoRede: onde o sistema fica (só na Sonda 2; a versão em JavaScript não tem).
func campoRede(atual string) string {
	op := func(v, t string) string {
		return `<option value="` + v + `"` + dSelected(atual == v) + `>` + t + `</option>`
	}
	return campo("campo-rede", "Onde o sistema fica", `<span class="selecao"><select class="entrada" name="rede">`+
		op("", "Descobrir pelo endereço (IP interno = rede interna)")+op("externa", "Na internet")+op("interna", "Só na rede interna")+
		`</select>`+ic("baixo")+`</span>`, opCampo{Dica: "Sistema só da rede interna não passa pelos testes que valem apenas na internet, como a proteção contra e-mail falso do domínio, e porta aberta conta como risco da rede interna. Os testes da aplicação são os mesmos."})
}

// TelaSistemaForm: cadastrar (s sem ID, ou nil) ou editar um sistema. Com erro, s é o rascunho do que foi digitado.
func TelaSistemaForm(c *Ctx, s *banco.Sistema) string {
	if s == nil {
		s = &banco.Sistema{}
	}
	agora := c.Agora
	editar := s.ID != ""
	titulo, tituloCab, atual, acao, botao := "Cadastrar sistema", "Cadastrar sistema", "Novo", "/sistemas", "Cadastrar sistema"
	if editar {
		titulo, tituloCab, atual, acao, botao = "Editar sistema", Esc(s.Nome), "Editar", "/sistemas/"+s.ID, "Salvar alterações"
	}
	marcado := func(b bool) string {
		if b {
			return " checked"
		}
		return ""
	}
	login := s.Login
	if login == nil {
		login = &banco.LoginSistema{}
	}
	login2 := s.Login2
	if login2 == nil {
		login2 = &banco.LoginSistema{}
	}
	salva := func(senha string) []opCampo {
		if senha != "" {
			return []opCampo{{Dica: "Salva. Deixe em branco para manter."}}
		}
		return nil
	}
	totpPh := ` placeholder="Chave do app autenticador ou otpauth://…"`
	totpDica := "Se o login pede o código de um app autenticador: ao cadastrar o usuário de teste no app, copie a chave que aparece ao lado do QR code e cole aqui. A Sonda gera o código sozinha. Fica cifrada."
	if login.Totp != "" {
		totpPh = ` placeholder="••••••••  (salvo)"`
		totpDica = `Salvo: a Sonda gera o código de 6 dígitos sozinha. Deixe em branco para manter. <label class="caixa-selecao caixa-selecao--inline"><input type="checkbox" name="loginTotpTirar" value="1"><span class="caixa-selecao-texto">Apagar</span></label>`
	}
	navServ := `<strong>Nenhum navegador (Edge ou Chrome) encontrado neste servidor</strong>: veja o tutorial de instalação.`
	if c.NavegadorServidor != "" {
		navServ = `Navegador neste servidor: <span class="mono">` + Esc(c.NavegadorServidor) + `</span>.`
	}
	perfil := s.Perfil
	if perfil == "" {
		perfil = "padrao"
	}
	var perfis strings.Builder
	rg := regras.Atual()
	for _, k := range rg.OrdemPerfis {
		sel := ""
		if perfil == k {
			sel = " selected"
		}
		perfis.WriteString(`<option value="` + k + `"` + sel + `>` + rg.Perfis[k].Nome + `</option>`)
	}
	openapi := ""
	if s.OpenAPI != nil {
		openapi = *s.OpenAPI
	}
	bloqueio := s.Bloqueio
	if bloqueio == nil {
		bloqueio = &banco.Faixa{}
	}
	// Janela de manutenção que já acabou não volta para o formulário.
	mt := &banco.Manutencao{}
	if s.Manutencao != nil {
		if fim, ok := lerData(s.Manutencao.Ate); !ok || fim.After(agora) {
			mt = s.Manutencao
		}
	}
	corpo := cabecalho(tituloCab, opCabecalho{Sobre: migalha("/sistemas", "Sistemas", atual)}) + avisos(c) + `
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-sistema" method="post" action="` + acao + `">` + campoCsrf(c) + `
  ` + campo("campo-nome", "Nome", `<input class="entrada" name="nome" type="text" maxlength="80" placeholder="Ex.: Portal do Cliente (homologação)" required value="`+Esc(s.Nome)+`">`) + `
  ` + campo("campo-url", "Endereço do sistema", `<input class="entrada entrada--mono" name="url" type="url" maxlength="300" placeholder="https://homologacao.empresa.com.br/sistema" required spellcheck="false" autocapitalize="none" inputmode="url" value="`+Esc(s.URL)+`">`, opCampo{Dica: "A varredura não sai deste caminho."}) + `
  <label class="caixa-selecao"><input type="checkbox" name="inseguro" value="1" aria-describedby="cert-dica"` + marcado(s.Inseguro) + `><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica" id="cert-dica">Marque se o sistema usa certificado emitido pela CA da própria empresa ou autoassinado. Sem isso, a varredura para em erro de certificado.</span></label>
  ` + campoRede(s.Rede) + `
  ` + campo("obs", "Observação", `<textarea class="entrada" name="obs" rows="2" maxlength="120" placeholder="Ex.: Evitar entre 18h e 20h">`+Esc(s.Obs)+`</textarea>`, opCampo{Opc: true}) + `
  ` + admCampoResponsavel(s.Responsavel, agora) + `
  <fieldset class="formulario-grupo" aria-describedby="login-nota">
    <legend class="visualmente-oculto">Login automático</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Login automático ` + opcional + `</p>
    ` + campo("campo-login-pagina", "Página de login", `<input class="entrada entrada--mono" name="loginUrl" type="url" maxlength="300" placeholder="https://…/sistema/login" spellcheck="false" autocapitalize="none" inputmode="url" value="`+Esc(login.URL)+`">`, opCampo{Dica: dicaPaginaLogin}) + `
    <div class="duas-colunas">
      ` + campo("campo-login-usuario", "Usuário", `<input class="entrada" name="loginUsuario" type="text" maxlength="120" autocomplete="off" autocapitalize="none" spellcheck="false" value="`+Esc(login.Usuario)+`">`) + `
      ` + campo("campo-login-senha", "Senha", `<input class="entrada" name="loginSenha" type="password" maxlength="200" autocomplete="new-password">`, salva(login.Senha)...) + `
    </div>
    ` + campo("campo-login-totp", "Código de verificação (2 fatores)", `<input class="entrada entrada--mono" name="loginTotp" type="password" maxlength="400" autocomplete="off" spellcheck="false"`+totpPh+`>`, opCampo{Opc: true, Dica: totpDica}) + `
    <label class="caixa-selecao"><input type="checkbox" name="loginNavegador" value="1"` + marcado(login.Navegador) + `><span class="caixa-selecao-texto">Entrar pelo navegador (SSO)</span><span class="campo-dica">Para login pela Microsoft (Entra ID), Keycloak, ADFS, Okta ou tela montada por JavaScript. A Sonda abre a página de login num navegador sem janela, preenche cada etapa (usuário, senha, código, "continuar conectado") e volta ao sistema. Precisa do Edge ou do Chrome no servidor. O Google costuma bloquear navegador automático.</span></label>
    <p class="formulario-grupo-titulo mt-2">Segundo usuário, sem privilégios ` + opcional + `</p>
    <div class="duas-colunas">
      ` + campo("campo-login2-usuario", "Usuário comum", `<input class="entrada" name="login2Usuario" type="text" maxlength="120" autocomplete="off" autocapitalize="none" spellcheck="false" value="`+Esc(login2.Usuario)+`">`) + `
      ` + campo("campo-login2-senha", "Senha", `<input class="entrada" name="login2Senha" type="password" maxlength="200" autocomplete="new-password">`, salva(login2.Senha)...) + `
    </div>
    <p class="campo-dica">Com um usuário de perfil menor, a Sonda confere se ele abre, digitando o endereço, as páginas que só aparecem para o usuário principal. Apague o usuário para desligar.</p>
    <p class="alerta alerta--info alerta--sem-margem" id="login-nota">` + ic("info") + `<span>Use usuários criados só para testes. As senhas ficam cifradas no servidor e nunca voltam para a tela.</span></p>
  </fieldset>
  <fieldset class="formulario-grupo">
    <legend class="visualmente-oculto">API e sistemas modernos</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">API e sistemas modernos ` + opcional + `</p>
    ` + campo("campo-openapi", "Especificação da API (Swagger/OpenAPI)", `<input class="entrada entrada--mono" name="openapi" type="url" maxlength="300" placeholder="https://…/swagger/v1/swagger.json" spellcheck="false" autocapitalize="none" inputmode="url" value="`+Esc(openapi)+`">`, opCampo{Dica: "Em JSON, no mesmo endereço do sistema. Em branco, a Sonda procura nos endereços mais comuns. Cada rota vira um teste, inclusive os campos do corpo JSON."}) + `
    <label class="caixa-selecao"><input type="checkbox" name="navegador" value="1"` + marcado(s.Navegador) + `><span class="caixa-selecao-texto">Abrir as páginas num navegador</span><span class="campo-dica">Para sistemas em React, Angular ou Vue: a Sonda abre as telas num navegador sem janela e testa as chamadas de API que elas fazem. Sem marcar, ela faz isso sozinha quando percebe uma tela assim. ` + navServ + `</span></label>
  </fieldset>
  <fieldset class="formulario-grupo">
    <legend class="visualmente-oculto">Perfil de varredura</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Perfil de varredura</p>
    <div class="campo"><label class="campo-rotulo" for="campo-perfil">Perfil</label><span class="selecao"><select class="entrada" id="campo-perfil" name="perfil">` + perfis.String() + `</select>` + ic("baixo") + `</span>
      <p class="campo-dica">Vale para as varreduras agendadas e para quem escolhe "Do sistema". Para sistema em produção, <strong>Só configuração</strong> não manda nada nos parâmetros.</p></div>
  </fieldset>
  <fieldset class="formulario-grupo" aria-describedby="bloqueio-nota">
    <legend class="visualmente-oculto">Horário proibido</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Horário proibido ` + opcional + `</p>
    <div class="duas-colunas horario-proibido">
      ` + campo("bloqueio-de", "Não testar das", `<input class="entrada num" name="bloqueioDe" type="time" value="`+Esc(bloqueio.De)+`">`) + `
      ` + campo("bloqueio-ate", "Até", `<input class="entrada num" name="bloqueioAte" type="time" value="`+Esc(bloqueio.Ate)+`">`) + `
    </div>
    <p class="campo-dica" id="bloqueio-nota">Por exemplo, das 08:00 às 18:00, para não atrapalhar quem usa o sistema. Nesse horário ninguém inicia varredura nele, a agendada espera, e a que estiver rodando para sozinha. Deixe em branco para liberar o dia todo.</p>
  </fieldset>
  <fieldset class="formulario-grupo" aria-describedby="manutencao-nota">
    <legend class="visualmente-oculto">Janela de manutenção</legend>
    <p class="formulario-grupo-titulo" aria-hidden="true">Janela de manutenção ` + opcional + `</p>
    <div class="duas-colunas">
      ` + campo("manutencao-de", "Começa", `<input class="entrada num" name="manutencaoDe" type="datetime-local" value="`+Esc(paraCampoData(mt.De))+`">`, opCampo{Dica: "Em branco: agora."}) + `
      ` + campo("manutencao-ate", "Termina", `<input class="entrada num" name="manutencaoAte" type="datetime-local" value="`+Esc(paraCampoData(mt.Ate))+`">`) + `
    </div>
    ` + campo("manutencao-motivo", "Motivo", `<input class="entrada" name="manutencaoMotivo" type="text" maxlength="120" autocomplete="off" placeholder="Ex.: troca de servidor, versão nova em implantação" value="`+Esc(mt.Motivo)+`">`, opCampo{Opc: true}) + `
    <p class="campo-dica" id="manutencao-nota">Para uma parada planejada, de até 30 dias. Durante a janela, ninguém inicia varredura no sistema, a que estiver rodando para e nenhum aviso dele é enviado (falhas novas, atrasadas, certificado). A agenda continua como está: a varredura que cair na janela roda uma vez quando ela acabar. Apague o fim para encerrar antes.</p>
  </fieldset>
  ` + admCampoAgenda(s.Agenda, agora) + `
  <div class="formulario-acoes">
    <button class="botao botao--primario" type="submit">` + botao + `</button>
    <a class="botao botao--fantasma" href="/sistemas">Cancelar</a>
  </div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como o endereço limita a varredura</h2>
  <p>Com <span class="mono">…/portal</span> cadastrado, a Sonda visita <span class="mono">…/portal/busca</span> e <span class="mono">…/portal/cadastro/clientes</span>, mas nunca <span class="mono">…/financeiro</span> nem outro domínio, mesmo que haja links para eles.</p>
  <p>Tentativas de começar fora desse caminho são recusadas e ficam registradas na auditoria.</p>
</aside>
</div>`
	return Layout(titulo, corpo, c, "sistemas", "")
}
