package telas

import (
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Avisos ----------

// OpcoesAvisos: o que a tela Avisos recebe. Av nil = nada configurado.
type OpcoesAvisos struct {
	Av           *banco.Avisos
	Sugestao     string // endereço sugerido para o link nos avisos
	Responsaveis int    // quantos sistemas têm responsável
}

type dSituacaoCanal struct {
	selo, linha, erro string
}

// TelaAvisos: canais de aviso (e-mail, Teams, Telegram, Slack, webhook) e quando avisar.
func TelaAvisos(c Ctx, o OpcoesAvisos) string {
	av := o.Av
	if av == nil {
		av = &banco.Avisos{}
	}
	vazio := &banco.CanalAviso{}
	canalOu := func(x *banco.CanalAviso) *banco.CanalAviso {
		if x == nil {
			return vazio
		}
		return x
	}
	e, t, g, sk, w := canalOu(av.Email), canalOu(av.Teams), canalOu(av.Telegram), canalOu(av.Slack), canalOu(av.Webhook)
	val := func(campoForm, salvo string) string { return Esc(dOuForm(&c, campoForm, salvo)) }
	marcado := func(campoForm string, salvo bool) string { return dChecked(dMarcadoForm(&c, campoForm, salvo)) }
	sel := func(id, nome, rotulo string, opcoes [][2]string, atual string) string {
		s := `<div class="campo"><label class="campo-rotulo" for="` + id + `">` + rotulo + `</label><span class="selecao"><select class="entrada" id="` + id + `" name="` + nome + `">`
		for _, op := range opcoes {
			s += `<option value="` + op[0] + `"` + dSelected(atual == op[0]) + `>` + op[1] + `</option>`
		}
		return s + `</select>` + ic("baixo") + `</span></div>`
	}
	const salvo = "••••••••  (salvo)"
	type canalDef struct {
		id, nome string
		x        *banco.CanalAviso
		ativo    string
	}
	canais := []canalDef{{"email", "E-mail", e, "emailAtivo"}, {"teams", "Microsoft Teams", t, "teamsAtivo"}, {"telegram", "Telegram", g, "telegramAtivo"}, {"slack", "Slack", sk, "slackAtivo"}, {"webhook", "Webhook", w, "webhookAtivo"}}
	ligado := func(campoAtivo string, x *banco.CanalAviso) bool { return dMarcadoForm(&c, campoAtivo, x.Ativo) }

	// Situação de cada canal, em uma linha: ligado ou não e como foi o último envio.
	situacao := func(canal string, x *banco.CanalAviso) dSituacaoCanal {
		est := av.Estado[canal]
		if !x.Ativo {
			return dSituacaoCanal{selo: `<span class="selo selo--contorno">Desligado</span>`, linha: "Não envia nada."}
		}
		if est == nil {
			return dSituacaoCanal{selo: `<span class="selo selo--marca">Ligado</span>`, linha: "Ainda não enviou nenhum aviso. Mande um teste."}
		}
		if est.Ok {
			return dSituacaoCanal{selo: `<span class="selo selo--sucesso">` + ic("check") + `Funcionando</span>`, linha: "Último envio deu certo " + relativa(est.Em, c.Agora) + "."}
		}
		return dSituacaoCanal{selo: `<span class="selo selo--erro">` + ic("aviso") + `Com erro</span>`, linha: "O último envio falhou " + relativa(est.Em, c.Agora) + ".", erro: est.Detalhe}
	}
	cartoes := ""
	nenhum := true
	for _, k := range canais {
		s := situacao(k.id, k.x)
		cartoes += `<a class="canal-cartao` + dSe(s.erro != "", " canal-cartao--erro", "") + `" href="#canal-` + k.id + `"><span class="canal-cartao-topo"><span class="canal-cartao-nome">` + k.nome + `</span>` + s.selo + `</span><span class="canal-cartao-linha">` + s.linha + `</span></a>`
		if k.x.Ativo {
			nenhum = false
		}
	}

	bloco := func(id, titulo, texto, corpo string) string {
		return `<section class="ajuste" aria-labelledby="` + id + `"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="` + id + `">` + titulo + `</h2>` + texto + `</div><div class="ajuste-campos">` + corpo + `</div></section>`
	}
	// Canal desligado mostra só a caixa de ligar; os campos aparecem ao marcar (CSS :has, sem JavaScript).
	canal := func(canalID, nome string, x *banco.CanalAviso, campoAtivo, rotuloLigar, ajuda, campos string) string {
		s := situacao(canalID, x)
		rodape := ""
		if s.erro != "" {
			rodape = alerta("erro", `<strong>O último envio falhou</strong> (`+relativa(av.Estado[canalID].Em, c.Agora)+`): `+Esc(s.erro))
		} else if x.Ativo {
			rodape = `<p class="pequeno texto-3 estado-aviso">` + s.linha + `</p>`
		}
		return `<section class="ajuste canal" id="canal-` + canalID + `" aria-labelledby="t-` + canalID + `"><div class="ajuste-texto"><h2 class="ajuste-titulo canal-titulo" id="t-` + canalID + `">` + nome + ` ` + s.selo + `</h2>` + ajuda + `</div><div class="ajuste-campos">
    <label class="caixa-selecao canal-ligar"><input type="checkbox" name="` + campoAtivo + `" value="1"` + dChecked(ligado(campoAtivo, x)) + `><span class="caixa-selecao-texto">` + rotuloLigar + `</span></label>
    <div class="canal-campos">` + campos + `
      ` + rodape + `
      <div class="formulario-acoes"><button class="botao botao--secundario botao--pequeno" type="submit" name="testar" value="` + canalID + `">` + ic("sino") + `Salvar e enviar teste</button></div>
    </div></div></section>`
	}
	placeholderSalvo := func(tem string) string { return dSe(tem != "", ` placeholder="`+salvo+`"`, "") }

	var opMinimo [][2]string
	for _, k := range sev4 {
		opMinimo = append(opMinimo, [2]string{k, dRotuloMinimo(k)})
	}
	minimo := av.Minimo
	if minimo == "" {
		minimo = "alta"
	}
	if c.Form != nil {
		minimo = c.Form["minimo"]
	}
	padraoSim := func(b *bool) bool { return b == nil || *b }
	endereco := av.Endereco
	if endereco == "" {
		endereco = o.Sugestao
	}
	resp := `Em <a href="/sistemas">Sistemas</a>, cada sistema pode ter um responsável, que recebe por aqui só o que é dele.`
	if o.Responsaveis != 0 {
		resp = plural(o.Responsaveis, "sistema tem", "sistemas têm") + ` responsável cadastrado: ` + dSe(o.Responsaveis == 1, "ele recebe", "cada um recebe") + ` por aqui só o que é do seu sistema.`
	}
	porta := strconv.Itoa(e.Porta)
	if e.Porta == 0 {
		porta = "587"
	}
	seguranca := e.Seguranca
	if seguranca == "" {
		seguranca = "starttls"
	}
	if c.Form != nil {
		seguranca = c.Form["smtpSeguranca"]
	}
	webhookPh := ` placeholder="https://automacao.empresa.com.br/sonda"`
	if w.URL != "" {
		webhookPh = ` placeholder="` + salvo + `"`
	}

	var b strings.Builder
	b.WriteString(cabecalho("Avisos", opCabecalho{Sub: "Quem fica sabendo quando a Sonda encontra falha nova, quando uma varredura agendada falha e quando um prazo vence."}) + avisos(&c) + `
<nav class="canais-resumo" aria-label="Situação dos canais">` + cartoes + `</nav>
` + dSe(nenhum, alerta("aviso", "<strong>Nenhum canal ligado.</strong> A Sonda não avisa ninguém, nem quando uma varredura agendada falha. Ligue pelo menos um canal abaixo."), "") + `
<form class="ajustes form-avisos" method="post" action="/avisos">` + campoCsrf(&c) + `
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  ` + bloco("t-quando", "Quando avisar", `<p>Falha nova é a que não estava na varredura anterior do mesmo sistema. Falso positivo e risco aceito não avisam. Varredura agendada que falha sempre avisa.</p>`, `
  `+sel("avisos-minimo", "minimo", "Avisar falhas novas a partir de", opMinimo, minimo)+`
  <label class="caixa-selecao"><input type="checkbox" name="manuais" value="1"`+marcado("manuais", av.Manuais)+`><span class="caixa-selecao-texto">Avisar também nas varreduras iniciadas à mão</span><span class="campo-dica">Sem isso, só as agendadas avisam.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="atrasadas" value="1"`+marcado("atrasadas", padraoSim(av.Atrasadas))+`><span class="caixa-selecao-texto">Resumo semanal das falhas atrasadas</span><span class="campo-dica">Toda segunda às 8h, se alguma falha passou do prazo.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="certificados" value="1"`+marcado("certificados", padraoSim(av.Certificados))+`><span class="caixa-selecao-texto">Certificado HTTPS perto de vencer</span><span class="campo-dica">Todo dia às 8h confere o certificado de cada sistema cadastrado e o da própria Sonda. Avisa com 30, 15, 7 e 1 dia de antecedência, e se já venceu.</span></label>
  <label class="caixa-selecao"><input type="checkbox" name="executivo" value="1"`+marcado("executivo", av.Executivo)+`><span class="caixa-selecao-texto">Resumo executivo todo mês</span><span class="campo-dica">Dia 1 às 8h: falhas abertas, corrigidas e atrasadas dos últimos 30 dias, com o link do relatório executivo para imprimir.</span></label>`) + `
  ` + bloco("t-link", "Link nos avisos", `<p>Cada aviso traz o link do relatório. Use o endereço que a equipe abre no navegador.</p>`,
		campo("avisos-endereco", "Endereço da Sonda", `<input class="entrada entrada--mono" name="endereco" type="url" maxlength="200" spellcheck="false" autocapitalize="none" placeholder="https://sonda.empresa.com.br" value="`+val("endereco", endereco)+`">`)) + `

  `)
	b.WriteString(canal("email", "E-mail", e, "emailAtivo", "Enviar por e-mail", `<p>Funciona com Microsoft 365, Gmail (com senha de app) ou o servidor de e-mail da empresa.</p><p>`+resp+`</p>`, `
  <div class="duas-colunas">
    `+campo("smtp-servidor", "Servidor SMTP", `<input class="entrada entrada--mono" name="smtpServidor" type="text" maxlength="200" spellcheck="false" autocapitalize="none" placeholder="smtp.office365.com" value="`+val("smtpServidor", e.Servidor)+`">`)+`
    `+campo("smtp-porta", "Porta", `<input class="entrada num" name="smtpPorta" type="number" min="1" max="65535" value="`+val("smtpPorta", porta)+`">`)+`
  </div>
  `+sel("smtp-seguranca", "smtpSeguranca", "Criptografia", [][2]string{{"starttls", "STARTTLS (normalmente porta 587)"}, {"tls", "TLS direto (normalmente porta 465)"}, {"nenhuma", "Nenhuma (só servidor interno, sem senha)"}}, seguranca)+`
  <div class="duas-colunas">
    `+campo("smtp-usuario", "Usuário", `<input class="entrada" name="smtpUsuario" type="text" maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false" value="`+val("smtpUsuario", e.Usuario)+`">`, opCampo{Opc: true})+`
    `+campo("smtp-senha", "Senha", `<input class="entrada" name="smtpSenha" type="password" maxlength="200" autocomplete="new-password"`+placeholderSalvo(e.Senha)+`>`, opCampo{Opc: true})+`
  </div>
  `+campo("smtp-de", "Remetente", `<input class="entrada" name="smtpDe" type="email" maxlength="200" placeholder="sonda@empresa.com.br" value="`+val("smtpDe", e.De)+`">`)+`
  `+campo("smtp-para", "Destinatários", `<input class="entrada" name="smtpPara" type="text" maxlength="1000" placeholder="ti@empresa.com.br, seguranca@empresa.com.br" value="`+val("smtpPara", e.Para)+`">`, opCampo{Opc: true, Dica: "Recebem os avisos de todos os sistemas. Separados por vírgula, até 20. Em branco, só os responsáveis de cada sistema recebem."})+`
  <label class="caixa-selecao"><input type="checkbox" name="smtpInseguro" value="1"`+marcado("smtpInseguro", e.Inseguro)+`><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica">Se o servidor de e-mail usa certificado da própria empresa.</span></label>`))
	b.WriteString(`

  ` + canal("teams", "Microsoft Teams", t, "teamsAtivo", "Enviar para um canal do Teams", `<p>No canal do Teams: <strong>···</strong> → <strong>Fluxos de trabalho</strong> → "Enviar alertas de webhook para um canal". Copie o endereço que o fluxo gera e cole ao lado.</p>`,
		campo("teams-url", "Endereço do webhook", `<input class="entrada entrada--mono" name="teamsUrl" type="password" maxlength="1000" autocomplete="off"`+placeholderSalvo(t.URL)+`>`)))
	b.WriteString(`

  ` + canal("telegram", "Telegram", g, "telegramAtivo", "Enviar pelo Telegram", `<p>Crie o bot com o <span class="mono">@BotFather</span>, coloque-o no grupo e mande uma mensagem lá. O número do chat aparece em <span class="mono">api.telegram.org/bot&lt;token&gt;/getUpdates</span> (o de grupo começa com <span class="mono">-</span>). Em canal, use <span class="mono">@nome_do_canal</span> e deixe o bot como administrador.</p>`, `
  <div class="duas-colunas">
    `+campo("telegram-token", "Token do bot", `<input class="entrada entrada--mono" name="telegramToken" type="password" maxlength="100" autocomplete="off"`+placeholderSalvo(g.Token)+`>`)+`
    `+campo("telegram-chat", "Chat", `<input class="entrada entrada--mono" name="telegramChat" type="text" maxlength="40" spellcheck="false" placeholder="-1001234567890" value="`+val("telegramChat", g.Chat)+`">`)+`
  </div>`))
	b.WriteString(`

  ` + canal("slack", "Slack", sk, "slackAtivo", "Enviar para um canal do Slack", `<p>No Slack, crie um app em <span class="mono">api.slack.com/apps</span>, ligue <strong>Incoming Webhooks</strong> e escolha o canal. Copie o endereço gerado (<span class="mono">hooks.slack.com/services/…</span>) e cole ao lado.</p>`,
		campo("slack-url", "Endereço do webhook", `<input class="entrada entrada--mono" name="slackUrl" type="password" maxlength="1000" autocomplete="off"`+placeholderSalvo(sk.URL)+`>`)))
	b.WriteString(`

  ` + canal("webhook", "Webhook", w, "webhookAtivo", "Enviar para outro sistema (webhook)", `<p>Para ligar a Sonda a qualquer ferramenta: Google Chat, Discord, n8n, Power Automate, Zabbix ou um sistema da empresa. Cada aviso vai num POST com JSON, com os campos <span class="mono">titulo</span>, <span class="mono">linhas</span>, <span class="mono">texto</span> (tudo junto), <span class="mono">link</span> e <span class="mono">enviadoEm</span>.</p>
<p>Com segredo, vai também o cabeçalho <span class="mono">X-Sonda-Assinatura: sha256=…</span> (HMAC-SHA256 do corpo) para o destino conferir que veio da Sonda.</p>`, `
  `+campo("webhook-url", "Endereço", `<input class="entrada entrada--mono" name="webhookUrl" type="password" maxlength="1000" autocomplete="off"`+webhookPh+`>`, opCampo{Dica: "Fica cifrado, porque muitos endereços de webhook já levam uma chave."})+`
  `+campo("webhook-segredo", "Segredo para assinar", `<input class="entrada entrada--mono" name="webhookSegredo" type="password" maxlength="200" autocomplete="new-password"`+placeholderSalvo(w.Segredo)+`>`, opCampo{Opc: true})+`
  `+dSe(w.Segredo != "", `<label class="caixa-selecao"><input type="checkbox" name="webhookSemSegredo" value="1"><span class="caixa-selecao-texto">Parar de assinar (apagar o segredo)</span></label>`, "")))
	b.WriteString(`

  <div class="ajustes-rodape"><div class="ajustes-rodape-botao"><button class="botao botao--primario" type="submit">Salvar avisos</button><p class="minimo texto-3">Senha do e-mail, webhook e token do bot ficam cifrados no servidor e nunca voltam para a tela: com "(salvo)" no campo, deixe em branco para manter. Os avisos levam só o título das falhas, sem detalhes técnicos. A agenda das varreduras fica em <a href="/sistemas">Sistemas</a>.</p></div></div>
</form>`)
	return Layout("Avisos", b.String(), &c, "avisos", "")
}
