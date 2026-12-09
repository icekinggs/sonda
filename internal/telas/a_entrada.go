package telas

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------- 01 Entrar · 02 Instalação · 03 Senha ----------

var nomeProvedor = map[string]string{"microsoft": "Microsoft", "google": "Google", "oidc": "conta da empresa"}

// ConfigSSO: o bloco "sso" das preferências (login pela conta da empresa, OpenID Connect).
type ConfigSSO struct {
	Ativo    bool     `json:"ativo"`
	Provedor string   `json:"provedor"`
	Emissor  string   `json:"emissor"`
	ClientID string   `json:"clientId"`
	Segredo  string   `json:"segredo"` // cifrado
	Dominios []string `json:"dominios"`
	Criar    bool     `json:"criar"`
}

// LerSSO: o bloco "sso" das preferências (ainda sem tipo em banco.Preferencias: fica no Resto).
// Quem chama segura D.Mu.RLock().
func LerSSO() ConfigSSO {
	var x ConfigSSO
	if D != nil {
		if b, ok := D.Preferencias.Resto["sso"]; ok {
			json.Unmarshal(b, &x)
		}
	}
	return x
}

// DataHoraLonga: o new Date(t).toLocaleString('pt-BR') no fuso da Sonda ("09/12/2026, 19:56:12").
func DataHoraLonga(t time.Time) string {
	t = t.In(local())
	return doisDig(t.Day()) + "/" + doisDig(int(t.Month())) + "/" + strconv.Itoa(t.Year()) + ", " + doisDig(t.Hour()) + ":" + doisDig(t.Minute()) + ":" + doisDig(t.Second())
}

// TelaLogin: a tela de entrada. sso = o login pela conta da empresa está ligado e configurado (o provedor vem das preferências).
func TelaLogin(c Ctx, sso bool) string {
	texto := "Use o usuário e a senha que o administrador criou para você."
	botao := ""
	if sso {
		texto = "Entre com a conta da empresa ou com o usuário e a senha da Sonda."
		prov := LerSSO().Provedor
		nome := "conta da empresa"
		if prov != "oidc" {
			nome = "conta " + indef(nomeProvedor, prov)
		}
		botao = `<a class="botao botao--secundario botao--bloco botao-sso" href="/login/empresa">` + ic("entrar") + `Entrar com a ` + nome + `</a>
  <p class="separador-ou"><span>ou</span></p>`
	}
	af1, af2 := " autofocus", ""
	if c.Erro != "" {
		af1, af2 = "", " autofocus"
	}
	return acesso("Entrar", marcaAcesso+`
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Entrar</h1>
  <p class="acesso-texto">`+texto+`</p>
  `+avisos(&c)+`
  `+botao+`
  <form class="formulario formulario--compacto" method="post" action="/login">
    `+campo("usuario", "Usuário", `<input class="entrada" name="login" type="text" autocomplete="username" autocapitalize="none" spellcheck="false" required`+af1+` value="`+Esc(c.Login)+`">`)+`
    `+campo("senha", "Senha", `<input class="entrada" name="senha" type="password" autocomplete="current-password" required`+af2+`>`)+`
    <button class="botao botao--primario botao--bloco" type="submit">Entrar</button>
  </form>
</div>`, "")
}

// TelaEntrando: voltando do login da empresa, segue sozinha para o início (o navegador só manda o cookie numa navegação daqui).
func TelaEntrando() string {
	return acesso("Entrando", marcaAcesso+`
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Entrando…</h1>
  <p class="acesso-texto">Login pela conta da empresa confirmado.</p>
  <a class="botao botao--primario botao--bloco" href="/">Continuar</a>
</div>`, "0; url=/")
}

var reTenant = regexp.MustCompile(`microsoftonline\.com/([^/]+)/v2\.0$`)

// TelaContaEmpresa: configuração do login pela conta da empresa. x: o que está salvo; retorno: o endereço de retorno (redirect URI).
func TelaContaEmpresa(c Ctx, x ConfigSSO, retorno string) string {
	f := c.Form
	val := func(k, salvo string) string {
		if f != nil {
			return Esc(f[k])
		}
		return Esc(salvo)
	}
	prov, temProv := x.Provedor, true
	if f != nil {
		prov, temProv = f["provedor"]
	} else if prov == "" {
		prov = "microsoft"
	}
	opcao := func(v, t string) string {
		ch := ""
		if temProv && prov == v {
			ch = " checked"
		}
		return `<label class="opcao-chamado"><input type="radio" name="provedor" value="` + v + `"` + ch + `><span>` + t + `</span></label>`
	}
	tenant := ""
	if x.Provedor == "microsoft" {
		if m := reTenant.FindStringSubmatch(x.Emissor); m != nil {
			tenant = m[1]
		}
	}
	ligado := x.Ativo
	if f != nil {
		ligado = f["ativo"] == "1"
	}
	criar := x.Criar
	if f != nil {
		criar = f["criar"] == "1"
	}
	marcado := func(b bool) string {
		if b {
			return " checked"
		}
		return ""
	}
	ligadoAviso := ""
	if x.Ativo && f == nil {
		nome := "conta da empresa"
		if prov != "oidc" {
			nome = "conta " + indef(nomeProvedor, prov)
		}
		ligadoAviso = alerta("sucesso", `<strong>Ligado.</strong> A tela de entrada mostra o botão "Entrar com a `+nome+`".`)
	}
	emissor := ""
	if x.Provedor == "oidc" {
		emissor = x.Emissor
	}
	phSegredo, dicaSegredo := "", "Fica cifrado no servidor."
	if x.Segredo != "" {
		phSegredo, dicaSegredo = ` placeholder="••••••••  (salvo)"`, "Salvo e cifrado. Deixe em branco para manter."
	}
	return Layout("Conta da empresa", cabecalho("Entrar com a conta da empresa", opCabecalho{Sobre: migalha("/usuarios", "Usuários", "Conta da empresa"), Sub: "As pessoas entram na Sonda com a conta Microsoft, Google ou do provedor da empresa. Quem sai da empresa perde o acesso junto."})+avisos(&c)+`
`+ligadoAviso+`
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-sso" method="post" action="/usuarios/conta-empresa">`+campoCsrf(&c)+`
  <label class="caixa-selecao"><input type="checkbox" name="ativo" value="1"`+marcado(ligado)+`><span class="caixa-selecao-texto">Permitir entrar com a conta da empresa</span><span class="campo-dica">Usuário e senha da Sonda continuam funcionando.</span></label>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Provedor</legend>
    <div class="opcoes-chamado">`+opcao("microsoft", "Microsoft (Entra ID)")+opcao("google", "Google Workspace")+opcao("oidc", "Outro (OpenID Connect)")+`</div>
    <div class="so-microsoft">`+campo("sso-tenant", "ID do locatário (tenant) da Microsoft", `<input class="entrada entrada--mono" name="tenant" type="text" maxlength="80" spellcheck="false" autocapitalize="none" placeholder="00000000-0000-0000-0000-000000000000" value="`+val("tenant", tenant)+`">`, opCampo{Dica: `Fica em Entra ID → Visão geral. Use o ID, não "common": assim só contas da sua empresa entram.`})+`</div>
    <div class="so-oidc">`+campo("sso-emissor", "Emissor (issuer)", `<input class="entrada entrada--mono" name="emissor" type="url" maxlength="300" spellcheck="false" autocapitalize="none" placeholder="https://sso.empresa.com.br/realms/empresa" value="`+val("emissor", emissor)+`">`, opCampo{Dica: "Keycloak, Okta, ADFS, Authentik... A Sonda lê o resto de /.well-known/openid-configuration."})+`</div>
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Aplicativo registrado no provedor</legend>
    <div class="duas-colunas">
      `+campo("sso-client", "Client ID", `<input class="entrada entrada--mono" name="clientId" type="text" maxlength="200" spellcheck="false" autocapitalize="none" value="`+val("clientId", x.ClientID)+`">`, opCampo{Dica: "Também chamado de ID do aplicativo (cliente)."})+`
      `+campo("sso-segredo", "Client secret", `<input class="entrada entrada--mono" name="segredo" type="password" maxlength="500" autocomplete="new-password"`+phSegredo+`>`, opCampo{Dica: dicaSegredo})+`
    </div>
    <div class="campo"><span class="campo-rotulo">Endereço de retorno (redirect URI)</span><pre class="evidencia chave-nova-valor">`+Esc(retorno)+`</pre><p class="campo-dica">Cadastre exatamente este endereço no aplicativo, como "Web". Ele vem do endereço que você está usando agora: entre pelo nome definitivo da Sonda antes de salvar.</p></div>
  </fieldset>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Quem pode entrar</legend>
    `+campo("sso-dominios", "Domínios de e-mail permitidos", `<input class="entrada entrada--mono" name="dominios" type="text" maxlength="300" spellcheck="false" autocapitalize="none" placeholder="empresa.com.br" value="`+val("dominios", strings.Join(x.Dominios, ", "))+`">`, opCampo{Dica: "Separe por vírgula. Em branco: qualquer domínio, mas só quem já tem usuário na Sonda com o mesmo e-mail."})+`
    <label class="caixa-selecao"><input type="checkbox" name="criar" value="1"`+marcado(criar)+`><span class="caixa-selecao-texto">Criar como analista quem entrar pela primeira vez</span><span class="campo-dica">Só para e-mails dos domínios acima. Sem esta opção, a pessoa precisa ter um usuário na Sonda com o mesmo e-mail (cadastre em Usuários).</span></label>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar e conferir</button></div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>O botão leva ao login da empresa. Na volta, a Sonda confere a assinatura do token com as chaves públicas do provedor, o emissor, o aplicativo, a validade e se o login começou neste navegador.</p>
  <p>A pessoa entra no usuário da Sonda que tem o mesmo e-mail. Desativar o usuário na Sonda bloqueia a entrada, mesmo com a conta da empresa ativa. Quem tem verificação em duas etapas na Sonda continua digitando o código.</p>
  <h2 class="lado-titulo mt-4">Microsoft</h2>
  <p>Entra ID → Registros de aplicativo → Novo registro. Em Autenticação, adicione a plataforma Web com o endereço de retorno. Em Certificados e segredos, crie o client secret.</p>
  <h2 class="lado-titulo mt-4">Google</h2>
  <p>Google Cloud → APIs e serviços → Credenciais → ID do cliente OAuth (aplicativo da Web), com o endereço de retorno.</p>
</aside>
</div>`, &c, "usuarios", "")
}

// TelaCodigo: segunda etapa do login (o código do app autenticador ou um código de recuperação).
func TelaCodigo(c Ctx) string {
	erro := ""
	if c.Erro != "" {
		erro = alerta("erro", Esc(c.Erro))
	}
	return acesso("Código de verificação", marcaAcesso+`
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Código de verificação</h1>
  <p class="acesso-texto">Abra o app autenticador no celular e digite o código de 6 dígitos da Sonda.</p>
  `+erro+`
  <form class="formulario formulario--compacto" method="post" action="/login/codigo">
    `+campo("campo-codigo", "Código", `<input class="entrada entrada--mono entrada-codigo" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required autofocus spellcheck="false">`, opCampo{Dica: "Sem o celular? Digite um dos códigos de recuperação (ex.: ABCD-EFGH). Cada um vale uma vez."})+`
    <button class="botao botao--primario botao--bloco" type="submit">Confirmar</button>
  </form>
  <p class="mt-4 pequeno texto-2"><a href="/login">Voltar e entrar com outro usuário</a></p>
</div>`, "")
}

// OpDuasEtapas: a situação da verificação em duas etapas de quem está na tela.
type OpDuasEtapas struct {
	Ativo     bool
	Desde     string // ISO
	Restantes int    // códigos de recuperação que sobram
	Exigida   bool   // o administrador exige
	Segredo   string // chave para digitar no app (ao ligar)
	QR        string // SVG do QR code (HTML pronto)
}

var reQuatro = regexp.MustCompile(`(.{4})`)

// TelaDuasEtapas: Minha conta, ligar, conferir e desligar a verificação em duas etapas.
func TelaDuasEtapas(c Ctx, o OpDuasEtapas) string {
	codigos := ""
	if c.Codigos != nil {
		li := ""
		for _, x := range c.Codigos {
			li += `<li><code>` + Esc(x) + `</code></li>`
		}
		codigos = `<section class="codigos-recuperacao" role="status" aria-labelledby="t-codigos">
  <h2 class="secao-titulo" id="t-codigos">` + ic("cadeado") + `Códigos de recuperação</h2>
  <p>Guarde em lugar seguro (gerenciador de senhas ou papel na gaveta). Se perder o celular, cada código deixa entrar <strong>uma vez</strong>. Eles <strong>não aparecem de novo</strong>.</p>
  <ul class="codigos-lista">` + li + `</ul>
</section>`
	}
	forcada := o.Exigida && !o.Ativo && !(c.U.DuasEtapas != nil && c.U.DuasEtapas.Ativo)
	var corpo string
	if o.Ativo {
		rest := `<span class="texto-aviso">Nenhum sobrando. Gere novos.</span>`
		if o.Restantes != 0 {
			rest = strconv.Itoa(o.Restantes) + ` de 8 sobrando`
		}
		desligar := ""
		if o.Exigida {
			desligar = alerta("info", "O administrador exige a verificação em duas etapas. Para trocar de celular, peça para ele desligar a sua em Usuários e ligue de novo com o celular novo.")
		} else {
			desligar = `<section class="ajuste" aria-labelledby="t-desligar"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="t-desligar">Desligar</h2><p>A conta volta a depender só da senha. Use para trocar de celular: desligue e ligue de novo com o celular novo.</p></div>
      <div class="ajuste-campos"><form class="formulario formulario--compacto" method="post" action="/conta/duas-etapas">` + campoCsrf(&c) + `<input type="hidden" name="acao" value="desligar">
        ` + campo("senha-desligar", "Sua senha", `<input class="entrada" name="senha" type="password" autocomplete="current-password" required>`) + `
        ` + campo("codigo-desligar", "Código do app", `<input class="entrada entrada--mono" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="20" required spellcheck="false">`, opCampo{Dica: "Ou um código de recuperação."}) + `
        <div class="formulario-acoes"><button class="botao botao--perigo" type="submit">Desligar verificação</button></div></form></div></section>`
		}
		corpo = codigos + `
<div class="grade-lateral">
  <div>
    <div class="duas-etapas-estado">` + ic("check") + `<div><strong>Ligada</strong> desde ` + Esc(dataCompleta(o.Desde)) + `.<span class="texto-2"> Ao entrar, a Sonda pede a senha e o código do app.</span></div></div>
    <dl class="duas-etapas-info"><div><dt>Códigos de recuperação</dt><dd>` + rest + `</dd></div></dl>
    <section class="ajuste" aria-labelledby="t-novos"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="t-novos">Novos códigos de recuperação</h2><p>Os antigos param de valer na hora. Use se perdeu a lista ou se alguém pode ter visto.</p></div>
      <div class="ajuste-campos"><form class="formulario formulario--compacto" method="post" action="/conta/duas-etapas">` + campoCsrf(&c) + `<input type="hidden" name="acao" value="codigos">
        ` + campo("senha-codigos", "Sua senha", `<input class="entrada" name="senha" type="password" autocomplete="current-password" required>`) + `
        <div class="formulario-acoes"><button class="botao botao--secundario" type="submit">Gerar novos códigos</button></div></form></div></section>
    ` + desligar + `
  </div>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Por que usar</h2><p>Mesmo que alguém descubra sua senha, não entra sem o celular. A Sonda guarda relatórios com as falhas dos sistemas da empresa: é exatamente o que um atacante quer ler.</p></aside>
</div>`
	} else {
		aviso := ""
		if forcada {
			aviso = alerta("aviso", "<strong>O administrador exige a verificação em duas etapas.</strong> Ligue agora para continuar usando a Sonda.")
		}
		corpo = `
` + aviso + `
<div class="grade-lateral">
  <ol class="duas-etapas-passos">
    <li><h2 class="passo-titulo">Instale um app autenticador no celular</h2><p class="texto-2">Google Authenticator, Microsoft Authenticator, Authy ou o do seu gerenciador de senhas. Qualquer um serve.</p></li>
    <li><h2 class="passo-titulo">Leia o QR code com o app</h2>
      <div class="duas-etapas-qr">` + o.QR + `<div><p class="texto-2">Não consegue ler? No app, escolha digitar a chave e use esta:</p><code class="chave-segredo" tabindex="0" aria-label="Chave para digitar no app">` + Esc(strings.TrimSpace(reQuatro.ReplaceAllString(o.Segredo, "$1 "))) + `</code><p class="minimo texto-3">Tipo: baseado em tempo. Conta: ` + Esc(c.U.Login) + `.</p></div></div></li>
    <li><h2 class="passo-titulo">Digite o código que aparece no app</h2>
      <form class="formulario formulario--compacto duas-etapas-confirmar" method="post" action="/conta/duas-etapas">` + campoCsrf(&c) + `<input type="hidden" name="acao" value="ligar">
        ` + campo("codigo-ligar", "Código de 6 dígitos", `<input class="entrada entrada--mono entrada-codigo" name="codigo" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required spellcheck="false">`) + `
        <div class="formulario-acoes"><button class="botao botao--primario" type="submit">` + ic("cadeado") + `Ligar verificação</button></div>
      </form></li>
  </ol>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Como funciona</h2><p>Depois de ligar, para entrar na Sonda você digita a senha e o código de 6 dígitos que o app mostra. O código muda a cada 30 segundos e funciona sem internet no celular.</p><p>Ao ligar, você recebe 8 códigos de recuperação, para o caso de perder o celular.</p></aside>
</div>`
	}
	acoesTopo := ""
	if !forcada {
		acoesTopo = `<a class="botao botao--secundario" href="/conta">` + ic("cadeado") + `Trocar senha</a>`
	}
	return Layout("Verificação em duas etapas", cabecalho("Verificação em duas etapas", opCabecalho{Sub: Esc(c.U.Nome) + ` · ` + Esc(c.U.Login), Acoes: acoesTopo})+`
`+avisos(&c)+corpo, &c, "", "")
}

// TelaInstalar: primeiro acesso (cria o administrador ou restaura um backup). arquivoToken: onde está o código de instalação.
func TelaInstalar(c Ctx, arquivoToken string) string {
	aberto, erroRest := "", ""
	if c.ErroRestaurar != "" {
		aberto, erroRest = " open", alerta("erro", Esc(c.ErroRestaurar))
	}
	return acesso("Primeiro acesso", marcaAcesso+`
<div class="acesso-cartao acesso-cartao--largo">
  <h1 class="acesso-titulo">Primeiro acesso</h1>
  <p class="acesso-texto">Crie o administrador da Sonda. Ele cadastra os sistemas que podem ser testados e as outras pessoas que vão usar a ferramenta.</p>
  `+avisos(&c)+`
  <ol class="passos-instalacao">
    <li><div>O código de instalação aparece na tela do servidor quando a Sonda inicia e também fica salvo neste arquivo:
      <div class="caminho-arquivo" tabindex="0" aria-label="Caminho do arquivo do código de instalação">`+ic("terminal")+Esc(arquivoToken)+`</div></div></li>
    <li><div>Copie o código e preencha os campos abaixo.</div></li>
  </ol>
  <form class="formulario formulario--compacto" method="post" action="/instalar">
    `+campo("campo-codigo", "Código de instalação", `<input class="entrada entrada--mono" name="token" type="text" autocomplete="off" required spellcheck="false">`)+`
    `+campo("campo-empresa", "Nome da empresa", `<input class="entrada" name="empresa" type="text" autocomplete="organization" maxlength="60" placeholder="Ex.: Minha Empresa Ltda" value="`+Esc(c.Empresa)+`">`, opCampo{Opc: true, Dica: "Aparece no menu, na tela de entrada e nos relatórios. Dá para mudar depois em Configurações."})+`
    `+campo("campo-nome", "Seu nome", `<input class="entrada" name="nome" type="text" autocomplete="name" required maxlength="80" value="`+Esc(c.Nome)+`">`)+`
    `+campo("campo-usuario", "Usuário", `<input class="entrada" name="login" type="text" autocomplete="username" required pattern="[a-zA-Z0-9._-]{3,40}" autocapitalize="none" spellcheck="false" value="`+Esc(c.Login)+`">`, opCampo{Dica: "É com ele que você vai entrar. Ex.: maria.silva"})+`
    `+campo("campo-senha", "Senha", `<input class="entrada" name="senha" type="password" autocomplete="new-password" required minlength="12">`, opCampo{Dica: "Mínimo de 12 caracteres. Uma frase curta é mais fácil de lembrar."})+`
    `+campo("campo-senha2", "Repita a senha", `<input class="entrada" name="senha2" type="password" autocomplete="new-password" required minlength="12">`)+`
    <button class="botao botao--primario botao--bloco" type="submit">Criar administrador</button>
  </form>
  <details class="restaurar-instalacao"`+aberto+`>
    <summary>Já usava a Sonda em outro servidor? Restaure um backup</summary>
    <p class="acesso-texto">Em vez de criar o administrador, traga tudo de volta: usuários, sistemas, varreduras e histórico. Entre depois com um usuário do backup.</p>
    `+erroRest+`
    <form class="formulario formulario--compacto" method="post" action="/instalar/restaurar" enctype="multipart/form-data">
      `+campo("restaurar-codigo", "Código de instalação", `<input class="entrada entrada--mono" id="restaurar-codigo" name="token" type="text" autocomplete="off" required spellcheck="false">`)+`
      `+campo("restaurar-arquivo", "Arquivo do backup", `<input class="entrada" id="restaurar-arquivo" name="arquivo" type="file" accept=".sonda-backup" required>`)+`
      `+campo("restaurar-senha", "Senha do backup", `<input class="entrada" id="restaurar-senha" name="senhaBackup" type="password" autocomplete="off" required>`)+`
      <button class="botao botao--secundario botao--bloco" type="submit">Restaurar backup</button>
    </form>
  </details>
</div>`, "")
}

// TelaConta: trocar a própria senha (ou criar a senha, se entrou com uma provisória).
func TelaConta(c Ctx) string {
	campos := func(provisoria bool) string {
		rotulo, op := "Senha atual", opCampo{}
		if provisoria {
			rotulo, op = "Senha provisória", opCampo{Dica: "A que o administrador passou para você."}
		}
		return campo("campo-atual", rotulo, `<input class="entrada" name="atual" type="password" autocomplete="current-password" required>`, op) + `
    ` + campo("campo-nova", "Nova senha", `<input class="entrada" name="senha" type="password" autocomplete="new-password" required minlength="12">`, opCampo{Dica: "Mínimo de 12 caracteres."}) + `
    ` + campo("campo-nova2", "Repita a nova senha", `<input class="entrada" name="senha2" type="password" autocomplete="new-password" required minlength="12">`)
	}
	if c.U.TrocarSenha {
		msg := alerta("aviso", "Para continuar, troque a senha provisória por uma senha só sua. É obrigatório.")
		if c.Erro != "" {
			msg = alerta("erro", Esc(c.Erro))
		}
		return acesso("Crie sua senha", marcaAcesso+`
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Crie sua senha</h1>
  <p class="acesso-texto">Olá, `+Esc(strings.SplitN(c.U.Nome, " ", 2)[0])+`. Você entrou com uma senha provisória.</p>
  `+msg+`
  <form class="formulario formulario--compacto" method="post" action="/conta">`+campoCsrf(&c)+`
    `+campos(true)+`
    <button class="botao botao--primario botao--bloco" type="submit">Salvar senha e continuar</button>
  </form>
  <form class="mt-4" method="post" action="/sair">`+campoCsrf(&c)+`<button class="botao botao--link" type="submit">Sair</button></form>
</div>`, "")
	}
	ligada := c.U.DuasEtapas != nil && c.U.DuasEtapas.Ativo
	estado, botao := "Desligada. Com ela, quem descobrir sua senha não entra sem o seu celular.", "Ligar agora"
	if ligada {
		estado, botao = "Ligada: ao entrar, a Sonda pede também o código do app no celular.", "Gerenciar"
	}
	return Layout("Trocar senha", cabecalho("Trocar senha", opCabecalho{Sub: Esc(c.U.Nome) + ` · ` + Esc(c.U.Login)})+`
`+avisos(&c)+`
<div class="grade-lateral">
  <form class="formulario" method="post" action="/conta">`+campoCsrf(&c)+`
    `+campos(false)+`
    <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar nova senha</button><a class="botao botao--fantasma" href="/">Cancelar</a></div>
  </form>
  <aside class="prosa pequeno"><h2 class="lado-titulo">Ao trocar</h2><p>Suas outras sessões abertas, em outros navegadores ou computadores, são encerradas na hora.</p>
    <h2 class="lado-titulo">Verificação em duas etapas</h2><p>`+estado+`</p><p><a class="botao botao--secundario botao--pequeno" href="/conta/duas-etapas">`+ic("cadeado")+botao+`</a></p></aside>
</div>`, &c, "", "")
}
