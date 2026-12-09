package telas

import (
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Chamados ----------

// TelaChamados: o sistema de chamados (Jira, GLPI, Azure DevOps). ch nil = nenhum configurado.
func TelaChamados(c Ctx, ch *banco.ConfigChamados) string {
	if ch == nil {
		ch = &banco.ConfigChamados{}
	}
	auto := ch.Auto
	if auto == nil {
		auto = &banco.AutoChamados{}
	}
	val := func(k, salvo string) string { return Esc(dOuForm(&c, k, salvo)) }
	tipo, temTipo := ch.Tipo, true
	if c.Form != nil {
		tipo, temTipo = c.Form["tipo"] // formulário sem o campo: nenhuma opção marcada
	}
	const salvo = "••••••••  (salvo)"
	opcao := func(v, t string) string {
		return `<label class="opcao-chamado"><input type="radio" name="tipo" value="` + v + `"` + dChecked(temTipo && tipo == v) + `><span>` + t + `</span></label>`
	}
	ph := func(tem string) string { return dSe(tem != "", ` placeholder="`+salvo+`"`, "") }
	autoMinimo := auto.Minimo
	if autoMinimo == "" {
		autoMinimo = "alta"
	}
	autoMinimo = dOuForm(&c, "autoMinimo", autoMinimo)
	var ops strings.Builder
	for _, k := range sev4 {
		ops.WriteString(`<option value="` + k + `"` + dSelected(autoMinimo == k) + `>` + dRotuloMinimo(k) + `</option>`)
	}
	corpo := cabecalho("Chamados", opCabecalho{Sub: "Abra um chamado no Jira, no GLPI ou no Azure DevOps direto da falha, com o risco, a correção e os locais."}) + avisos(&c) + `
<div class="grade-lateral grade-lateral--larga">
<form class="formulario form-chamados" method="post" action="/chamados">` + campoCsrf(&c) + `
  <button class="visualmente-oculto" type="submit" tabindex="-1" aria-hidden="true">Salvar</button>
  <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Sistema de chamados</legend>
    <div class="opcoes-chamado">` + opcao("", "Nenhum") + opcao("jira", "Jira") + opcao("glpi", "GLPI") + opcao("azure", "Azure DevOps") + `</div>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Onde abrir</legend>
    ` + campo("ch-url", "Endereço", `<input class="entrada entrada--mono" name="url" type="url" maxlength="300" spellcheck="false" autocapitalize="none" inputmode="url" placeholder="https://empresa.atlassian.net" value="`+val("url", ch.URL)+`">`, opCampo{Dica: "Jira: https://empresa.atlassian.net (ou o endereço do Jira da empresa). GLPI: o endereço da API, terminado em /apirest.php. Azure DevOps: https://dev.azure.com/organizacao."}) + `
    <div class="duas-colunas">
      ` + campo("ch-projeto", "Projeto", `<input class="entrada" name="projeto" type="text" maxlength="64" spellcheck="false" placeholder="SEG" value="`+val("projeto", ch.Projeto)+`">`, opCampo{Dica: "Jira: a chave (SEG). Azure DevOps: o nome. GLPI: deixe em branco."}) + `
      ` + campo("ch-tipo-item", "Tipo de item", `<input class="entrada" name="tipoItem" type="text" maxlength="40" spellcheck="false" placeholder="Bug" value="`+val("tipoItem", ch.TipoItem)+`">`, opCampo{Opc: true, Dica: "Como aparece no projeto: Bug, Tarefa, Task... Em branco: Bug. No GLPI vira incidente."}) + `
    </div>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Acesso</legend>
    <div class="duas-colunas">
      ` + campo("ch-usuario", "E-mail ou usuário (só Jira)", `<input class="entrada" name="usuario" type="text" maxlength="200" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="sonda@empresa.com.br" value="`+val("usuario", ch.Usuario)+`">`, opCampo{Opc: true, Dica: "Jira Cloud: o e-mail da conta do token. Jira da empresa com token pessoal: deixe em branco."}) + `
      ` + campo("ch-token", "Token", `<input class="entrada entrada--mono" name="token" type="password" maxlength="1000" autocomplete="new-password"`+ph(ch.Token)+`>`, opCampo{Dica: "Jira: token de API. GLPI: user token (Preferências → Chaves de acesso remoto). Azure DevOps: Personal Access Token com permissão Work Items: Read &amp; Write."}) + `
    </div>
    ` + campo("ch-app-token", "App token (só GLPI)", `<input class="entrada entrada--mono" name="appToken" type="password" maxlength="200" autocomplete="off"`+ph(ch.AppToken)+`>`, opCampo{Opc: true, Dica: "Se o cliente da API no GLPI exige um."}) + `
    <label class="caixa-selecao"><input type="checkbox" name="inseguro" value="1"` + dChecked(dMarcadoForm(&c, "inseguro", ch.Inseguro)) + `><span class="caixa-selecao-texto">Aceitar certificado interno</span><span class="campo-dica">Se o servidor de chamados usa certificado da própria empresa.</span></label>
  </fieldset>
  <fieldset class="formulario-grupo so-chamado"><legend class="formulario-grupo-titulo">Automático</legend>
    <label class="caixa-selecao"><input type="checkbox" name="autoAtivo" value="1"` + dChecked(dMarcadoForm(&c, "autoAtivo", auto.Ativo)) + `><span class="caixa-selecao-texto">Abrir chamado sozinho para falha nova</span><span class="campo-dica">Ao fim de cada varredura, para cada falha que não estava na anterior e ainda não tem chamado. No máximo 10 por varredura.</span></label>
    <div class="campo"><label class="campo-rotulo" for="auto-minimo">A partir da gravidade</label><span class="selecao"><select class="entrada" id="auto-minimo" name="autoMinimo">` + ops.String() + `</select>` + ic("baixo") + `</span></div>
    <label class="caixa-selecao"><input type="checkbox" name="autoComentar" value="1"` + dChecked(dMarcadoForm(&c, "autoComentar", auto.Comentar)) + `><span class="caixa-selecao-texto">Comentar no chamado quando a falha sumir</span><span class="campo-dica">Quando a varredura seguinte (ou o "Testar de novo") não encontra mais a falha, a Sonda escreve no chamado para a equipe conferir e fechar.</span></label>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button><button class="botao botao--secundario so-chamado" type="submit" name="testar" value="1">` + ic("check") + `Salvar e testar a conexão</button></div>
</form>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como funciona</h2>
  <p>No relatório, cada falha aberta ganha o botão <strong>Abrir chamado</strong>. O chamado leva o título, a gravidade, o risco, como corrigir, os locais e o link do relatório. A falha passa para <strong>Em correção</strong> com o número do chamado, e o link fica na falha.</p>
  <p>O teste da conexão só confere o acesso ao projeto: não cria nada.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>Os tokens ficam cifrados no servidor e nunca voltam para a tela. Se o sistema ou o endereço mudar, o token precisa ser digitado de novo, para não ir para outro lugar. Use uma conta só para a Sonda, que só cria itens no projeto.</p>
  <p>O chamado não leva as evidências das falhas, só onde elas estão.</p>
</aside>
</div>`
	return Layout("Chamados", corpo, &c, "chamados", "")
}
