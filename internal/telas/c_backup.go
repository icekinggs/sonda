package telas

import (
	"strconv"
	"strings"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Backup ----------

// admTamanhoArq: "512 KB", "1,5 MB" (arredonda como o JavaScript: Math.round e toFixed(1)).
func admTamanhoArq(n int64) string {
	if n < 1048576 {
		return strconv.FormatInt(max(1, (n+512)/1024), 10) + " KB"
	}
	q, r := n*10/1048576, n*10%1048576
	if 2*r >= 1048576 {
		q++
	}
	return strconv.FormatInt(q/10, 10) + "," + strconv.FormatInt(q%10, 10) + " MB"
}

// OpcoesBackup: o que a tela de backup recebe. B nil = backup automático nunca configurado.
// Inicializador: a Sonda roda como serviço (pode reiniciar sozinha); Rodando: varreduras em andamento;
// Minimo: tamanho mínimo da senha do backup (banco.SenhaBackupMin).
type OpcoesBackup struct {
	B             *banco.Backup
	Guardados     []banco.BackupGuardado
	Pasta, Antes  string
	Inicializador bool
	Rodando       int
	Minimo        int
}

// TelaBackup: backup automático, baixar um agora e restaurar. c.Alvo diz em qual bloco mostrar o erro
// (automatico, baixar, restaurar); com c.Alvo = "automatico", c.Form traz o que foi digitado.
func TelaBackup(c *Ctx, o OpcoesBackup) string {
	agora := c.Agora
	b := o.B
	if b == nil {
		b = &banco.Backup{}
	}
	minimo := strconv.Itoa(o.Minimo)
	var f map[string]string
	if c.Alvo == "automatico" {
		f = c.Form
	}
	erroEm := func(alvo string) string {
		if c.Alvo == alvo && c.Erro != "" {
			return alerta("erro", Esc(c.Erro))
		}
		return ""
	}
	bloco := func(id, titulo, texto, corpo string, extra ...string) string {
		return `<section class="ajuste` + ou(extra, 0, "") + `" aria-labelledby="` + id + `"><div class="ajuste-texto"><h2 class="ajuste-titulo" id="` + id + `">` + titulo + `</h2>` + texto + `</div><div class="ajuste-campos">` + corpo + `</div></section>`
	}
	senhas := func(rotulo, dica string, salva bool) string {
		ph1, ph2 := ` required minlength="`+minimo+`"`, ` required minlength="`+minimo+`"`
		if salva {
			ph1, ph2 = ` placeholder="••••••••  (salva)"`, ""
		}
		return `<div class="duas-colunas">
      ` + campo(rotulo+"-1", "Senha do backup", `<input class="entrada" id="`+rotulo+`-1" name="senhaBackup" type="password" maxlength="200" autocomplete="new-password"`+ph1+`>`) + `
      ` + campo(rotulo+"-2", "Repita a senha", `<input class="entrada" id="`+rotulo+`-2" name="senhaBackup2" type="password" maxlength="200" autocomplete="new-password"`+ph2+`>`) + `
    </div>
    <p class="campo-dica senha-backup-dica">` + dica + `</p>`
	}
	minhaSenha := func(id string) string {
		return campo(id, "Sua senha da Sonda", `<input class="entrada" id="`+id+`" name="minhaSenha" type="password" autocomplete="current-password" required>`, opCampo{Dica: "Para confirmar que é você."})
	}

	// Situação no topo: o que acontece se o servidor parar hoje.
	u := b.Ultimo
	proximo := ""
	if b.Ativo && b.Hora != "" {
		base := admOu(b.UltimaTentativa, b.Desde)
		depois := agora
		if base != "" {
			depois, _ = lerData(base)
		}
		proximo = diaMes(isoJS(ProximaExecucao(&banco.Agenda{Freq: "diaria", Hora: b.Hora}, depois)))
	}
	var situacao string
	switch {
	case !b.Ativo:
		situacao = alerta("aviso", `<strong>Backup automático desligado.</strong> Se o disco do servidor falhar, as varreduras, os usuários e o histórico se perdem. Ligue abaixo, ou baixe um backup de vez em quando.`)
	case u != nil && !u.OK:
		situacao = alerta("erro", `<strong>O último backup automático falhou</strong> (`+relativa(u.Em, agora)+`): `+Esc(u.Detalhe))
	case u != nil:
		situacao = alerta("sucesso", `<strong>Último backup automático `+relativa(u.Em, agora)+`</strong> (`+admTamanhoArq(u.Tamanho)+`). Próximo: `+proximo+` às `+Esc(b.Hora)+`.`)
	default:
		situacao = alerta("info", `Backup automático ligado. O primeiro sai `+proximo+` às `+Esc(b.Hora)+`.`)
	}

	lista := ""
	if len(o.Guardados) > 0 {
		var l strings.Builder
		for _, g := range o.Guardados {
			l.WriteString(`<li class="backup-item"><span class="backup-item-nome"><span class="mono">` + Esc(g.Nome) + `</span><span class="minimo texto-3">` + admTamanhoArq(g.Tamanho) + ` · ` + relativa(isoJS(g.Em), agora) + `</span></span><form method="post" action="/backup/arquivo">` + campoCsrf(c) + `<input type="hidden" name="nome" value="` + Esc(g.Nome) + `"><button class="botao botao--secundario botao--pequeno" type="submit">` + ic("baixar") + `Baixar</button></form></li>`)
		}
		lista = `<div class="backups-lista"><p class="formulario-grupo-titulo">Guardados no servidor</p><ul class="lista-simples">` + l.String() + `</ul></div>`
	}

	cTopo := *c
	if c.Alvo != "" {
		cTopo.Erro = ""
	}
	ativo := b.Ativo
	horaV := admOu(b.Hora, "03:00")
	manter := "7"
	if b.Manter != 0 {
		manter = strconv.Itoa(b.Manter)
	}
	if f != nil {
		ativo, horaV, manter = f["ativo"] == "1", f["hora"], f["manter"]
	}
	marca := ""
	if ativo {
		marca = " checked"
	}
	dicaSenha := "Mínimo de " + minimo + " caracteres. Guarde num cofre de senhas: sem ela, ninguém restaura."
	agoraBotao := ""
	if b.Senha != "" {
		dicaSenha = "Salva. Preencha só para trocar (vale para os próximos)."
		agoraBotao = `<button class="botao botao--secundario" type="submit" name="agora" value="1">` + ic("play") + `Salvar e fazer um agora</button>`
	}
	aviso := ""
	if !o.Inicializador {
		aviso = alerta("aviso", "A Sonda não está rodando como serviço, e a restauração precisa reiniciá-la. Inicie pelo serviço para restaurar.")
	} else if o.Rodando != 0 {
		aviso = alerta("aviso", plural(o.Rodando, "varredura rodando", "varreduras rodando")+" agora. Espere terminar para restaurar.")
	}

	corpo := cabecalho("Backup", opCabecalho{Sub: "Uma cópia de tudo o que a Sonda guarda, num arquivo protegido por senha. Serve para voltar atrás ou para mudar de servidor."}) + avisos(&cTopo) + `
` + situacao + `
<div class="ajustes">
  ` + bloco("t-automatico", "Backup automático", `<p>Todo dia no horário escolhido, a Sonda gera um backup e guarda os mais recentes no próprio servidor, em <span class="mono">`+Esc(o.Pasta)+`</span>.</p><p>Se o servidor se perder, esses backups vão junto: de vez em quando baixe um e guarde em outro lugar.</p>`, `
    <form class="formulario" method="post" action="/backup/automatico">`+campoCsrf(c)+`
      `+erroEm("automatico")+`
      <label class="caixa-selecao"><input type="checkbox" name="ativo" value="1"`+marca+`><span class="caixa-selecao-texto">Fazer backup todo dia</span></label>
      <div class="duas-colunas">
        `+campo("backup-hora", "Horário", `<input class="entrada num" id="backup-hora" name="hora" type="time" value="`+Esc(horaV)+`">`, opCampo{Dica: "Escolha um horário sem varredura agendada."})+`
        `+campo("backup-manter", "Guardar os últimos", `<span class="entrada-sufixo"><input class="entrada num" id="backup-manter" name="manter" type="number" min="1" max="90" value="`+Esc(manter)+`"><span class="entrada-sufixo-texto" aria-hidden="true">backups</span></span>`, opCampo{Dica: "Os mais antigos são apagados."})+`
      </div>
      `+senhas("backup-auto", dicaSenha, b.Senha != "")+`
      <div class="formulario-acoes"><button class="botao botao--primario" type="submit">Salvar</button>`+agoraBotao+`</div>
      `+lista+`
    </form>`) + `
  ` + bloco("t-baixar", "Baixar um backup agora", `<p>Gera o arquivo na hora, com uma senha só dele. Bom antes de uma mudança grande ou para guardar fora do servidor.</p><p>Leva usuários, sistemas (com as senhas de teste, cifradas), varreduras, tratamentos das falhas, ajustes, avisos, auditoria e o certificado HTTPS gerado pela Sonda. Porta e HTTPS do instalador não vão: são desta máquina.</p>`, `
    <form class="formulario" method="post" action="/backup/baixar">`+campoCsrf(c)+`
      `+erroEm("baixar")+`
      `+senhas("backup-baixar", "Mínimo de "+minimo+" caracteres. Quem tiver o arquivo e a senha entra na Sonda como qualquer usuário do backup.", false)+`
      `+minhaSenha("backup-baixar-minha")+`
      <div class="formulario-acoes"><button class="botao botao--primario" type="submit">`+ic("baixar")+`Gerar e baixar</button></div>
    </form>`) + `
  ` + bloco("t-restaurar", "Restaurar", `<p>Troca <strong>todos</strong> os dados desta Sonda pelos do backup. Todo mundo sai e entra de novo com os usuários e senhas do backup.</p><p>Os dados de agora não são apagados: ficam guardados em <span class="mono">`+Esc(o.Antes)+`</span>.</p>`, `
    <form class="formulario" method="post" action="/backup/restaurar" enctype="multipart/form-data">`+campoCsrf(c)+`
      `+erroEm("restaurar")+`
      `+aviso+`
      `+campo("backup-arquivo", "Arquivo do backup", `<input class="entrada" id="backup-arquivo" name="arquivo" type="file" accept=".sonda-backup" required>`)+`
      `+campo("backup-restaurar-senha", "Senha do backup", `<input class="entrada" id="backup-restaurar-senha" name="senhaBackup" type="password" maxlength="200" autocomplete="off" required>`)+`
      `+minhaSenha("backup-restaurar-minha")+`
      <label class="caixa-selecao"><input type="checkbox" name="confirmo" value="1" required><span class="caixa-selecao-texto">Entendo que os dados de agora serão substituídos pelos do backup</span></label>
      <div class="formulario-acoes"><button class="botao botao--perigo-cheio" type="submit">Restaurar e reiniciar</button></div>
    </form>`, " ajuste--perigo") + `
</div>`
	return Layout("Backup", corpo, c, "backup", "")
}

// Restaurado: o resumo do backup que está sendo restaurado.
type Restaurado struct {
	CriadoEm, Empresa    string
	Usuarios, Varreduras int
}

// TelaRestaurando: depois de mandar restaurar, a Sonda reinicia; a página volta sozinha para a entrada.
func TelaRestaurando(r Restaurado) string {
	de := ""
	if r.Empresa != "" {
		de = ", de " + Esc(r.Empresa)
	}
	return acesso("Restaurando", marcaAcesso+`
<div class="acesso-cartao">
  <h1 class="acesso-titulo">Restaurando o backup</h1>
  <p class="acesso-texto">Backup de `+Esc(dataCompleta(r.CriadoEm))+de+`: `+plural(r.Usuarios, "usuário", "usuários")+` e `+plural(r.Varreduras, "varredura", "varreduras")+`.</p>
  <p class="acesso-texto">A Sonda está reiniciando com esses dados. Em alguns segundos esta página vai para a entrada: use um usuário e senha do backup.</p>
  <a class="botao botao--primario botao--bloco" href="/login?ok=restaurado">Ir para a entrada</a>
</div>`, "6; url=/login?ok=restaurado")
}
