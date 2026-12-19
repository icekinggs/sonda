package telas

import (
	"strconv"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// ---------- Versão e atualização ----------
// O atualizacao.js ainda não foi portado: aqui fica só o que as telas leem. Quem portar preenche.

// Versao: a versão em uso (o versaoAtual do JavaScript). Preenchida ao subir; não muda depois.
var Versao struct {
	Numero string // do package.json ("1.45.0")
	Commit string // sha completo ("" = desenvolvimento)
	Data   string // ISO
}

// CommitGitHub: um commit do repositório (o último do ramo ou uma das novidades).
type CommitGitHub struct {
	Sha      string   `json:"sha"`
	Numero   string   `json:"numero,omitempty"` // versão do package.json daquele commit
	Mensagem string   `json:"mensagem"`
	Data     string   `json:"data,omitempty"`
	Itens    []string `json:"itens,omitempty"`
}

// NotaVersao: um bloco da nota de atualização (título e itens tirados da mensagem do commit).
type NotaVersao struct {
	Titulo string   `json:"titulo"`
	Itens  []string `json:"itens"`
}

// FalhaAtualizacao: a última atualização que não subiu (atualizacao-falhou.json).
type FalhaAtualizacao struct {
	Commit string `json:"commit"`
	Em     string `json:"em"`
}

// EstadoAtualizacao: o "estado" do atualizacao.js, mais as notas da versão atual.
type EstadoAtualizacao struct {
	VerificadoEm string
	Ultimo       *CommitGitHub
	Novidades    []CommitGitHub
	Erro         string
	Falhou       *FalhaAtualizacao
	Notas        []NotaVersao // nil = sem nota a mostrar
}

var (
	atualMu     sync.RWMutex
	atualizacao EstadoAtualizacao
)

// Atualizacao devolve uma cópia do estado da atualização.
func Atualizacao() EstadoAtualizacao {
	atualMu.RLock()
	defer atualMu.RUnlock()
	return atualizacao
}

// MudarAtualizacao altera o estado sob a trava.
func MudarAtualizacao(f func(e *EstadoAtualizacao)) {
	atualMu.Lock()
	defer atualMu.Unlock()
	f(&atualizacao)
}

// TemNovidade: o último commit do ramo é outro que o desta versão.
func TemNovidade() bool {
	e := Atualizacao()
	return e.Ultimo != nil && e.Ultimo.Sha != Versao.Commit
}

// inicio: muda a cada vez que a Sonda sobe (o CSS sem versão é baixado de novo a cada reinício).
var inicio = time.Now().UnixMilli()

func rodapeVersao() string {
	return `Sonda · versão ` + Esc(Versao.Numero) + ` · <span class="mono">` + curto(Versao.Commit) + `</span>`
}

func cabecaHTML(titulo, refresh string) string {
	v := Versao.Commit
	if v == "" {
		v = strconv.FormatInt(inicio, 10)
	}
	r := ""
	if refresh != "" {
		r = `<meta http-equiv="refresh" content="` + Esc(refresh) + `">`
	}
	return `<!DOCTYPE html><html lang="pt-BR" class="tema-auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><title>` + Esc(titulo) + ` · Sonda</title><link rel="stylesheet" href="/estilo.css?v=` + Esc(fatia16(v, 12)) + `">` + r + `</head>`
}

// ---------- Moldura das telas ----------

func navegacao(u *banco.Usuario, ativo string, rodando int, sufixo string) string {
	item := func(href, icone, texto, chave string, extra ...string) string {
		atual := ""
		if chave == ativo {
			atual = ` aria-current="page"`
		}
		return `<li><a class="nav-item" href="` + href + `"` + atual + `>` + ic(icone) + `<span>` + texto + `</span>` + ou(extra, 0, "") + `</a></li>`
	}
	contador := ""
	if rodando != 0 {
		contador = `<span class="nav-contador" title="Varreduras rodando agora"><span class="pulso" aria-hidden="true"></span>` + strconv.Itoa(rodando) + `<span class="visualmente-oculto"> rodando</span></span>`
	}
	cel := ""
	if sufixo != "" {
		cel = " (celular)"
	}
	adm := ""
	if u.Papel == "admin" {
		adm = `<div class="nav-grupo"><p class="nav-grupo-titulo" id="nav-admin` + sufixo + `">Administração</p><ul class="nav-grupo" aria-labelledby="nav-admin` + sufixo + `">` +
			item("/sistemas", "sistemas", "Sistemas", "sistemas") + item("/usuarios", "usuarios", "Usuários", "usuarios") + item("/auditoria", "auditoria", "Auditoria", "auditoria") +
			item("/atualizacoes", "atualizar", "Atualizações", "atualizacoes") + item("/avisos", "sino", "Avisos", "avisos") + item("/chamados", "chamado", "Chamados", "chamados") + item("/ia", "ia", "Inteligência artificial", "ia") +
			item("/integracoes", "terminal", "Integrações", "integracoes") + item("/endereco", "globo", "Endereço e HTTPS", "endereco") + item("/backup", "caixa", "Backup", "backup") +
			item("/configuracoes", "ajustes", "Configurações", "configuracoes") + `</ul></div>`
	}
	return `<nav class="nav-principal" aria-label="Principal` + cel + `"><div class="nav-grupo"><ul class="nav-grupo">` + item("/", "painel", "Visão geral", "visao") +
		item("/varreduras", "varredura", "Varreduras", "varreduras", contador) + `</ul></div>` + adm + `</nav>`
}

func empresa() string {
	if D == nil {
		return ""
	}
	return D.Preferencias.Empresa
}

// Layout: a moldura das telas de quem entrou (menu lateral, topo do celular, faixas, rodapé).
// Sem usuário, ou com troca de senha pendente, usa a moldura das telas de acesso.
// ativo: chave do item do menu marcado; refresh: conteúdo do meta refresh ("5", "0;url=/x"; "" = não recarrega).
func Layout(titulo, corpo string, c *Ctx, ativo, refresh string) string {
	if c == nil {
		c = &Ctx{}
	}
	u := c.U
	if u == nil || u.TrocarSenha {
		return acesso(titulo, corpo, refresh)
	}
	rodando := 0
	if D != nil {
		for _, v := range D.Varreduras {
			if v.Situacao == "rodando" {
				rodando++
			}
		}
	}
	sairForm := `<form method="post" action="/sair">` + campoCsrf(c) + `<button type="submit">` + ic("sair") + `Sair</button></form>`
	pessoa := `<span class="avatar" aria-hidden="true">` + Esc(iniciais(u.Nome)) + `</span><span><span class="usuario-nome">` + Esc(u.Nome) + `</span><span class="usuario-papel">` + indef(papeis, u.Papel) + `</span></span>`
	marcaLink := func(comEmpresa bool) string {
		e := ""
		if comEmpresa && empresa() != "" {
			e = `<span class="marca-empresa">` + Esc(empresa()) + `</span>`
		}
		return `<a class="marca" href="/" aria-label="Sonda, ir para a visão geral">` + marca + `<span><span class="marca-nome">sonda</span>` + e + `</span></a>`
	}
	faixa := ""
	if u.Papel == "admin" && ativo != "atualizacoes" && TemNovidade() {
		ult := Atualizacao().Ultimo
		num := ""
		if ult.Numero != "" {
			num = ` (` + Esc(ult.Numero) + `)`
		}
		faixa = `<div class="faixa-versao" role="region" aria-label="Atualização disponível">` + ic("commit") + `<span class="faixa-versao-msg"><strong>Nova versão disponível` + num + `:</strong> ` + Esc(ult.Mensagem) + `</span><a href="/atualizacoes">Ver e atualizar</a></div>`
	}
	faixaCert := ""
	if c.AlertaCertificado != "" && ativo != "endereco" {
		faixaCert = `<div class="faixa-versao faixa-versao--aviso" role="region" aria-label="Certificado vencendo">` + ic("cadeado") + `<span class="faixa-versao-msg"><strong>O certificado HTTPS vence em ` + diaMes(c.AlertaCertificado) + `.</strong> A validação é à mão: renove para não aparecer aviso no navegador.</span><a href="/endereco">Renovar</a></div>`
	}
	estatica, nota := "", ""
	if refresh != "" {
		estatica = ` class="estatica"`
	} else {
		nota = notaAtualizacao(c)
	}
	return cabecaHTML(titulo, refresh) + `
<body` + estatica + `>
<a class="pular-link" href="#conteudo">Pular para o conteúdo</a>
<div class="app">
<aside class="barra-lateral" aria-label="Navegação">
  ` + marcaLink(true) + `
  ` + navegacao(u, ativo, rodando, "") + `
  <div class="lateral-rodape"><details class="menu-usuario">
    <summary aria-label="Menu de ` + Esc(u.Nome) + `">` + pessoa + ic("cima", "chevron icone--14") + `</summary>
    <div class="menu-flutuante"><a href="/conta">` + ic("cadeado") + `Minha senha</a><hr>` + sairForm + `</div>
  </details></div>
</aside>
<div class="principal">
<header class="topo-movel">
  ` + marcaLink(false) + `
  <details class="menu-movel"><summary>` + ic("menu") + `<span class="abrir">Menu</span><span class="fechar">Fechar</span></summary>
    <div class="menu-movel-painel">` + navegacao(u, ativo, rodando, "-m") + `
      <div><div class="menu-movel-usuario">` + pessoa + `</div><div class="menu-movel-acoes"><a href="/conta">` + ic("cadeado") + `Minha senha</a>` + sairForm + `</div></div>
    </div></details>
</header>
` + faixa + faixaCert + `
<main id="conteudo" class="conteudo" tabindex="-1">
` + corpo + `
</main>
<footer class="rodape">` + rodapeVersao() + `</footer>
</div>
</div>
` + nota + `
</body>
</html>`
}

// notaAtualizacao: aparece uma vez para cada pessoa, no primeiro acesso depois de atualizar.
// Sem JavaScript: o botão "Entendi" é um formulário que marca como visto e volta para a mesma página.
func notaAtualizacao(c *Ctx) string {
	notas := Atualizacao().Notas
	if len(notas) == 0 || Versao.Commit == "" || (c.U.NotasVistas != nil && *c.U.NotasVistas == Versao.Commit) {
		return ""
	}
	blocos := ""
	for _, n := range notas {
		itens := ""
		if len(n.Itens) > 0 {
			itens = `<ul>`
			for _, i := range n.Itens {
				itens += `<li>` + Esc(i) + `</li>`
			}
			itens += `</ul>`
		}
		blocos += `<section class="novidades-item"><h3>` + Esc(n.Titulo) + `</h3>` + itens + `</section>`
	}
	data := ""
	if Versao.Data != "" {
		data = ` · ` + Esc(dataCurta(Versao.Data))
	}
	caminho := c.Caminho
	if caminho == "" {
		caminho = "/"
	}
	return `<div class="novidades-fundo">
<div class="novidades" role="dialog" aria-modal="true" aria-labelledby="novidades-titulo">
  <p class="novidades-rotulo">` + ic("commit") + `<span>Sonda atualizada para a versão ` + Esc(Versao.Numero) + ` · <span class="mono">` + Esc(fatia16(Versao.Commit, 7)) + `</span>` + data + `</span></p>
  <h2 class="novidades-titulo" id="novidades-titulo">O que mudou</h2>
  <div class="novidades-corpo">` + blocos + `</div>
  <form class="novidades-acoes" method="post" action="/novidades/visto">` + campoCsrf(c) + `<input type="hidden" name="volta" value="` + Esc(caminho) + `"><button class="botao botao--primario" type="submit" autofocus>Entendi</button></form>
</div>
</div>`
}

// acesso: a moldura das telas sem menu (entrar, instalação, troca de senha).
func acesso(titulo, corpo, refresh string) string {
	estatica := ""
	if refresh != "" {
		estatica = ` class="estatica"`
	}
	return cabecaHTML(titulo, refresh) + `
<body` + estatica + `>
<div class="acesso">
  <main class="acesso-centro" id="conteudo">
    <span class="acesso-fio" aria-hidden="true"></span>
    ` + corpo + `
  </main>
  <footer class="acesso-rodape"><span>` + Esc(empresa()) + `</span><span>` + rodapeVersao() + `</span></footer>
</div>
</body>
</html>`
}

// Acesso: a moldura das telas de acesso, para quem está fora do pacote.
func Acesso(titulo, corpo, refresh string) string { return acesso(titulo, corpo, refresh) }

var marcaAcesso = `<div class="acesso-marca">` + marca + `<span class="marca-nome">sonda</span></div>`
