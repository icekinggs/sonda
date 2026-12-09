package telas

// ---------- 14 Erros ----------

// TelaErro: página de erro (403, 404...). Com usuário que entrou, usa a moldura com menu.
func TelaErro(c Ctx, codigo int, titulo, texto string) string {
	corpo := `<div class="vazio"><p class="erro-codigo">Erro ` + itoa(codigo) + `</p><h1 class="erro-titulo">` + Esc(titulo) + `</h1><p class="vazio-texto">` + Esc(texto) + `</p>
<div class="acoes"><a class="botao botao--primario" href="/">Ir para a visão geral</a>` + dSe(c.U != nil, `<a class="botao botao--secundario" href="/varreduras">Ver varreduras</a>`, "") + `</div></div>`
	if c.U != nil && !c.U.TrocarSenha {
		return Layout(titulo, corpo, &c, "", "")
	}
	return acesso(titulo, marcaAcesso+`<div class="acesso-cartao">`+corpo+`</div>`, "")
}
