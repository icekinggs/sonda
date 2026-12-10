package motor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/icekinggs/sonda/internal/regras"
)

// Login pelo navegador, para SSO (Microsoft Entra, Google, Keycloak, ADFS, Okta) e telas montadas por JavaScript.
// Em cada etapa, preenche o que aparecer (usuário, senha, código de 6 dígitos), clica no botão e espera a próxima,
// até voltar para o sistema. No fim, entrega os cookies do sistema para a varredura seguir sem navegador.

type OpcoesLoginNavegador struct {
	URL     string // página de login
	Usuario string
	Senha   string
	// Codigo: o código de duas etapas (só chamado se a tela pedir). nil = o usuário não tem o segredo cadastrado.
	Codigo func(ctx context.Context) (string, error)
	// Origem do sistema (esquema://host[:porta]): o login acabou quando volta para ela fora do CaminhoLogin.
	Origem string
	// CaminhoLogin: caminho da página de login no sistema; "" = o caminho de URL.
	CaminhoLogin string
	Inseguro     bool
}

type ResultadoLoginNavegador struct {
	Ok      bool
	Detalhe string
	Cookies [][2]string // nome, valor (só os do domínio do sistema)
}

// m3Origem: esquema://host[:porta] sem a porta padrão, como o URL.origin do navegador.
func m3Origem(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	esquema := strings.ToLower(u.Scheme)
	if p := u.Port(); p != "" && !(esquema == "http" && p == "80") && !(esquema == "https" && p == "443") {
		host += ":" + p
	}
	return esquema + "://" + host
}

// LoginNavegador entra no sistema pelo navegador. O erro só volta se o ctx for cancelado; o resto vai no Detalhe.
func LoginNavegador(ctx context.Context, op OpcoesLoginNavegador) (ResultadoLoginNavegador, error) {
	rn := regras.Navegador()
	falhou := func(err error) (ResultadoLoginNavegador, error) {
		if ctx.Err() != nil {
			return ResultadoLoginNavegador{}, ctx.Err()
		}
		return ResultadoLoginNavegador{Detalhe: m3MensagemErro(err, "Não consegui entrar pelo navegador: ")}, nil
	}
	origem, err := url.Parse(op.Origem)
	if err != nil || origem.Host == "" {
		return ResultadoLoginNavegador{Detalhe: "Endereço do sistema inválido para o login pelo navegador."}, nil
	}
	caminhoLogin := op.CaminhoLogin
	if caminhoLogin == "" {
		if u, err := url.Parse(op.URL); err == nil {
			caminhoLogin = u.EscapedPath()
		}
	}
	nav, err := AbrirNavegador(ctx, op.Inseguro)
	if err != nil {
		return falhou(err)
	}
	defer nav.Fechar()
	nav.EsperarCarga(ctx, func() error {
		_, err := nav.Comando(ctx, "Page.navigate", map[string]any{"url": op.URL})
		return err
	}, m3Ms(rn.Tempos.CargaMs))

	ultimaURL, repeticoes := "", 0
	var passos []string
	for i := 0; i < rn.Tempos.LoginEtapasMax; i++ {
		if err := m3Dormir(ctx, m3Ms(rn.Tempos.LoginEtapaMs)); err != nil { // telas que montam o formulário por JavaScript
			return ResultadoLoginNavegador{}, err
		}
		var e struct {
			U       string `json:"u"`
			Senha   bool   `json:"senha"`
			Codigo  bool   `json:"codigo"`
			Usuario bool   `json:"usuario"`
			Titulo  string `json:"titulo"`
		}
		if v := nav.AvaliarTexto(ctx, rn.ScriptEtapaLogin); v != "" {
			_ = json.Unmarshal([]byte(v), &e)
		}
		if ctx.Err() != nil {
			return ResultadoLoginNavegador{}, ctx.Err()
		}
		valorCodigo := ""
		if e.Codigo && op.Codigo != nil {
			if valorCodigo, err = op.Codigo(ctx); err != nil {
				return falhou(err)
			}
		}
		if e.U == "" {
			break
		}
		aqui, err := url.Parse(e.U)
		if err != nil {
			break
		}
		deVolta := m3Origem(aqui) == m3Origem(origem) && !e.Senha && !e.Codigo && !e.Usuario && aqui.EscapedPath() != caminhoLogin
		if deVolta {
			var r struct {
				Cookies []struct {
					Name   string `json:"name"`
					Value  string `json:"value"`
					Domain string `json:"domain"`
				} `json:"cookies"`
			}
			raw, err := nav.Comando(ctx, "Network.getAllCookies", nil)
			if err == nil {
				err = json.Unmarshal(raw, &r)
			}
			if err != nil {
				return falhou(err)
			}
			host := strings.ToLower(origem.Hostname())
			res := ResultadoLoginNavegador{Ok: true}
			for _, c := range r.Cookies {
				d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
				if host == d || strings.HasSuffix(host, "."+d) {
					res.Cookies = append(res.Cookies, [2]string{c.Name, c.Value})
				}
			}
			res.Detalhe = "Entrou como " + op.Usuario + " pelo navegador"
			if len(passos) > 1 {
				var unicos []string
				visto := map[string]bool{}
				for _, p := range passos {
					if !visto[p] {
						visto[p] = true
						unicos = append(unicos, p)
					}
				}
				res.Detalhe += fmt.Sprintf(" (%d etapas: %s)", len(passos), strings.Join(unicos, " → "))
			}
			res.Detalhe += "."
			return res, nil
		}
		if e.Codigo && op.Codigo == nil {
			return ResultadoLoginNavegador{Detalhe: fmt.Sprintf("O login pediu o código de verificação (2 fatores) em %s. Cadastre o segredo do app autenticador do usuário de teste no sistema.", aqui.Host)}, nil
		}
		if e.U == ultimaURL {
			repeticoes++
		} else {
			repeticoes = 0
		}
		ultimaURL = e.U
		if repeticoes >= rn.Tempos.LoginRepeticoesMax {
			return ResultadoLoginNavegador{Detalhe: fmt.Sprintf("O login parou em %s%s (\"%s\"): usuário ou senha recusados, captcha, ou uma etapa que a Sonda não sabe preencher.", aqui.Host, aqui.EscapedPath(), e.Titulo)}, nil
		}
		senha := ""
		if e.Senha {
			senha = op.Senha
		}
		valores, _ := json.Marshal(map[string]string{"usuario": op.Usuario, "senha": senha, "codigo": valorCodigo})
		feito := nav.AvaliarTexto(ctx, strings.Replace(rn.ScriptPreencher, "{{valores}}", string(valores), 1))
		if feito == "" && !e.Senha && !e.Codigo && !e.Usuario {
			continue // página intermediária que redireciona sozinha
		}
		passos = append(passos, aqui.Host)
		nav.EsperarCarga(ctx, func() error { return m3Dormir(ctx, m3Ms(50)) }, m3Ms(rn.Tempos.LoginCargaMs))
	}
	if ctx.Err() != nil {
		return ResultadoLoginNavegador{}, ctx.Err()
	}
	return ResultadoLoginNavegador{Detalhe: fmt.Sprintf("O login pelo navegador não voltou para o sistema depois de %d etapas.", rn.Tempos.LoginEtapasMax)}, nil
}
