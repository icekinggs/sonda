package servidor

import (
	"context"

	"github.com/icekinggs/sonda/internal/motor"
)

// Liga o motor de varredura (o varrer do scanner.js) às varreduras, ao reteste de uma falha e ao botão
// "Testar login" do sistema.

// v1Credencial: o login no formato do loginDe do JavaScript ({ url, usuario, senha, totp, navegador }).
func v1Credencial(l map[string]any) *motor.Credencial {
	if l == nil {
		return nil
	}
	texto := func(k string) string { s, _ := l[k].(string); return s }
	nav, _ := l["navegador"].(bool)
	return &motor.Credencial{URL: texto("url"), Usuario: texto("usuario"), Senha: texto("senha"), Totp: texto("totp"), Navegador: nav}
}

// v1Navegador: o navegador: true | 'auto' do JavaScript.
func v1Navegador(n any) string {
	switch x := n.(type) {
	case bool:
		if x {
			return motor.NavegadorSempre
		}
		return motor.NavegadorNunca
	case string:
		if x == motor.NavegadorSempre || x == motor.NavegadorNunca {
			return x
		}
	}
	return motor.NavegadorAuto
}

// v1Forca: falhas cujo reteste refaz o teste de força bruta no login.
var v1Forca = map[string]bool{"forca_bruta": true, "enumeracao_login": true}

func init() {
	motorVarredura = func(ctx context.Context, op OpcoesVarredura) (map[string]any, error) {
		r, err := motor.Varrer(ctx, motor.OpcoesVarrer{Perfil: op.Perfil, Alvo: op.Alvo, Base: op.Base, Login: v1Credencial(op.Login), Login2: v1Credencial(op.Login2),
			Cabecalhos: op.Cabecalhos, MaxPaginas: op.MaxPaginas, TestarPost: op.TestarPost, TestarForca: op.TestarForca, Inseguro: op.Inseguro,
			OpenAPI: op.OpenAPI, Navegador: v1Navegador(op.Navegador), AoProgredir: op.AoProgredir, AoPedir: op.AoPedir, Rede: op.Rede})
		if err != nil {
			return nil, err
		}
		return r.Campos(), nil
	}
	motorReteste = func(ctx context.Context, op OpcoesReteste) (ResultadoReteste, error) {
		r, err := motor.Varrer(ctx, motor.OpcoesVarrer{Alvo: op.Alvo, Base: op.Base, Login: v1Credencial(op.Login), Inseguro: op.Inseguro,
			TestarPost: true, TestarForca: v1Forca[op.Falha], Reteste: &motor.Reteste{ID: op.Falha, Itens: op.Itens}})
		if err != nil {
			return ResultadoReteste{}, err
		}
		if r.Sessao != nil && !r.Sessao.Ok {
			return ResultadoReteste{SessaoFalhou: true, SessaoDetalhe: r.Sessao.Detalhe}, nil
		}
		return ResultadoReteste{Locais: len(r.Achados)}, nil
	}
	ganchoTestarLogin = func(ctx context.Context, op OpcoesVarredura) (bool, string) {
		r, err := motor.Varrer(ctx, motor.OpcoesVarrer{Alvo: op.Alvo, Base: op.Base, Login: v1Credencial(op.Login), Inseguro: op.Inseguro, SoLogin: true})
		if err != nil {
			return false, err.Error()
		}
		if r.Sessao == nil {
			return false, ""
		}
		return r.Sessao.Ok, r.Sessao.Detalhe
	}
}
