package servidor

import (
	"context"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Ganchos entre recursos: quem produz o evento chama, quem reage se acrescenta num init().
// Assim cada recurso fica no seu arquivo e nenhum precisa conhecer o outro.

// aoTerminarVarredura: chamado quando uma varredura termina (concluída, cancelada ou falhou),
// já gravada. Avisos e chamados se penduram aqui.
var aoTerminarVarredura []func(s *Servidor, v *banco.Varredura)

// antesDeConcluir: etapas finais de uma varredura que deu certo, rodadas em ordem antes de ela ficar
// "concluída" (a revisão pela IA). ctx cai se alguém cancelar; aí a varredura conclui sem a etapa.
var antesDeConcluir []func(ctx context.Context, s *Servidor, v *banco.Varredura)

func terminouVarredura(s *Servidor, v *banco.Varredura) {
	for _, f := range aoTerminarVarredura {
		go f(s, v)
	}
}

// OpcoesVarredura: o que o motor de varredura recebe. O motor (fase 3) ainda não foi portado.
type OpcoesVarredura struct {
	Perfil      string
	Alvo        string
	Base        string
	Login       map[string]any // login automático do sistema (formato do loginDe do JS)
	Login2      map[string]any
	OpenAPI     string
	Navegador   any // true ou "auto"
	Cabecalhos  map[string]string
	MaxPaginas  int
	TestarPost  bool
	TestarForca bool
	Inseguro    bool
	Rede        string // "" = descobre pelo IP; "interna" ou "externa"
	AoProgredir func(fase string, achados []banco.Achado)
	AoPedir     func(metodo, endereco string, status int, duracao time.Duration)
}

// motorVarredura: devolve os campos que o JS mesclava na varredura (Object.assign(v, r)).
// nil = motor ainda não portado: a varredura termina como "falhou" com aviso claro.
var motorVarredura func(ctx context.Context, op OpcoesVarredura) (map[string]any, error)
