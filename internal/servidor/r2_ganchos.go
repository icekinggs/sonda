package servidor

import (
	"context"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Ganchos das rotas de sistemas, usuários, atualizações e endereço para módulos ainda não portados
// (scanner.js, atualizacao.js, dominio.js). nil = o recurso não existe nesta versão: as rotas respondem
// como a versão em JavaScript responde quando não há o que fazer.

// ganchoTestarLogin: só o login automático do sistema (o varrer({ soLogin: true }) do scanner).
// Devolve se entrou e o detalhe ("Entrou como teste…" ou o motivo da falha).
// nil = o botão "Testar login" responde que o teste não existe nesta versão.
var ganchoTestarLogin func(ctx context.Context, op OpcoesVarredura) (ok bool, detalhe string)

// ganchoDescobrirNomes: nomes do domínio nos certificados públicos (o descobrirNomes do scanner).
// nil = a busca termina com erro gravado na descoberta.
var ganchoDescobrirNomes func(ctx context.Context, dominio string) ([]banco.NomeDescoberto, error)

// ganchoAcharNavegador: o Edge ou Chrome deste servidor (o acharNavegador do scanner); "" = nenhum.
var ganchoAcharNavegador func() string

// ganchoAvisar: manda um aviso pelos canais ligados (o avisar do JavaScript). Usado pela descoberta da agenda.
var ganchoAvisar func(s *Servidor, titulo string, linhas []string, link string)

// Atualizador: troca o executável pela versão nova do GitHub (o atualizacao.js). O estado mostrado na tela
// é o de telas.Atualizacao(), que o atualizador mantém.
type Atualizador interface {
	Configuracao() telas.ConfigAtualizacao
	// RodandoComInicializador: há quem suba a Sonda de novo quando ela sai com o código Reiniciar.
	RodandoComInicializador() bool
	// Verificar consulta o GitHub e atualiza telas.Atualizacao() (o erro, se houver, fica no estado).
	Verificar(ctx context.Context)
	TemNovidade() bool
	// Configurar: token nil mantém o atual; "" remove.
	Configurar(repo, ramo string, token *string) error
	// Aplicar baixa a versão nova e devolve o commit (sha completo).
	Aplicar(ctx context.Context) (string, error)
}

// ganchoAtualizador: nil = esta versão não se atualiza sozinha.
var ganchoAtualizador Atualizador

// BaseFalhasConhecidas: a base de CVEs e fim de suporte baixada todo dia (o estadoBase/atualizarBase do atualizacao.js).
type BaseFalhasConhecidas interface {
	Estado() telas.EstadoBase
	// Atualizar começa a baixar em segundo plano.
	Atualizar()
}

// ganchoBaseFalhas: nil = sem base para baixar (a tela não mostra o cartão).
var ganchoBaseFalhas BaseFalhasConhecidas

// DadosEndereco: a configuração validada da tela Endereço e HTTPS (o que o lerEndereco do JavaScript devolve).
type DadosEndereco struct {
	Nome        string
	IP          string
	IPAuto      bool
	DNSTipo     string // empresa | cloudflare | manual
	DNSServidor string
	DNSPorta    int
	DNSZona     string
	TsigNome    string
	TsigSegredo string // "" = mantém o salvo
	TsigAlg     string
	CfToken     string // "" = mantém o salvo
	CertTipo    string // proprio | gratuito | cloudflare
	Email       string
	Validacao   string // cloudflare | empresa | manual
	Teste       bool
}

// Dominio: nome no DNS e certificado HTTPS (o dominio.js).
type Dominio interface {
	// Estado: o conf salvo, a tarefa em andamento e as portas que o proxy da Cloudflare repassa.
	Estado() *telas.EstadoDominio
	IPsDaMaquina() []telas.IPMaquina
	NomeValido(nome string) bool
	SoInterno(nome string) bool
	Configurar(d DadosEndereco) error
	// AplicarTudo cria o registro no DNS e pede o certificado em segundo plano.
	AplicarTudo(quem string)
	Conferir(ctx context.Context) (*telas.ConferenciaDNS, error)
	GerarCertificado(quem string) error
	ContinuarGratuito(quem string) error
	CancelarManual() error
}

// ganchoDominio: nil = falta o módulo de domínio (a tela avisa; só o "só pela Cloudflare" funciona).
var ganchoDominio Dominio
