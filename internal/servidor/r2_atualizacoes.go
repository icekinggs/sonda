package servidor

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// ---------- Atualizações pelo GitHub e base de falhas conhecidas ----------

func init() { registrar(rotaAtualizacoes) }

var (
	r2ReRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	r2ReRamo = regexp.MustCompile(`^[\w./-]{1,100}$`)
)

func rotaAtualizacoes(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	caminho, f := p.Caminho, p.F
	if !strings.HasPrefix(caminho, "/atualizacoes") {
		return false
	}
	atu, base := ganchoAtualizador, ganchoBaseFalhas
	tela := func(c telas.Ctx, status int) {
		o := telas.OpcoesAtualizacoes{Estado: telas.Atualizacao(), Rodando: s.r2Rodando()}
		if atu != nil {
			o.Config, o.Inicializador = atu.Configuracao(), atu.RodandoComInicializador()
		}
		if base != nil {
			b := base.Estado()
			o.Base = &b
		}
		for _, r := range s.D.Auditoria.Ler(50000) {
			if r.Acao == "atualizacao_aplicada" {
				o.Historico = append(o.Historico, r)
				if len(o.Historico) == 8 {
					break
				}
			}
		}
		s.D.Mu.RLock()
		o.Usuarios = s.D.Usuarios
		o.BaseAutomatica = s.D.Preferencias.BaseFalhas == nil || !s.D.Preferencias.BaseFalhas.Desligada
		html := telas.TelaAtualizacoes(c, o)
		s.D.Mu.RUnlock()
		s.Responder(w, status, html)
	}
	comAviso := func(m string) telas.Ctx { c := p.C; c.Aviso = m; return c }
	comErro := func(m string) telas.Ctx { c := p.C; c.Erro = m; return c }

	switch {
	case caminho == "/atualizacoes/base" && f != nil:
		if base != nil && !base.Estado().Rodando {
			base.Atualizar()
			s.D.Auditar(p.U.Login, "base_falhas", "pedido pela tela", p.IP)
		}
		if base == nil { // sem base nesta versão: não há o que baixar
			tela(p.C, 200)
			return true
		}
		if f.Get("voltar") == "base" {
			s.r2TelaBase(w, p, comAviso("Baixando a base de falhas. Leva cerca de um minuto; recarregue a página depois."))
			return true
		}
		tela(comAviso("Baixando a base de falhas. Leva cerca de um minuto; esta página se atualiza sozinha."), 200)
	case caminho == "/atualizacoes/base-automatica" && f != nil:
		s.D.Mu.Lock()
		desligada := s.D.Preferencias.BaseFalhas == nil || !s.D.Preferencias.BaseFalhas.Desligada
		if s.D.Preferencias.BaseFalhas == nil {
			s.D.Preferencias.BaseFalhas = &banco.BaseFalhas{}
		}
		s.D.Preferencias.BaseFalhas.Desligada = desligada
		s.D.Mu.Unlock()
		s.D.SalvarPreferencias()
		detalhe, aviso := "ligou a atualização automática", "Atualização automática da base ligada."
		if desligada {
			detalhe, aviso = "desligou a atualização automática", "Atualização automática da base desligada."
		}
		s.D.Auditar(p.U.Login, "base_falhas_config", detalhe, p.IP)
		tela(comAviso(aviso), 200)
	case caminho == "/atualizacoes/base" && f == nil:
		s.r2TelaBase(w, p, p.C)
	case caminho == "/atualizacoes" && f == nil:
		tela(p.C, 200)
	case caminho == "/atualizacoes/verificar" && f != nil:
		if atu != nil {
			atu.Verificar(p.Req.Context())
		}
		aviso := "Está na versão mais nova."
		if telas.Atualizacao().Erro != "" {
			aviso = ""
		} else if atu != nil && atu.TemNovidade() {
			aviso = "Há uma versão nova."
		}
		tela(comAviso(aviso), 200)
	case caminho == "/atualizacoes/config" && f != nil:
		repo, ramo := strings.TrimSpace(f.Get("repo")), strings.TrimSpace(f.Get("ramo"))
		if !r2ReRepo.MatchString(repo) || !r2ReRamo.MatchString(ramo) {
			tela(comErro("Repositório (dono/nome) ou ramo inválido."), 400)
			return true
		}
		if atu == nil {
			tela(comErro("Esta versão ainda não se atualiza pelo GitHub."), 501)
			return true
		}
		token := strings.TrimSpace(f.Get("token"))
		var novo *string
		if token == "remover" {
			vazio := ""
			novo = &vazio
		} else if token != "" {
			novo = &token
		}
		if err := atu.Configurar(repo, ramo, novo); err != nil {
			tela(comErro(err.Error()), 500)
			return true
		}
		detalhe := repo + "@" + ramo
		if token == "remover" {
			detalhe += " (token removido)"
		} else if token != "" {
			detalhe += " (token novo)"
		}
		s.D.Auditar(p.U.Login, "atualizacao_config", detalhe, p.IP)
		atu.Verificar(p.Req.Context())
		tela(comAviso("Configuração salva."), 200)
	case caminho == "/atualizacoes/aplicar" && f != nil:
		if s.r2Rodando() > 0 {
			tela(comErro("Há varreduras rodando. Espere terminar para atualizar."), 409)
			return true
		}
		if atu == nil || !atu.TemNovidade() {
			tela(comErro("Não foi possível atualizar: Já está na versão mais nova."), 500)
			return true
		}
		sha, err := atu.Aplicar(p.Req.Context())
		if err != nil {
			tela(comErro("Não foi possível atualizar: "+err.Error()), 500)
			return true
		}
		nomeVersao := func(numero, commit string) string {
			if numero != "" {
				return numero + " (" + commit + ")"
			}
			return commit
		}
		de := "desenvolvimento"
		if telas.Versao.Commit != "" {
			de = r2Prefixo(telas.Versao.Commit, 7)
		}
		numeroNovo := ""
		if u := telas.Atualizacao().Ultimo; u != nil && u.Sha == sha {
			numeroNovo = u.Numero
		}
		s.D.Auditar(p.U.Login, "atualizacao_aplicada", nomeVersao(telas.Versao.Numero, de)+" → "+nomeVersao(numeroNovo, r2Prefixo(sha, 7)), p.IP)
		s.D.Mu.RLock()
		html := telas.TelaAtualizando(p.C, sha)
		s.D.Mu.RUnlock()
		s.Responder(w, 200, html)
		if atu.RodandoComInicializador() && s.Sair != nil { // quem cuida do serviço sobe a versão nova
			time.AfterFunc(300*time.Millisecond, func() { s.Sair(Reiniciar) })
		}
	default:
		return false
	}
	return true
}

func r2Prefixo(t string, n int) string {
	if len(t) > n {
		return t[:n]
	}
	return t
}
