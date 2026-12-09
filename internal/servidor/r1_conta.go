package servidor

import (
	"net/http"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/telas"
)

// Verificação em duas etapas da própria conta: ligar (QR + primeiro código), gerar novos códigos de
// recuperação, desligar. Exigida pelo administrador, quem ainda não ligou só usa a Sonda depois de ligar.

func init() {
	// Antes do porteiro de administrador: a exigência vale para todas as telas, como no JS.
	registrarAntes(r1DuasEtapas)
}

func r1DuasEtapas(s *Servidor, w http.ResponseWriter, p *Pedido) bool {
	d, u := s.D, p.U
	d.Mu.RLock()
	exigida := d.Preferencias.ExigirDuasEtapas
	ativa := u.DuasEtapas != nil && u.DuasEtapas.Ativo
	d.Mu.RUnlock()
	if p.Caminho != "/conta/duas-etapas" {
		if exigida && !ativa {
			s.Ir(w, "/conta/duas-etapas")
			return true
		}
		return false
	}
	e := r1Est(s)
	novo := func() string { e.mu.Lock(); defer e.mu.Unlock(); return e.novoSegredo[p.Sessao] }
	tela := func(c telas.Ctx, status int) {
		d.Mu.RLock()
		de := u.DuasEtapas
		ativo := de != nil && de.Ativo
		empresa := d.Preferencias.Empresa
		op := telas.OpDuasEtapas{Ativo: ativo, Exigida: exigida}
		if de != nil {
			op.Desde, op.Restantes = de.Desde, len(de.Recuperacao)
		}
		d.Mu.RUnlock()
		if !ativo {
			e.mu.Lock()
			if e.novoSegredo[p.Sessao] == "" {
				e.novoSegredo[p.Sessao] = banco.NovoSegredo()
			}
			op.Segredo = e.novoSegredo[p.Sessao]
			e.mu.Unlock()
			emissor := "Sonda"
			if empresa != "" {
				emissor = "Sonda (" + empresa + ")"
			}
			op.QR = r1QRSvg(banco.EnderecoApp(op.Segredo, u.Login, emissor), "QR code para o app autenticador")
		}
		s.Responder(w, status, telas.TelaDuasEtapas(c, op))
	}
	comErro := func(m string) { c := p.C; c.Erro = m; tela(c, 400) }
	comAviso := func(m string, codigos []string) { c := p.C; c.Aviso, c.Codigos = m, codigos; tela(c, 200) }
	f := p.F
	if f == nil {
		tela(p.C, 200)
		return true
	}
	senhaOk := func() bool {
		d.Mu.RLock()
		sal, hash := u.Sal, u.Hash
		d.Mu.RUnlock()
		return banco.ConfereSenha(f.Get("senha"), sal, hash)
	}
	agora := time.Now()
	switch acao := f.Get("acao"); {
	case acao == "ligar" && !ativa:
		segredo := novo()
		var passo int64
		if segredo != "" {
			passo = banco.ConferirCodigo(segredo, f.Get("codigo"), 0, agora)
		}
		if passo == 0 {
			comErro("O código não confere. Confira se o relógio do celular está certo e digite o código que aparece agora no app.")
			return true
		}
		codigos, hashes := banco.NovosCodigosRecuperacao(8)
		d.Mu.Lock()
		u.DuasEtapas = &banco.DuasEtapas{Ativo: true, Segredo: d.Cofre.Cifrar(segredo), Desde: banco.ISO(agora), Ultimo: passo, Recuperacao: hashes}
		d.Mu.Unlock()
		e.mu.Lock()
		delete(e.novoSegredo, p.Sessao)
		e.mu.Unlock()
		d.SalvarUsuarios()
		s.sessoes.ApagarDoUsuario(u.ID, p.Sessao)
		d.Auditar(u.Login, "duas_etapas_ligada", "", p.IP)
		comAviso("Verificação em duas etapas ligada.", codigos)
		return true
	case acao == "codigos" && ativa:
		if !senhaOk() {
			comErro("Senha incorreta.")
			return true
		}
		codigos, hashes := banco.NovosCodigosRecuperacao(8)
		d.Mu.Lock()
		u.DuasEtapas.Recuperacao = hashes
		d.Mu.Unlock()
		d.SalvarUsuarios()
		d.Auditar(u.Login, "codigos_recuperacao_gerados", "", p.IP)
		comAviso("Códigos novos gerados. Os antigos não valem mais.", codigos)
		return true
	case acao == "desligar" && ativa:
		if exigida {
			comErro("O administrador exige a verificação em duas etapas para todos. Para trocar de celular, peça para ele desligar a sua e ligue de novo.")
			return true
		}
		if !senhaOk() {
			comErro("Senha incorreta.")
			return true
		}
		d.Mu.Lock()
		de := u.DuasEtapas
		segredo, _ := d.Cofre.Decifrar(de.Segredo)
		passo := banco.ConferirCodigo(segredo, f.Get("codigo"), de.Ultimo, agora)
		_, recup := banco.UsarRecuperacao(de.Recuperacao, f.Get("codigo"))
		if passo == 0 && !recup {
			d.Mu.Unlock()
			comErro("Código incorreto.")
			return true
		}
		u.DuasEtapas = nil
		d.Mu.Unlock()
		d.SalvarUsuarios()
		d.Auditar(u.Login, "duas_etapas_desligada", "", p.IP)
		comAviso("Verificação em duas etapas desligada.", nil)
		return true
	}
	s.Ir(w, "/conta/duas-etapas")
	return true
}
