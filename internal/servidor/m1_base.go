package servidor

// ---------- Base de falhas conhecidas e pacote de regras (rotinas diárias) ----------
//
// Base de falhas (o baseDoDia do server.js): espera SONDA_BASE_ESPERA ms (padrão das regras: 2 minutos) depois de
// subir e confere a cada 3 horas; baixa de novo se a base tem mais de 22 horas e a atualização automática não foi
// desligada na tela Atualizações.
//
// Regras: ao subir, carrega dados/regras (pacote instalado) e dados/regras/proprias (regras do administrador).
// Depois de SONDA_REGRAS_ESPERA ms (padrão: 5 minutos) e a cada 24 horas, baixa o pacote assinado (endereço
// pacoteRegras de servicos.json, ou SONDA_REGRAS_URL; "desligado" desliga) e instala se for mais novo.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/icekinggs/sonda/internal/assinatura"
	"github.com/icekinggs/sonda/internal/motor"
	"github.com/icekinggs/sonda/internal/regras"
	"github.com/icekinggs/sonda/internal/telas"
)

func init() {
	ganchoBaseFalhas = baseDoServidor{}
	rotinasExtras = append(rotinasExtras, m1RotinaRegras, m1RotinaBase)
}

// baseAberta: a base dos dados deste servidor (aberta ao subir as rotinas).
var baseAberta atomic.Pointer[motor.BaseFalhas]

type baseDoServidor struct{}

func (baseDoServidor) Estado() telas.EstadoBase {
	b := baseAberta.Load()
	if b == nil {
		return telas.EstadoBase{Falhou: []string{}}
	}
	e := b.Estado()
	return telas.EstadoBase{GeradaEm: e.GeradaEm, Total: e.Total, Componentes: e.Componentes, Falhou: e.Falhou, Erro: e.Erro, Rodando: e.Rodando, TentouEm: e.TentouEm}
}

func (baseDoServidor) Atualizar() {
	if b := baseAberta.Load(); b != nil {
		b.AtualizarEmSegundoPlano(context.Background())
	}
}

// m1Espera: a variável de ambiente (ms) ou o padrão. Como o Number(x) || padrao do JavaScript: 0 ou inválido = padrão.
func m1Espera(variavel string, padraoMs int) time.Duration {
	if n, err := strconv.ParseFloat(strings.TrimSpace(os.Getenv(variavel)), 64); err == nil && n > 0 {
		return time.Duration(n * float64(time.Millisecond))
	}
	return time.Duration(padraoMs) * time.Millisecond
}

func m1Dormir(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func m1RotinaBase(ctx context.Context, s *Servidor) {
	b := motor.AbrirBase(s.D.Dir)
	baseAberta.Store(b)
	fb := regras.Motor().Comp.Base
	doDia := func() {
		s.D.Mu.RLock()
		desligada := s.D.Preferencias.BaseFalhas != nil && s.D.Preferencias.BaseFalhas.Desligada
		s.D.Mu.RUnlock()
		if !desligada && b.Vencida(time.Now()) {
			b.Atualizar(ctx)
		}
	}
	if !m1Dormir(ctx, m1Espera(fb.EsperaInicialVariavel, fb.EsperaInicialMs)) {
		return
	}
	doDia()
	t := time.NewTicker(time.Duration(fb.ConferirHoras) * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			doDia()
		}
	}
}

func m1PastaRegras(s *Servidor) string { return filepath.Join(s.D.Dir, "regras") }

// m1CarregarRegras: o pacote instalado e as próprias. Erro: ficam as embutidas e a auditoria registra.
func m1CarregarRegras(s *Servidor) {
	c, m, aviso, err := regras.CarregarPasta(m1PastaRegras(s))
	if err != nil {
		fmt.Fprintln(os.Stderr, "Regras em", m1PastaRegras(s), "não carregaram; usando as embutidas:", err)
		s.D.Auditar("sonda", "regras_invalidas", m1Cortar(err.Error()), "")
		return
	}
	if aviso != nil {
		fmt.Fprintln(os.Stderr, "Regras próprias ignoradas:", aviso)
		s.D.Auditar("sonda", "regras_proprias_invalidas", m1Cortar(aviso.Error()), "")
	}
	regras.Usar(c)
	regras.UsarMotor(m)
}

func m1Cortar(t string) string {
	if r := []rune(t); len(r) > 500 {
		return string(r[:500])
	}
	return t
}

func m1RotinaRegras(ctx context.Context, s *Servidor) {
	m1CarregarRegras(s)
	p := regras.Motor().Pacote
	if !m1Dormir(ctx, m1Espera(p.EsperaVariavel, p.EsperaInicialMs)) {
		return
	}
	for {
		m1AtualizarRegras(ctx, s)
		if !m1Dormir(ctx, time.Duration(regras.Motor().Pacote.IntervaloHoras)*time.Hour) {
			return
		}
	}
}

// m1AtualizarRegras baixa o pacote assinado e instala se for mais novo. Assinatura ou conteúdo inválido: recusa e audita.
func m1AtualizarRegras(ctx context.Context, s *Servidor) {
	endereco := strings.TrimSpace(regras.Endereco("pacoteRegras"))
	if endereco == "" || strings.EqualFold(endereco, "desligado") {
		return
	}
	tgz, sig, err := regras.BaixarPacote(ctx, endereco)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Pacote de regras:", err)
		return
	}
	i, err := regras.InstalarPacote(m1PastaRegras(s), tgz, sig)
	switch {
	case errors.Is(err, regras.ErrPacoteAntigo):
		return
	case errors.Is(err, assinatura.ErrAssinatura):
		s.D.Auditar("sonda", "regras_recusadas", "assinatura inválida: o pacote de "+endereco+" não veio do projeto ou foi alterado", "")
		return
	case errors.Is(err, regras.ErrPacoteInvalido):
		s.D.Auditar("sonda", "regras_recusadas", m1Cortar(err.Error()), "")
		return
	case err != nil:
		fmt.Fprintln(os.Stderr, "Pacote de regras:", err)
		return
	}
	regras.Usar(i.Conjunto)
	regras.UsarMotor(i.Motor)
	s.D.Auditar("sonda", "regras_atualizadas", "pacote de regras de "+i.GeradoEm, "")
	if i.AvisoProprias != nil {
		s.D.Auditar("sonda", "regras_proprias_invalidas", m1Cortar(i.AvisoProprias.Error()), "")
	}
}
