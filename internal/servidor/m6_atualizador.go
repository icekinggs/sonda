package servidor

import (
	"context"
	"os"
	"strconv"
	"time"
)

// ---------- Atualizador (internal/atualizador) ----------
// O main cria o atualizador com a pasta de dados e o liga aqui antes de abrir a porta.

// UsarAtualizador liga o atualizador nas rotas de /atualizacoes, endereço e backup.
func UsarAtualizador(a Atualizador) { ganchoAtualizador = a }

// carregadorNotas: o atualizador que também sabe buscar a nota da versão em uso.
type carregadorNotas interface {
	CarregarNotas(ctx context.Context)
}

func init() {
	// Como o server.js: nota da versão ao subir, primeira verificação depois de 5 segundos e uma a cada
	// 30 minutos (SONDA_ATUALIZACAO_INTERVALO, em segundos, muda o intervalo; útil em teste).
	rotinasExtras = append(rotinasExtras, func(ctx context.Context, s *Servidor) {
		atu := ganchoAtualizador
		if atu == nil {
			return
		}
		if n, ok := atu.(carregadorNotas); ok {
			n.CarregarNotas(ctx)
		}
		intervalo := 30 * time.Minute
		if v, err := strconv.Atoi(os.Getenv("SONDA_ATUALIZACAO_INTERVALO")); err == nil && v > 0 {
			intervalo = time.Duration(v) * time.Second
		}
		espera := time.NewTimer(5 * time.Second)
		defer espera.Stop()
		select {
		case <-ctx.Done():
			return
		case <-espera.C:
		}
		atu.Verificar(ctx)
		t := time.NewTicker(intervalo)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				atu.Verificar(ctx)
			}
		}
	})
}
