package servidor

import (
	"context"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/motor"
)

// Preenche o gancho da descoberta de nomes com o motor (o descobrirNomes do scanner.js).
func init() {
	ganchoDescobrirNomes = func(ctx context.Context, dominio string) ([]banco.NomeDescoberto, error) {
		l, err := motor.DescobrirNomes(ctx, dominio, nil)
		if err != nil {
			return nil, err
		}
		out := make([]banco.NomeDescoberto, len(l))
		for i, x := range l {
			out[i] = banco.NomeDescoberto{Nome: x.Nome, Primeiro: x.Primeiro, Ultimo: x.Ultimo, IP: x.IP, Atencao: x.Atencao}
			if x.Tomada != nil {
				out[i].Tomada = &banco.Tomada{Alvo: x.Tomada.Alvo, Provedor: x.Tomada.Provedor, Sev: x.Tomada.Sev, Motivo: x.Tomada.Motivo}
			}
		}
		return out, nil
	}
}
