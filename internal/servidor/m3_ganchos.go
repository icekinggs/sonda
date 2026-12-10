package servidor

import "github.com/icekinggs/sonda/internal/motor"

// Gancho da parte do navegador do motor (M3): o Edge ou Chrome deste servidor, para a tela de sistemas.
func init() { ganchoAcharNavegador = motor.AcharNavegador }
