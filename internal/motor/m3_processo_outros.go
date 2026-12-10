//go:build unix && !linux

package motor

import (
	"os"
	"os/exec"
	"syscall"
)

// Outros Unix (macOS, BSD): grupo de processos próprio; matar o grupo mata os filhos.

type m3Grupo struct{ pid int }

func m3Preparar(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

func m3Agrupar(p *os.Process) *m3Grupo { return &m3Grupo{pid: p.Pid} }

// Matar mata o grupo inteiro. Chamado uma vez só.
func (g *m3Grupo) Matar(p *os.Process) {
	if g.pid > 0 {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
	_ = p.Kill()
}
