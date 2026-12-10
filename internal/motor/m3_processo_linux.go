//go:build linux

package motor

import (
	"os"
	"os/exec"
	"syscall"
)

// No Linux o navegador abre num grupo de processos próprio (matar o grupo mata os filhos) e recebe SIGKILL
// se a Sonda morrer (Pdeathsig).

type m3Grupo struct{ pid int }

func m3Preparar(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

func m3Agrupar(p *os.Process) *m3Grupo { return &m3Grupo{pid: p.Pid} }

// Matar mata o grupo inteiro. Chamado uma vez só.
func (g *m3Grupo) Matar(p *os.Process) {
	if g.pid > 0 {
		_ = syscall.Kill(-g.pid, syscall.SIGKILL)
	}
	_ = p.Kill()
}
