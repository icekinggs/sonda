//go:build windows

package motor

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

// No Windows o navegador vai para um "job object" com JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: matar o job mata o
// navegador e todos os processos filhos dele (abas, GPU, rede), e, se a Sonda cair, o Windows fecha o job e
// mata tudo junto.

var (
	m3Kernel32              = syscall.NewLazyDLL("kernel32.dll")
	m3CreateJobObject       = m3Kernel32.NewProc("CreateJobObjectW")
	m3SetInformationJob     = m3Kernel32.NewProc("SetInformationJobObject")
	m3AssignProcessToJob    = m3Kernel32.NewProc("AssignProcessToJobObject")
	m3TerminateJobObject    = m3Kernel32.NewProc("TerminateJobObject")
	m3JobLimiteEstendido    = uintptr(9)     // JobObjectExtendedLimitInformation
	m3JobMatarAoFechar      = uint32(0x2000) // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	m3AcessoProcessoParaJob = uint32(0x0101) // PROCESS_SET_QUOTA | PROCESS_TERMINATE
)

// Estruturas do Windows (JOBOBJECT_EXTENDED_LIMIT_INFORMATION), com o alinhamento natural de C.
type m3LimiteBasico struct {
	TempoUsuarioProcesso int64
	TempoUsuarioJob      int64
	Flags                uint32
	MinimoMemoria        uintptr
	MaximoMemoria        uintptr
	MaxProcessos         uint32
	Afinidade            uintptr
	Prioridade           uint32
	Agendamento          uint32
}

type m3LimiteEstendido struct {
	Basico                                    m3LimiteBasico
	Io                                        [6]uint64
	MemoriaProcesso, MemoriaJob, PicoProcesso uintptr
	PicoJob                                   uintptr
}

type m3Grupo struct{ job uintptr }

func m3Preparar(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} }

// m3Agrupar põe o processo recém-aberto num job. Se o Windows não deixar, Matar ainda mata o processo principal.
func m3Agrupar(p *os.Process) *m3Grupo {
	job, _, _ := m3CreateJobObject.Call(0, 0)
	if job == 0 {
		return &m3Grupo{}
	}
	var info m3LimiteEstendido
	info.Basico.Flags = m3JobMatarAoFechar
	if r, _, _ := m3SetInformationJob.Call(job, m3JobLimiteEstendido, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info)); r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return &m3Grupo{}
	}
	h, err := syscall.OpenProcess(m3AcessoProcessoParaJob, false, uint32(p.Pid))
	if err != nil {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return &m3Grupo{}
	}
	r, _, _ := m3AssignProcessToJob.Call(job, uintptr(h))
	_ = syscall.CloseHandle(h)
	if r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(job))
		return &m3Grupo{}
	}
	return &m3Grupo{job: job}
}

// Matar mata o navegador e os filhos. Chamado uma vez só.
func (g *m3Grupo) Matar(p *os.Process) {
	if g.job != 0 {
		_, _, _ = m3TerminateJobObject.Call(g.job, 1)
		_ = syscall.CloseHandle(syscall.Handle(g.job))
		g.job = 0
	}
	_ = p.Kill()
}
