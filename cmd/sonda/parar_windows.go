package main

import "os/exec"

// No Windows não há SIGINT entre processos: o filho é encerrado direto
// (as varreduras em andamento ficam como "interrompida" na próxima subida, pelo banco.Abrir).
func pararFilho(cmd *exec.Cmd) { cmd.Process.Kill() }
