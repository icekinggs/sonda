//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// Pede para o filho desligar com calma (marca varreduras como interrompidas e grava as sessões).
func pararFilho(cmd *exec.Cmd) { cmd.Process.Signal(os.Interrupt) }
