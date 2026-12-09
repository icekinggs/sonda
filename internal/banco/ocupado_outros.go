//go:build !windows

package banco

import (
	"errors"
	"syscall"
)

func erroDeArquivoEmUso(err error) bool { return errors.Is(err, syscall.EBUSY) }
