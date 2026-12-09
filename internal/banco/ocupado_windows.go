package banco

import (
	"errors"
	"syscall"
)

// ERROR_SHARING_VIOLATION (32) e ERROR_LOCK_VIOLATION (33): outro programa está com o arquivo aberto.
func erroDeArquivoEmUso(err error) bool {
	var e syscall.Errno
	return errors.As(err, &e) && (e == 32 || e == 33 || e == syscall.ERROR_ACCESS_DENIED)
}
