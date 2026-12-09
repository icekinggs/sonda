//go:build !windows

package avisos

import "syscall"

var (
	errRecusada = syscall.ECONNREFUSED
	errResetada = syscall.ECONNRESET
	errTempo    = syscall.ETIMEDOUT
)
