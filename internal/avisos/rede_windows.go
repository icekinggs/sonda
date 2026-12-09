package avisos

import "syscall"

// Erros de conexão do Windows (as mensagens vêm traduzidas, então compara pelo número).
var (
	errRecusada = syscall.Errno(10061) // WSAECONNREFUSED
	errResetada = syscall.Errno(10054) // WSAECONNRESET
	errTempo    = syscall.Errno(10060) // WSAETIMEDOUT
)
