package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/icekinggs/sonda/internal/servidor"
)

// O mesmo executável faz dois papéis, como o iniciar.js + server.js faziam:
//   - inicializador (o que o serviço roda): sobe o servidor como processo filho e o mantém de pé;
//     código 75 = "reinicie" (restaurou backup, trocou de porta, atualizou);
//   - servidor (SONDA_PAPEL=servidor): atende as telas.
//
// Se o filho cair logo ao subir, tenta de novo com uma pausa para não ficar girando.
const papelServidor = "servidor"

func ehServidor() bool { return os.Getenv("SONDA_PAPEL") == papelServidor }

func inicializar() {
	exe, err := os.Executable()
	if err != nil {
		sair(1, "Não consegui achar o próprio executável: %v", err)
	}
	parar := make(chan os.Signal, 1)
	signal.Notify(parar, os.Interrupt, syscall.SIGTERM)
	quedas := 0
	for {
		inicio := time.Now()
		cmd := exec.Command(exe, os.Args[1:]...)
		cmd.Env = append(os.Environ(), "SONDA_PAPEL="+papelServidor)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		// Cano até o filho: se este processo morrer, o cano fecha e o filho sai junto (não fica preso na porta).
		_, err = cmd.StdinPipe()
		if err != nil {
			sair(1, "Não consegui subir o servidor: %v", err)
		}
		if err := cmd.Start(); err != nil {
			sair(1, "Não consegui subir o servidor: %v", err)
		}
		fim := make(chan error, 1)
		go func() { fim <- cmd.Wait() }()
		var err error
		select {
		case <-parar:
			pararFilho(cmd)
			<-fim
			os.Exit(0)
		case err = <-fim:
		}
		codigo := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			codigo = ee.ExitCode()
		} else if err != nil {
			codigo = 1
		}
		switch {
		case codigo == servidor.Reiniciar:
			quedas = 0
			continue
		case codigo == 0:
			os.Exit(0)
		}
		if time.Since(inicio) < 20*time.Second {
			quedas++
		} else {
			quedas = 1
		}
		if quedas >= 5 {
			fmt.Fprintln(os.Stderr, "O servidor caiu várias vezes seguidas ao subir. Confira as mensagens acima.")
			os.Exit(codigo)
		}
		time.Sleep(2 * time.Second)
	}
}

// vigiarPai: no papel de servidor, sai quando o inicializador some (o cano da entrada fecha).
func vigiarPai(sair func()) {
	go func() {
		io.Copy(io.Discard, os.Stdin)
		sair()
	}()
}
