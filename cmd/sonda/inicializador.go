package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/icekinggs/sonda/internal/atualizador"
	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/servidor"
)

// O mesmo executável faz dois papéis, como o iniciar.js + server.js faziam:
//   - inicializador (o que o serviço roda): sobe o servidor como processo filho e o mantém de pé;
//     código 75 = "reinicie" (restaurou backup, trocou de porta, atualizou);
//   - servidor (SONDA_PAPEL=servidor): atende as telas.
//
// O servidor que sobe é a versão ativa (dados/versao-ativa.json → dados/versoes/<número>/sonda), baixada
// pelo atualizador; sem ela, o próprio executável. Se a versão ativa cair 3 vezes seguidas logo ao subir,
// o inicializador volta sozinho para a anterior e grava atualizacao-falhou.json (a tela Atualizações avisa).
// Se o próprio executável cair 5 vezes seguidas ao subir, desiste (o serviço do sistema decide o que fazer).
const papelServidor = "servidor"

func ehServidor() bool { return os.Getenv("SONDA_PAPEL") == papelServidor }

// quedaRapida: caiu antes disto depois de subir = não conseguiu subir.
const quedaRapida = 20 * time.Second

func inicializar() {
	exe, err := os.Executable()
	if err != nil {
		sair(1, "Não consegui achar o próprio executável: %v", err)
	}
	dir := banco.PastaDados(os.Args[1:])
	parar := make(chan os.Signal, 1)
	signal.Notify(parar, os.Interrupt, syscall.SIGTERM)
	quedas := 0
	nuclei := ambienteNuclei(exe)
	for {
		alvo, ativa := escolherVersao(dir, exe)
		inicio := time.Now()
		cmd := exec.Command(executavelDoServidor(alvo, os.Args[1:]), os.Args[1:]...)
		// SONDA_DADOS: a versão baixada fica em outra pasta; sem isto ela procuraria "dados" ao lado dela.
		cmd.Env = append(append(os.Environ(), "SONDA_PAPEL="+papelServidor, "SONDA_INICIALIZADOR=1", "SONDA_DADOS="+dir), nuclei...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		// Cano até o filho: se este processo morrer, o cano fecha e o filho sai junto (não fica preso na porta).
		_, err = cmd.StdinPipe()
		if err != nil {
			sair(1, "Não consegui subir o servidor: %v", err)
		}
		if err := cmd.Start(); err != nil {
			if ativa == nil {
				sair(1, "Não consegui subir o servidor: %v", err)
			}
			fmt.Fprintf(os.Stderr, "Não consegui rodar a versão %s: %v\n", ativa.Versao, err)
			voltarVersao(dir, ativa)
			quedas = 0
			continue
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
		if time.Since(inicio) < quedaRapida {
			quedas++
		} else {
			quedas = 1
		}
		if ativa != nil && quedas >= 3 {
			voltarVersao(dir, ativa)
			quedas = 0
			continue
		}
		if quedas >= 5 {
			fmt.Fprintln(os.Stderr, "O servidor caiu várias vezes seguidas ao subir. Confira as mensagens acima.")
			os.Exit(codigo)
		}
		time.Sleep(2 * time.Second)
	}
}

// escolherVersao: a versão ativa, se ela existe na pasta de dados; senão, o próprio executável (ativa nil).
func escolherVersao(dir, exe string) (string, *atualizador.Ativa) {
	a := atualizador.LerAtiva(dir)
	if a == nil {
		return exe, nil
	}
	alvo := atualizador.CaminhoVersao(dir, a.Versao)
	if i, err := os.Stat(alvo); err != nil || i.IsDir() {
		return exe, nil
	}
	if mesmo, _ := filepath.Abs(alvo); mesmo == exe {
		return exe, nil
	}
	return alvo, a
}

// voltarVersao: a versão ativa não sobe. Grava a falha (a tela mostra o commit e quando) e volta para a
// anterior, se ela ainda estiver guardada; senão, para o próprio executável.
func voltarVersao(dir string, a *atualizador.Ativa) {
	id := a.Commit
	if id == "" {
		id = a.Versao
	}
	fmt.Fprintf(os.Stderr, "A versão %s não subiu. Voltando para a anterior.\n", a.Versao)
	b, _ := banco.JSONCompacto(map[string]string{"commit": id, "em": banco.AgoraISO()})
	banco.GravarBytes(filepath.Join(dir, atualizador.ArqFalhou), b, 0o644)
	arq := filepath.Join(dir, atualizador.ArqAtiva)
	if atualizador.NumeroValido(a.Anterior) && a.Anterior != a.Versao {
		if _, err := os.Stat(atualizador.CaminhoVersao(dir, a.Anterior)); err == nil {
			b, _ := banco.JSONCompacto(atualizador.Ativa{Versao: a.Anterior})
			if banco.GravarBytes(arq, b, 0o644) == nil {
				return
			}
		}
	}
	os.Remove(arq)
}

// vigiarPai: no papel de servidor, sai quando o inicializador some (o cano da entrada fecha).
func vigiarPai(sair func()) {
	go func() {
		io.Copy(io.Discard, os.Stdin)
		sair()
	}()
}
