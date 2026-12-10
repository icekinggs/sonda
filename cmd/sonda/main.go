// Sonda: sistema web de varredura de segurança de aplicações. Um executável só, igual no Windows e no Linux.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/pkcs12"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/servidor"
)

func main() {
	antesDeTudo() // --versao
	if !ehServidor() {
		inicializar()
		return
	}
	dir := banco.PastaDados(os.Args[1:])
	d, err := banco.Abrir(dir)
	if err != nil {
		sair(1, "Não consegui abrir os dados em %s: %v", dir, err)
	}
	s, err := servidor.Novo(d)
	if err != nil {
		sair(1, "Não consegui preparar o servidor: %v", err)
	}
	ligarAtualizador(d)
	codigo := make(chan int, 1)
	s.Sair = func(c int) { codigo <- c }
	vigiarPai(func() { codigo <- 0 })

	// HTTPS: o certificado próprio do domínio (tela Endereço e HTTPS) tem prioridade sobre o do config.json
	// e é trocado sem reiniciar; com só um dos dois, sobe em HTTPS do mesmo jeito.
	var doConfig *tls.Certificate
	if h := d.Config.HTTPS; h != nil {
		cert, err := certificado(dir, h)
		if err != nil {
			sair(1, "Não consegui ler o certificado HTTPS (%v). Confira o campo \"https\" em %s.", err, filepath.Join(dir, "config.json"))
		}
		doConfig = &cert
	}
	tlsCfg := s.PrepararHTTPS(doConfig)
	srv := &http.Server{
		Addr:              net.JoinHostPort(d.Config.Host, strconv.Itoa(d.Config.Porta)),
		Handler:           s,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 20 * time.Second,
		ReadTimeout:       30 * time.Minute, // a restauração de backup pode mandar centenas de MB
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		voltarPorta(d, err)
	}
	if d.Config.PortaAnterior != 0 { // subiu: a troca de porta está confirmada
		d.Mu.Lock()
		d.Config.PortaAnterior = 0
		d.Mu.Unlock()
		d.SalvarConfig()
	}
	ln = servidor.FiltroCloudflare(ln, d)
	go func() {
		var err error
		if tlsCfg != nil {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, err)
			codigo <- 1
		}
	}()
	esquema, host := "http", d.Config.Host
	if tlsCfg != nil {
		esquema = "https"
	}
	if host == "0.0.0.0" {
		host = "IP-DO-SERVIDOR"
	}
	fmt.Printf("Sonda rodando em %s://%s:%d\n", esquema, host, d.Config.Porta)
	aviso := ""
	if tlsCfg == nil {
		aviso = "  (sem HTTPS: configure \"https\" no config.json para uso em rede)"
	}
	fmt.Printf("Dados em %s%s\n", dir, aviso)
	if t := s.TokenInstalacao(); t != "" {
		fmt.Printf("\nPRIMEIRO ACESSO: abra o endereço acima e use o código de instalação: %s\n(também salvo em %s)\n\n", t, filepath.Join(dir, "codigo-instalacao.txt"))
	}
	ctx, parar := context.WithCancel(context.Background())
	s.Rotinas(ctx)

	sinais := make(chan os.Signal, 1)
	signal.Notify(sinais, os.Interrupt, syscall.SIGTERM)
	c := 0
	select {
	case <-sinais:
	case c = <-codigo:
	}
	parar()
	s.Desligar() // varredura que estava rodando fica como interrompida; sessões gravadas
	fim, cancela := context.WithTimeout(context.Background(), 5*time.Second)
	srv.Shutdown(fim)
	cancela()
	os.Exit(c)
}

// certificado: cert+key em PEM, ou .pfx com senha (caminhos relativos à pasta de dados).
func certificado(dir string, h *banco.HTTPSConfig) (tls.Certificate, error) {
	caminho := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	if h.Pfx != "" {
		b, err := os.ReadFile(caminho(h.Pfx))
		if err != nil {
			return tls.Certificate{}, err
		}
		blocos, err := pkcs12.ToPEM(b, h.Senha)
		if err != nil {
			return tls.Certificate{}, err
		}
		var pem []byte
		for _, x := range blocos {
			pem = append(pem, encodePEM(x.Type, x.Bytes)...)
		}
		return tls.X509KeyPair(pem, pem)
	}
	return tls.LoadX509KeyPair(caminho(h.Cert), caminho(h.Key))
}

func sair(codigo int, formato string, args ...any) {
	fmt.Fprintf(os.Stderr, formato+"\n", args...)
	os.Exit(codigo)
}

// voltarPorta: porta nova que não abre (ocupada ou sem permissão) volta sozinha para a anterior,
// para ninguém ficar sem acesso. A tela de endereço mostra o que houve (porta-falhou.json).
func voltarPorta(d *banco.Dados, err error) {
	codigo := ""
	switch {
	case portaOcupada(err):
		codigo = "EADDRINUSE"
	case portaSemPermissao(err):
		codigo = "EACCES"
	}
	if codigo == "" || d.Config.PortaAnterior == 0 {
		sair(1, "Não consegui abrir a porta %d: %v", d.Config.Porta, err)
	}
	fmt.Fprintf(os.Stderr, "Não consegui abrir a porta %d (%s). Voltando para a %d.\n", d.Config.Porta, codigo, d.Config.PortaAnterior)
	b, _ := banco.JSONCompacto(map[string]any{"porta": d.Config.Porta, "erro": codigo, "em": banco.AgoraISO()})
	banco.GravarBytes(filepath.Join(d.Dir, "porta-falhou.json"), b, 0o600)
	d.Mu.Lock()
	d.Config.Porta, d.Config.PortaAnterior = d.Config.PortaAnterior, 0
	d.Mu.Unlock()
	d.SalvarConfig()
	os.Exit(servidor.Reiniciar)
}

func portaOcupada(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE) || codigoWindows(err, 10048)
}

func portaSemPermissao(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, os.ErrPermission) || codigoWindows(err, 10013)
}

// codigoWindows: erros de socket do Windows (WSAEADDRINUSE = 10048, WSAEACCES = 10013).
func codigoWindows(err error, n uintptr) bool {
	var e syscall.Errno
	return errors.As(err, &e) && uintptr(e) == n
}
