package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// No Windows o firewall libera a Sonda pelo caminho do programa que abre a porta. A versão baixada pela
// atualização fica em dados\versoes\<número>\, um caminho que muda a cada versão: com
// "--servidor-em <pasta>" o inicializador copia a versão que vai subir para <pasta>\sonda-servidor.exe
// e roda dali, e a regra do firewall aponta para esse caminho fixo (o instalador dá ao serviço permissão
// de escrita só nessa pasta). Sem a opção, roda a versão direto de onde ela está (Linux).

const argServidorEm = "--servidor-em"

func nomeServidorFixo() string {
	if runtime.GOOS == "windows" {
		return "sonda-servidor.exe"
	}
	return "sonda-servidor"
}

// pastaServidorFixo: o valor de --servidor-em; "" se não veio.
func pastaServidorFixo(args []string) string {
	for i, a := range args {
		if a == argServidorEm && i+1 < len(args) {
			if p, err := filepath.Abs(args[i+1]); err == nil {
				return p
			}
			return args[i+1]
		}
	}
	return ""
}

// copiarServidor: deixa em pasta/sonda-servidor(.exe) uma cópia idêntica de alvo e devolve o caminho dela.
// Se já é igual, não mexe. Grava ao lado e troca por cima, para nunca rodar um arquivo pela metade.
func copiarServidor(alvo, pasta string) (string, error) {
	destino := filepath.Join(pasta, nomeServidorFixo())
	novo, err := os.ReadFile(alvo)
	if err != nil {
		return "", err
	}
	if atual, err := os.ReadFile(destino); err == nil && sha256.Sum256(atual) == sha256.Sum256(novo) {
		return destino, nil
	}
	if err := os.MkdirAll(pasta, 0o755); err != nil {
		return "", err
	}
	tmp := destino + ".novo"
	if err := gravarExecutavel(tmp, novo); err != nil {
		os.Remove(tmp)
		return "", err
	}
	// O servidor anterior acabou de sair: no Windows o arquivo pode ficar preso por um instante.
	for i := 0; ; i++ {
		err = os.Rename(tmp, destino)
		if err == nil || i >= 20 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return destino, nil
}

func gravarExecutavel(caminho string, b []byte) error {
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, bytes.NewReader(b)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// executavelDoServidor: o que o inicializador roda. Com --servidor-em, a cópia fixa; se a cópia falhar,
// avisa e roda a versão direto (a Sonda sobe; só o acesso pela rede pode ficar bloqueado no firewall).
func executavelDoServidor(alvo string, args []string) string {
	pasta := pastaServidorFixo(args)
	if pasta == "" {
		return alvo
	}
	p, err := copiarServidor(alvo, pasta)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Não consegui copiar o servidor para %s (%v). Subindo direto de %s.\n", pasta, err, alvo)
		return alvo
	}
	return p
}

// ambienteNuclei: o servidor pode rodar de outra pasta (versão baixada ou cópia fixa) e não acharia o Nuclei
// que o instalador pôs em bin\ ao lado do executável instalado. Passa o caminho pela variável de ambiente.
func ambienteNuclei(exe string) []string {
	rn := regras.Rede().Nuclei
	if rn.Variavel == "" || os.Getenv(rn.Variavel) != "" {
		return nil
	}
	nome := rn.Executavel
	if runtime.GOOS == "windows" {
		nome += ".exe"
	}
	p := filepath.Join(filepath.Dir(exe), rn.Pasta, nome)
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		return nil
	}
	return []string{rn.Variavel + "=" + p}
}
