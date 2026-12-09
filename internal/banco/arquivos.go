// Package banco guarda os dados da Sonda em arquivos JSON, no mesmo formato da versão em JavaScript:
// quem migrar continua com os mesmos usuários, senhas, sistemas, varreduras e auditoria.
package banco

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Pasta de dados: --dados na linha de comando, SONDA_DADOS ou "dados" ao lado do executável.
func PastaDados(args []string) string {
	for i, a := range args {
		if a == "--dados" && i+1 < len(args) {
			return abs(args[i+1])
		}
	}
	if d := os.Getenv("SONDA_DADOS"); d != "" {
		return abs(d)
	}
	exe, err := os.Executable()
	if err != nil {
		return abs("dados")
	}
	return filepath.Join(filepath.Dir(exe), "dados")
}

func abs(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// TrocarArquivo renomeia por cima do destino. No Windows falha se outro programa, como o antivírus,
// está lendo o arquivo naquele instante: tenta de novo por até 2 segundos.
func TrocarArquivo(de, para string) error {
	var err error
	for i := 0; i <= 20; i++ {
		if err = os.Rename(de, para); err == nil || !ocupado(err) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

func ocupado(err error) bool {
	return errors.Is(err, fs.ErrPermission) || erroDeArquivoEmUso(err)
}

// Uma trava por arquivo evita duas gravações ao mesmo tempo no mesmo .tmp.
var travas sync.Map

func travaDe(arquivo string) *sync.Mutex {
	t, _ := travas.LoadOrStore(arquivo, &sync.Mutex{})
	return t.(*sync.Mutex)
}

// GravarBytes grava num temporário e renomeia: se a máquina cair no meio, o arquivo antigo continua inteiro.
func GravarBytes(arquivo string, dados []byte, modo os.FileMode) error {
	t := travaDe(arquivo)
	t.Lock()
	defer t.Unlock()
	if err := os.WriteFile(arquivo+".tmp", dados, modo); err != nil {
		return err
	}
	return TrocarArquivo(arquivo+".tmp", arquivo)
}

// GravarJSON grava com recuo de um espaço, como o JSON.stringify(valor, null, 1) da versão anterior.
func GravarJSON(arquivo string, valor any) error {
	b, err := JSONRecuado(valor)
	if err != nil {
		return err
	}
	return GravarBytes(arquivo, b, 0o644)
}

// JSONRecuado: sem escapar <, > e & (o JavaScript não escapa) e sem a quebra de linha final.
func JSONRecuado(valor any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(valor); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// JSONCompacto: como JSON.stringify(valor).
func JSONCompacto(valor any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(valor); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// LerJSON lê o arquivo para dentro de destino. Arquivo que não existe não é erro: destino fica como estava.
func LerJSON(arquivo string, destino any) error {
	b, err := os.ReadFile(arquivo)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, destino)
}

func existe(p string) bool { _, err := os.Stat(p); return err == nil }

// NovoID: UUID versão 4 (aleatório), como o randomUUID do Node.
func NovoID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
