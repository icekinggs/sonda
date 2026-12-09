package banco

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// Backup: "SONDABK1" + sal (16) + iv (12) + etiqueta (16) + AES-256-GCM(gzip(conteúdo)), com "SONDABK1" como dado
// autenticado. A chave sai da senha com scrypt (N=2^15, r=8, p=1). Conteúdo: 4 bytes com o tamanho do cabeçalho JSON,
// o cabeçalho e, para cada arquivo, 2 bytes + nome e 4 bytes + dados. Mesmo formato da versão anterior.

// Vai: usuários, sistemas, preferências, tratamentos, varreduras, auditoria, a chave das senhas, endereço e certificado próprio.
// Não vai: config.json (é desta máquina), versões baixadas e os próprios backups.
var RaizBackup = []string{"usuarios.json", "sistemas.json", "preferencias.json", "tratamentos.json", "auditoria-selo.json", "auditoria.jsonl", "chave.bin", "dominio.json"}

var (
	reVarredura    = regexp.MustCompile(`^varreduras/[0-9a-f-]{36}\.json$`)
	reTLS          = regexp.MustCompile(`(?i)^tls-sonda/[a-z0-9_-][a-z0-9._-]{0,59}$`)
	NomeBackup     = regexp.MustCompile(`^sonda-\d{4}-\d{2}-\d{2}-\d{4}\.sonda-backup$`)
	magica         = []byte("SONDABK1")
	SenhaBackupMin = 12
)

func nomeDeBackupOk(n string) bool {
	for _, r := range RaizBackup {
		if n == r {
			return true
		}
	}
	return reVarredura.MatchString(n) || reTLS.MatchString(n) && !strings.HasSuffix(n, ".tmp")
}

func chaveBackup(senha string, sal []byte) []byte {
	k, err := scrypt.Key([]byte(norm.NFC.String(senha)), sal, 1<<15, 8, 1, 32)
	if err != nil {
		panic(err)
	}
	return k
}

type ArquivoBackup struct {
	Nome  string
	Dados []byte
}

func arquivosDoBackup(dir string) ([]ArquivoBackup, error) {
	var lista []ArquivoBackup
	ler := func(rel, arq string) error {
		b, err := os.ReadFile(arq)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		lista = append(lista, ArquivoBackup{rel, b})
		return nil
	}
	for _, n := range RaizBackup {
		if err := ler(n, filepath.Join(dir, n)); err != nil {
			return nil, err
		}
	}
	for _, pasta := range []string{"varreduras", "tls-sonda"} {
		ents, err := os.ReadDir(filepath.Join(dir, pasta))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		nomes := make([]string, 0, len(ents))
		for _, e := range ents {
			nomes = append(nomes, e.Name())
		}
		sort.Strings(nomes)
		for _, n := range nomes {
			if rel := pasta + "/" + n; nomeDeBackupOk(rel) {
				if err := ler(rel, filepath.Join(dir, pasta, n)); err != nil {
					return nil, err
				}
			}
		}
	}
	return lista, nil
}

// GerarBackup junta os arquivos e cifra com a senha. extra entra no cabeçalho (ex.: quem gerou).
func GerarBackup(dir, senha, empresa string, extra map[string]any) ([]byte, error) {
	if len([]rune(senha)) < SenhaBackupMin {
		return nil, fmt.Errorf("A senha do backup precisa ter pelo menos %d caracteres.", SenhaBackupMin)
	}
	arquivos, err := arquivosDoBackup(dir)
	if err != nil {
		return nil, err
	}
	cabMap := map[string]any{"formato": 1, "criadoEm": AgoraISO(), "empresa": empresa, "arquivos": len(arquivos)}
	for k, v := range extra {
		cabMap[k] = v
	}
	cab, _ := JSONCompacto(cabMap)
	var cru bytes.Buffer
	binary.Write(&cru, binary.BigEndian, uint32(len(cab)))
	cru.Write(cab)
	for _, a := range arquivos {
		binary.Write(&cru, binary.BigEndian, uint16(len(a.Nome)))
		cru.WriteString(a.Nome)
		binary.Write(&cru, binary.BigEndian, uint32(len(a.Dados)))
		cru.Write(a.Dados)
	}
	var zip bytes.Buffer
	zw := gzip.NewWriter(&zip)
	zw.Write(cru.Bytes())
	zw.Close()
	sal, iv := make([]byte, 16), make([]byte, 12)
	rand.Read(sal)
	rand.Read(iv)
	bl, _ := aes.NewCipher(chaveBackup(senha, sal))
	g, _ := cipher.NewGCM(bl)
	sel := g.Seal(nil, iv, zip.Bytes(), magica)
	corpo, tag := sel[:len(sel)-16], sel[len(sel)-16:]
	out := make([]byte, 0, 52+len(corpo))
	out = append(out, magica...)
	out = append(out, sal...)
	out = append(out, iv...)
	out = append(out, tag...)
	return append(out, corpo...), nil
}

type BackupAberto struct {
	Cab        map[string]any
	Arquivos   []ArquivoBackup
	Usuarios   int
	Varreduras int
}

const maxBackupAberto = 2 << 30

// AbrirBackup abre e confere o backup inteiro antes de mexer em qualquer coisa.
func AbrirBackup(buf []byte, senha string) (*BackupAberto, error) {
	if len(buf) < 53 || !bytes.Equal(buf[:8], magica) {
		return nil, errors.New("Este arquivo não é um backup da Sonda.")
	}
	bl, _ := aes.NewCipher(chaveBackup(senha, buf[8:24]))
	g, _ := cipher.NewGCM(bl)
	zip, err := g.Open(nil, buf[24:36], append(append([]byte{}, buf[52:]...), buf[36:52]...), magica)
	if err != nil {
		return nil, errors.New("Senha do backup incorreta, ou o arquivo está danificado.")
	}
	zr, err := gzip.NewReader(bytes.NewReader(zip))
	if err != nil {
		return nil, errors.New("O backup está danificado.")
	}
	dados, err := io.ReadAll(io.LimitReader(zr, maxBackupAberto+1))
	if err != nil || len(dados) > maxBackupAberto {
		return nil, errors.New("O backup está danificado.")
	}
	p := 0
	incompleto := errors.New("O backup está incompleto.")
	ler := func(n int) ([]byte, error) {
		if n < 0 || p+n > len(dados) {
			return nil, incompleto
		}
		r := dados[p : p+n]
		p += n
		return r, nil
	}
	t, err := ler(4)
	if err != nil {
		return nil, err
	}
	cb, err := ler(int(binary.BigEndian.Uint32(t)))
	if err != nil {
		return nil, err
	}
	var cab map[string]any
	if json.Unmarshal(cb, &cab) != nil {
		return nil, errors.New("O backup está danificado.")
	}
	if f, _ := cab["formato"].(float64); f != 1 {
		return nil, errors.New("Este backup é de uma versão mais nova da Sonda. Atualize esta instalação antes de restaurar.")
	}
	ab := &BackupAberto{Cab: cab}
	vistos := map[string]bool{}
	for p < len(dados) {
		t, err := ler(2)
		if err != nil {
			return nil, err
		}
		nb, err := ler(int(binary.BigEndian.Uint16(t)))
		if err != nil {
			return nil, err
		}
		if t, err = ler(4); err != nil {
			return nil, err
		}
		d, err := ler(int(binary.BigEndian.Uint32(t)))
		if err != nil {
			return nil, err
		}
		n := string(nb)
		if !nomeDeBackupOk(n) || vistos[n] {
			return nil, errors.New("O backup tem um arquivo que não devia estar lá. Ele não foi restaurado.")
		}
		vistos[n] = true
		ab.Arquivos = append(ab.Arquivos, ArquivoBackup{n, d})
	}
	pegar := func(n string) []byte {
		for _, a := range ab.Arquivos {
			if a.Nome == n {
				return a.Dados
			}
		}
		return nil
	}
	var us []struct {
		Papel string `json:"papel"`
		Ativo bool   `json:"ativo"`
	}
	temAdmin := false
	if json.Unmarshal(pegar("usuarios.json"), &us) == nil {
		for _, u := range us {
			temAdmin = temAdmin || u.Papel == "admin" && u.Ativo
		}
	}
	if !temAdmin {
		return nil, errors.New("O backup não tem nenhum administrador ativo: depois de restaurar, ninguém conseguiria entrar.")
	}
	if len(pegar("chave.bin")) != 32 {
		return nil, errors.New("O backup não tem a chave das senhas: não dá para restaurar.")
	}
	for _, a := range ab.Arquivos {
		if strings.HasSuffix(a.Nome, ".json") && !json.Valid(a.Dados) {
			return nil, fmt.Errorf("O backup está danificado (%s).", a.Nome)
		}
		if strings.HasPrefix(a.Nome, "varreduras/") {
			ab.Varreduras++
		}
	}
	ab.Usuarios = len(us)
	return ab, nil
}

// PrepararRestauracao deixa os arquivos na pasta "restaurar". A troca acontece quando a Sonda reinicia.
func PrepararRestauracao(dir string, ab *BackupAberto, info map[string]any) error {
	pasta := filepath.Join(dir, "restaurar")
	if err := os.RemoveAll(pasta); err != nil {
		return err
	}
	for _, a := range ab.Arquivos {
		destino := filepath.Join(append([]string{pasta}, strings.Split(a.Nome, "/")...)...)
		if err := os.MkdirAll(filepath.Dir(destino), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(destino, a.Dados, 0o600); err != nil {
			return err
		}
	}
	if info == nil {
		info = map[string]any{}
	}
	info["preparadoEm"] = AgoraISO()
	b, _ := JSONCompacto(info)
	return os.WriteFile(filepath.Join(pasta, "pronto.json"), b, 0o644)
}

// AplicarRestauracao roda antes de ler qualquer dado. Os dados de agora vão para antes-da-restauracao/<data>.
func AplicarRestauracao(dir string) error {
	pasta := filepath.Join(dir, "restaurar")
	if !existe(pasta) {
		return nil
	}
	pronto := filepath.Join(pasta, "pronto.json")
	b, err := os.ReadFile(pronto)
	if err != nil { // ficou pela metade
		return os.RemoveAll(pasta)
	}
	var info map[string]any
	if err := json.Unmarshal(b, &info); err != nil {
		return err
	}
	guardar := filepath.Join(dir, "antes-da-restauracao", strings.NewReplacer(":", "-", ".", "-").Replace(AgoraISO()))
	if err := os.MkdirAll(guardar, 0o700); err != nil {
		return err
	}
	for _, n := range append(append([]string{}, RaizBackup...), "varreduras", "tls-sonda", "codigo-instalacao.txt") {
		if existe(filepath.Join(dir, n)) {
			if err := TrocarArquivo(filepath.Join(dir, n), filepath.Join(guardar, n)); err != nil {
				return err
			}
		}
	}
	os.Remove(pronto)
	ents, err := os.ReadDir(pasta)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := TrocarArquivo(filepath.Join(pasta, e.Name()), filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	os.RemoveAll(pasta)
	info["aplicadoEm"] = AgoraISO()
	info["anteriores"] = guardar
	r, _ := JSONCompacto(info)
	return os.WriteFile(filepath.Join(dir, "restaurado.json"), r, 0o644)
}

type BackupGuardado struct {
	Nome    string
	Tamanho int64
	Em      time.Time
}

// BackupsGuardados: os automáticos, do mais novo para o mais antigo.
func BackupsGuardados(dir string) []BackupGuardado {
	pasta := filepath.Join(dir, "backups")
	ents, _ := os.ReadDir(pasta)
	var out []BackupGuardado
	for _, e := range ents {
		if !NomeBackup.MatchString(e.Name()) {
			continue
		}
		if i, err := e.Info(); err == nil {
			out = append(out, BackupGuardado{e.Name(), i.Size(), i.ModTime()})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Nome > out[b].Nome })
	return out
}

// GuardarBackup grava em backups/ com o nome pela data local e apaga os que passaram de "manter".
func GuardarBackup(dir string, buf []byte, agora time.Time, manter int) (string, error) {
	pasta := filepath.Join(dir, "backups")
	if err := os.MkdirAll(pasta, 0o700); err != nil {
		return "", err
	}
	nome := "sonda-" + agora.Format("2006-01-02-1504") + ".sonda-backup"
	if err := GravarBytes(filepath.Join(pasta, nome), buf, 0o600); err != nil {
		return "", err
	}
	for i, v := range BackupsGuardados(dir) {
		if i >= manter {
			os.Remove(filepath.Join(pasta, v.Nome))
		}
	}
	return nome, nil
}
