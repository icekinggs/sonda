package banco

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/scrypt"
)

// Chave das senhas guardadas (senhas de login dos sistemas, tokens): AES-256-GCM com a chave em chave.bin,
// separada dos dados. Uma cópia de sistemas.json sozinha não entrega as senhas.
type Cofre struct{ chave []byte }

// AbrirCofre lê chave.bin; se não existir, cria uma chave nova.
func AbrirCofre(dir string) (*Cofre, error) {
	arq := filepath.Join(dir, "chave.bin")
	k, err := os.ReadFile(arq)
	if err == nil {
		if len(k) != 32 {
			return nil, errors.New("chave.bin danificada (tamanho errado)")
		}
		return &Cofre{k}, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	k = make([]byte, 32)
	rand.Read(k)
	if err := os.WriteFile(arq, k, 0o600); err != nil {
		return nil, err
	}
	return &Cofre{k}, nil
}

func (c *Cofre) Chave() []byte { return c.chave }

// Cifrar devolve "iv.etiqueta.dados" em base64, o mesmo formato da versão anterior.
func (c *Cofre) Cifrar(texto string) string {
	g := gcm(c.chave)
	iv := make([]byte, 12)
	rand.Read(iv)
	sel := g.Seal(nil, iv, []byte(texto), nil)
	dados, tag := sel[:len(sel)-16], sel[len(sel)-16:]
	b := base64.StdEncoding
	return b.EncodeToString(iv) + "." + b.EncodeToString(tag) + "." + b.EncodeToString(dados)
}

func (c *Cofre) Decifrar(s string) (string, error) {
	p := strings.Split(s, ".")
	if len(p) != 3 {
		return "", errors.New("texto cifrado inválido")
	}
	var partes [3][]byte
	for i, x := range p {
		b, err := base64.StdEncoding.DecodeString(x)
		if err != nil {
			return "", errors.New("texto cifrado inválido")
		}
		partes[i] = b
	}
	if len(partes[0]) != 12 || len(partes[1]) != 16 {
		return "", errors.New("texto cifrado inválido")
	}
	claro, err := gcm(c.chave).Open(nil, partes[0], append(partes[2], partes[1]...), nil)
	if err != nil {
		return "", errors.New("não foi possível decifrar (chave diferente ou dado alterado)")
	}
	return string(claro), nil
}

func gcm(chave []byte) cipher.AEAD {
	b, err := aes.NewCipher(chave)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

// Senhas de quem entra na Sonda: scrypt (N=16384, r=8, p=1, 64 bytes), o padrão do Node.
// O sal é o texto hexadecimal, usado como está (é assim que a versão anterior gravou).
type Senha struct {
	Sal  string `json:"sal"`
	Hash string `json:"hash"`
}

func scryptSenha(senha, sal string) []byte {
	h, err := scrypt.Key([]byte(senha), []byte(sal), 16384, 8, 1, 64)
	if err != nil {
		panic(err)
	}
	return h
}

func HashSenha(senha string) Senha {
	s := make([]byte, 16)
	rand.Read(s)
	sal := hex.EncodeToString(s)
	return Senha{Sal: sal, Hash: hex.EncodeToString(scryptSenha(senha, sal))}
}

// ConfereSenha calcula mesmo sem usuário (sal vazio): o tempo de resposta não revela se o login existe.
func ConfereSenha(senha, sal, hash string) bool {
	existe := sal != "" && hash != ""
	if !existe {
		sal = strings.Repeat("x", 32)
	}
	h := scryptSenha(senha, sal)
	esperado, err := hex.DecodeString(hash)
	return existe && err == nil && subtle.ConstantTimeCompare(h, esperado) == 1
}
