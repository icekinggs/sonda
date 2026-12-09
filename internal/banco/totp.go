package banco

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Verificação em duas etapas: código de 6 dígitos de um app autenticador (TOTP, RFC 6238).

const b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// Base32 sem "=" no fim, como a versão anterior.
func Base32(buf []byte) string {
	var out strings.Builder
	bits, valor := 0, 0
	for _, b := range buf {
		valor = (valor << 8) | int(b)
		bits += 8
		for bits >= 5 {
			out.WriteByte(b32[(valor>>(bits-5))&31])
			bits -= 5
		}
		valor &= (1 << bits) - 1
	}
	if bits > 0 {
		out.WriteByte(b32[(valor<<(5-bits))&31])
	}
	return out.String()
}

var limpaB32 = regexp.MustCompile(`[\s=-]`)

func deBase32(txt string) ([]byte, error) {
	var out []byte
	bits, valor := 0, 0
	for _, ch := range strings.ToUpper(limpaB32.ReplaceAllString(txt, "")) {
		i := strings.IndexRune(b32, ch)
		if i < 0 {
			return nil, errors.New("segredo inválido")
		}
		valor = (valor << 5) | i
		bits += 5
		if bits >= 8 {
			out = append(out, byte(valor>>(bits-8)))
			bits -= 8
		}
		valor &= (1 << bits) - 1
	}
	return out, nil
}

func NovoSegredo() string {
	b := make([]byte, 20)
	rand.Read(b)
	return Base32(b)
}

const passoTOTP = 30

func CodigoEm(segredo string, passo int64) string {
	k, err := deBase32(segredo)
	if err != nil {
		return ""
	}
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], uint64(passo))
	m := hmac.New(sha1.New, k)
	m.Write(c[:])
	h := m.Sum(nil)
	o := h[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1000000)
}

func CodigoAgora(segredo string, agora time.Time) string {
	return CodigoEm(segredo, agora.Unix()/passoTOTP)
}

var seisDigitos = regexp.MustCompile(`^\d{6}$`)

// ConferirCodigo aceita o código de agora e o de 30 s antes ou depois. Devolve o passo usado (0 = não vale);
// código de passo já usado não vale de novo.
func ConferirCodigo(segredo, codigo string, ultimoPasso int64, agora time.Time) int64 {
	dado := strings.Join(strings.Fields(codigo), "")
	if !seisDigitos.MatchString(dado) {
		return 0
	}
	p0 := agora.UnixMilli() / (passoTOTP * 1000)
	for _, p := range []int64{p0, p0 - 1, p0 + 1} {
		if p <= ultimoPasso {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(dado), []byte(CodigoEm(segredo, p))) == 1 {
			return p
		}
	}
	return 0
}

// Códigos de recuperação: cada um vale uma vez; guardamos só o hash.
func limparRecuperacao(c string) string {
	c = strings.NewReplacer("0", "O", "1", "I", "8", "B").Replace(strings.ToUpper(c))
	var b strings.Builder
	for _, r := range c {
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func HashRecuperacao(c string) string {
	h := sha256.Sum256([]byte("sonda-recuperacao:" + limparRecuperacao(c)))
	return hex.EncodeToString(h[:])
}

func NovosCodigosRecuperacao(n int) (codigos, hashes []string) {
	for i := 0; i < n; i++ {
		b := make([]byte, 5)
		rand.Read(b)
		s := Base32(b)
		c := s[:4] + "-" + s[4:]
		codigos = append(codigos, c)
		hashes = append(hashes, HashRecuperacao(c))
	}
	return
}

// UsarRecuperacao devolve a lista sem o código usado; ok=false se não bate com nenhum.
func UsarRecuperacao(hashes []string, codigo string) ([]string, bool) {
	if len(limparRecuperacao(codigo)) != 8 {
		return nil, false
	}
	h := HashRecuperacao(codigo)
	for i, x := range hashes {
		if subtle.ConstantTimeCompare([]byte(x), []byte(h)) == 1 {
			resto := append(append([]string{}, hashes[:i]...), hashes[i+1:]...)
			return resto, true
		}
	}
	return nil, false
}

// encodeURIComponent do JavaScript.
func codificarURI(s string) string {
	return strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*", "%7E", "~").Replace(url.QueryEscape(s))
}

func EnderecoApp(segredo, conta, emissor string) string {
	if emissor == "" {
		emissor = "Sonda"
	}
	e := codificarURI(emissor)
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30", e, codificarURI(conta), segredo, e)
}
