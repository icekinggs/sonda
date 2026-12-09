package servidor

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Formulário recebido: campos de texto e, só na restauração de backup, arquivos.
type Form struct {
	Campos   url.Values
	Arquivos map[string][]byte
}

func (f *Form) Get(k string) string {
	if f == nil {
		return ""
	}
	return f.Campos.Get(k)
}

func (f *Form) Has(k string) bool {
	if f == nil {
		return false
	}
	_, ok := f.Campos[k]
	return ok
}

var errGrande = errors.New("grande")

const maxForm = 65536

// lerForm: urlencoded até 64 KB; multipart (com arquivo) até maxArquivo.
func lerForm(req *http.Request, maxArquivo int64) (*Form, error) {
	tipo, params, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if tipo == "multipart/form-data" {
		limite := int64(maxForm)
		if maxArquivo > 0 {
			limite = maxArquivo
		}
		return lerMultipart(req.Body, params["boundary"], limite)
	}
	b, err := io.ReadAll(io.LimitReader(req.Body, maxForm+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxForm {
		return nil, errGrande
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, err
	}
	return &Form{Campos: v, Arquivos: map[string][]byte{}}, nil
}

var (
	reNomeParte    = regexp.MustCompile(`(?i)\bname="([^"]{1,40})"`)
	reArquivoParte = regexp.MustCompile(`(?i)\bfilename="`)
)

// lerMultipart lê o corpo inteiro (até max) e separa as partes. Campo de texto passa de 64 KB: recusa.
func lerMultipart(corpo io.Reader, boundary string, max int64) (*Form, error) {
	if boundary == "" || len(boundary) > 70 {
		return nil, errors.New("sem boundary")
	}
	b, err := io.ReadAll(io.LimitReader(corpo, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errGrande
	}
	f := &Form{Campos: url.Values{}, Arquivos: map[string][]byte{}}
	sep := []byte("\r\n--" + boundary)
	i := bytes.Index(b, sep[2:])
	for i >= 0 {
		ini := i + len(sep) - 2
		if ini+1 < len(b) && b[ini] == '-' && b[ini+1] == '-' {
			break // "--": fim
		}
		ini += 2
		if ini > len(b) {
			break
		}
		fimCab := bytes.Index(b[ini:], []byte("\r\n\r\n"))
		if fimCab < 0 {
			break
		}
		fimCab += ini
		prox := bytes.Index(b[fimCab+4:], sep)
		if prox < 0 {
			break
		}
		prox += fimCab + 4
		cab := string(b[ini:fimCab])
		dados := b[fimCab+4 : prox]
		if m := reNomeParte.FindStringSubmatch(cab); m != nil {
			if reArquivoParte.MatchString(cab) {
				f.Arquivos[m[1]] = dados
			} else {
				if len(dados) > maxForm {
					return nil, errGrande
				}
				f.Campos.Add(m[1], string(dados))
			}
		}
		i = prox + 2
	}
	return f, nil
}

// ---------- Limpeza de textos ----------

var (
	reControle = regexp.MustCompile("[\x00-\x1f\x7f]")
	reEspacos  = regexp.MustCompile(`\s+`)
	LoginOK    = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,40}$`)
)

// umaLinha: texto de uma linha só, sem caracteres de controle, até max caracteres (como o slice do JS, em UTF-16).
func umaLinha(t string, max int) string {
	t = strings.TrimSpace(reEspacos.ReplaceAllString(reControle.ReplaceAllString(t, " "), " "))
	return cortarJS(t, max)
}

func nomeEmpresa(t string) string { return umaLinha(t, 60) }

// cortarJS corta como String.prototype.slice(0, n): conta em unidades UTF-16.
func cortarJS(s string, n int) string {
	unidades := 0
	for i, r := range s {
		u := 1
		if r >= 0x10000 {
			u = 2
		}
		if unidades+u > n {
			return s[:i]
		}
		unidades += u
	}
	return s
}

func tamanhoJS(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// urlSistema: http(s), sem usuário/senha, sem ?consulta nem #; sem barra no fim (https://host/portal).
func urlSistema(texto string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(texto))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = "", "", "", false
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	if (u.Scheme == "https" && strings.HasSuffix(u.Host, ":443")) || (u.Scheme == "http" && strings.HasSuffix(u.Host, ":80")) {
		u.Host = u.Host[:strings.LastIndex(u.Host, ":")]
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return strings.TrimRight(u.String(), "/"), true
}

// dentroDoSistema: mesma origem e caminho igual ou abaixo do caminho do sistema.
func dentroDoSistema(endereco, base string) bool {
	u, e1 := url.Parse(endereco)
	b, e2 := url.Parse(base)
	if e1 != nil || e2 != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme+"://"+u.Host, b.Scheme+"://"+b.Host) {
		return false
	}
	p := strings.TrimRight(b.Path, "/")
	return u.Path == b.Path || strings.HasPrefix(u.Path, p+"/")
}

var reBase32 = regexp.MustCompile(`^[A-Z2-7]{16,128}$`)

// segredoTotp: base32, ou o endereço otpauth:// do QR code. Vazio se inválido.
func segredoTotp(t string) string {
	x := strings.TrimSpace(t)
	if strings.HasPrefix(strings.ToLower(x), "otpauth://") {
		u, err := url.Parse(x)
		if err != nil {
			return ""
		}
		x = u.Query().Get("secret")
	}
	x = strings.TrimRight(strings.NewReplacer(" ", "", "\t", "", "-", "").Replace(strings.ToUpper(x)), "=")
	if !reBase32.MatchString(x) {
		return ""
	}
	return x
}
