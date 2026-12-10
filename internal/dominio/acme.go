package dominio

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---------- ACME (Let's Encrypt) ----------
// Os diretórios de produção e de teste ficam em regras/padrao/servicos.json (acmeProducao, acmeTeste).

var b64u = base64.RawURLEncoding.EncodeToString

// Esperas entre as consultas ao Let's Encrypt e ao DNS (variáveis para os testes encurtarem).
var (
	esperaAcme = 2 * time.Second
	esperaDNS  = 10 * time.Second
)

// RegistroTXT: o _acme-challenge que precisa existir no DNS.
type RegistroTXT struct{ Nome, Valor string }

// Pedido de certificado em duas etapas, para dar certo também com o DNS manual:
// 1) PedirCertificado cria a conta e o pedido e devolve os registros TXT que precisam existir;
// 2) Concluir avisa o Let's Encrypt, espera a validação e baixa o certificado.
type Pedido struct {
	Registros []RegistroTXT

	c         *clienteAcme
	urlPedido string
	finalizar string
	nomes     []string
	desafios  []desafio
}

type desafio struct {
	urlAut, urlDesafio, nome, valor string
}

type clienteAcme struct {
	conta *ecdsa.PrivateKey
	jwk   string // JSON na ordem da RFC 7638 (crv, kty, x, y)
	dir   struct{ NewNonce, NewAccount, NewOrder string }
	nonce string
	kid   string
}

type autorizacao struct {
	Status     string `json:"status"`
	Identifier struct {
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type  string `json:"type"`
		URL   string `json:"url"`
		Token string `json:"token"`
		Error *struct {
			Detail string `json:"detail"`
		} `json:"error"`
	} `json:"challenges"`
}

type ordem struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
}

func coord(b []byte) string { // 32 bytes, com zeros à esquerda
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return b64u(out)
}

func (c *clienteAcme) novoNonce(ctx context.Context) error {
	ctx, cancela := context.WithTimeout(ctx, 30*time.Second)
	defer cancela()
	q, err := http.NewRequestWithContext(ctx, "HEAD", c.dir.NewNonce, nil)
	if err != nil {
		return err
	}
	r, err := clienteHTTP.Do(q)
	if err != nil {
		return errors.New("Let's Encrypt: " + err.Error())
	}
	r.Body.Close()
	c.nonce = r.Header.Get("Replay-Nonce")
	return nil
}

// post assina com a conta (JWS ES256). payload nil = POST-as-GET (carga vazia).
func (c *clienteAcme) post(ctx context.Context, url string, payload any, destino any) (string, error) {
	for tentativa := 0; ; tentativa++ {
		if c.nonce == "" {
			if err := c.novoNonce(ctx); err != nil {
				return "", err
			}
		}
		nonce, _ := json.Marshal(c.nonce)
		u, _ := json.Marshal(url)
		cab := `{"alg":"ES256","nonce":` + string(nonce) + `,"url":` + string(u)
		if c.kid != "" {
			k, _ := json.Marshal(c.kid)
			cab += `,"kid":` + string(k) + `}`
		} else {
			cab += `,"jwk":` + c.jwk + `}`
		}
		protegido := b64u([]byte(cab))
		carga := ""
		if payload != nil {
			b, _ := json.Marshal(payload)
			carga = b64u(b)
		}
		h := sha256.Sum256([]byte(protegido + "." + carga))
		rr, ss, err := ecdsa.Sign(rand.Reader, c.conta, h[:])
		if err != nil {
			return "", err
		}
		assinatura := make([]byte, 64)
		rr.FillBytes(assinatura[:32])
		ss.FillBytes(assinatura[32:])
		corpo, _ := json.Marshal(map[string]string{"protected": protegido, "payload": carga, "signature": b64u(assinatura)})
		ctx2, cancela := context.WithTimeout(ctx, 60*time.Second)
		q, err := http.NewRequestWithContext(ctx2, "POST", url, bytes.NewReader(corpo))
		if err != nil {
			cancela()
			return "", err
		}
		q.Header.Set("Content-Type", "application/jose+json")
		r, err := clienteHTTP.Do(q)
		if err != nil {
			cancela()
			return "", errors.New("Let's Encrypt: " + err.Error())
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		r.Body.Close()
		cancela()
		c.nonce = r.Header.Get("Replay-Nonce")
		ehJSON := strings.Contains(r.Header.Get("Content-Type"), "json")
		if r.StatusCode < 200 || r.StatusCode > 299 {
			var p struct{ Type, Detail string }
			if ehJSON {
				json.Unmarshal(b, &p)
			}
			if strings.HasSuffix(p.Type, ":badNonce") && tentativa < 3 {
				continue
			}
			m := p.Detail
			if m == "" {
				m = "HTTP " + strconv.Itoa(r.StatusCode)
			}
			return "", errors.New("Let's Encrypt: " + m)
		}
		switch d := destino.(type) {
		case nil:
		case *string:
			*d = string(b)
		default:
			if ehJSON {
				json.Unmarshal(b, destino)
			}
		}
		return r.Header.Get("Location"), nil
	}
}

// PedirCertificado: primeira etapa. chaveConta é a chave da conta ACME em PEM.
func PedirCertificado(ctx context.Context, diretorio, email, chaveConta string, nomes []string) (*Pedido, error) {
	conta, err := LerChave(chaveConta)
	if err != nil {
		return nil, err
	}
	c := &clienteAcme{conta: conta}
	c.jwk = `{"crv":"P-256","kty":"EC","x":"` + coord(conta.X.Bytes()) + `","y":"` + coord(conta.Y.Bytes()) + `"}`
	impressao := sha256.Sum256([]byte(c.jwk))
	ctxDir, cancela := context.WithTimeout(ctx, 30*time.Second)
	defer cancela()
	q, err := http.NewRequestWithContext(ctxDir, "GET", diretorio, nil)
	if err != nil {
		return nil, err
	}
	r, err := clienteHTTP.Do(q)
	if err != nil {
		return nil, errors.New("Let's Encrypt: " + err.Error())
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body.Close()
	if err := json.Unmarshal(b, &c.dir); err != nil || c.dir.NewAccount == "" {
		return nil, errors.New("Let's Encrypt: diretório ACME inválido em " + diretorio)
	}
	novaConta := map[string]any{"termsOfServiceAgreed": true}
	if email != "" {
		novaConta["contact"] = []string{"mailto:" + email}
	}
	if c.kid, err = c.post(ctx, c.dir.NewAccount, novaConta, nil); err != nil {
		return nil, err
	}
	ids := []map[string]string{}
	for _, n := range nomes {
		ids = append(ids, map[string]string{"type": "dns", "value": n})
	}
	var o ordem
	local, err := c.post(ctx, c.dir.NewOrder, map[string]any{"identifiers": ids}, &o)
	if err != nil {
		return nil, err
	}
	p := &Pedido{c: c, urlPedido: local, finalizar: o.Finalize, nomes: nomes, Registros: []RegistroTXT{}}
	for _, urlAut := range o.Authorizations {
		var a autorizacao
		if _, err := c.post(ctx, urlAut, nil, &a); err != nil {
			return nil, err
		}
		if a.Status == "valid" {
			continue
		}
		achou := false
		for _, ch := range a.Challenges {
			if ch.Type != "dns-01" {
				continue
			}
			h := sha256.Sum256([]byte(ch.Token + "." + b64u(impressao[:])))
			d := desafio{urlAut: urlAut, urlDesafio: ch.URL, nome: "_acme-challenge." + strings.TrimPrefix(a.Identifier.Value, "*."), valor: b64u(h[:])}
			p.desafios = append(p.desafios, d)
			p.Registros = append(p.Registros, RegistroTXT{Nome: d.nome, Valor: d.valor})
			achou = true
			break
		}
		if !achou {
			return nil, errors.New("Let's Encrypt não ofereceu validação por DNS.")
		}
	}
	return p, nil
}

func dormir(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Concluir: segunda etapa. Devolve o certificado (cadeia em PEM) e a chave nova em PEM.
func (p *Pedido) Concluir(ctx context.Context, aoProgredir func(string)) (cert, chave string, err error) {
	if aoProgredir == nil {
		aoProgredir = func(string) {}
	}
	c := p.c
	for _, d := range p.desafios {
		aoProgredir("Validando " + strings.TrimPrefix(d.nome, "_acme-challenge."))
		if _, err := c.post(ctx, d.urlDesafio, map[string]any{}, nil); err != nil {
			return "", "", err
		}
		for i := 0; ; i++ {
			var a autorizacao
			if _, err := c.post(ctx, d.urlAut, nil, &a); err != nil {
				return "", "", err
			}
			if a.Status == "valid" {
				break
			}
			if a.Status == "invalid" {
				det := ""
				for _, ch := range a.Challenges {
					if ch.Type == "dns-01" && ch.Error != nil {
						det = ch.Error.Detail
						break
					}
				}
				if det != "" {
					return "", "", errors.New("Let's Encrypt não validou o domínio: " + det)
				}
				return "", "", errors.New("Let's Encrypt não validou o domínio.")
			}
			if i > 60 {
				return "", "", errors.New("Let's Encrypt demorou demais para validar.")
			}
			if err := dormir(ctx, esperaAcme); err != nil {
				return "", "", err
			}
		}
	}
	aoProgredir("Emitindo o certificado")
	k := NovaChave()
	csr, err := PedidoAssinatura(k, p.nomes)
	if err != nil {
		return "", "", err
	}
	var o ordem
	if _, err := c.post(ctx, p.finalizar, map[string]string{"csr": b64u(csr)}, &o); err != nil {
		return "", "", err
	}
	for i := 0; o.Status != "valid"; i++ {
		if o.Status == "invalid" || i > 60 {
			return "", "", errors.New("Let's Encrypt não emitiu o certificado.")
		}
		if err := dormir(ctx, esperaAcme); err != nil {
			return "", "", err
		}
		o = ordem{}
		if _, err := c.post(ctx, p.urlPedido, nil, &o); err != nil {
			return "", "", err
		}
	}
	if _, err := c.post(ctx, o.Certificate, nil, &cert); err != nil {
		return "", "", err
	}
	return cert, ChavePem(k), nil
}

// EsperarTxt: espera o TXT aparecer nos servidores que o Let's Encrypt consulta.
func EsperarTxt(ctx context.Context, servidores []string, registros []RegistroTXT, aoProgredir func(string), limite time.Duration) bool {
	if aoProgredir == nil {
		aoProgredir = func(string) {}
	}
	inicio := time.Now()
	for {
		faltam := []string{}
		for _, r := range registros {
			achou := false
			for _, v := range Consultar(ctx, servidores, r.Nome, "TXT") {
				if v == r.Valor {
					achou = true
					break
				}
			}
			if !achou {
				faltam = append(faltam, r.Nome)
			}
		}
		if len(faltam) == 0 {
			return true
		}
		if time.Since(inicio) > limite {
			return false
		}
		aoProgredir("Esperando o DNS publicar " + faltam[0])
		if dormir(ctx, esperaDNS) != nil {
			return false
		}
	}
}
