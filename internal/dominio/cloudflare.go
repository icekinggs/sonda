package dominio

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// clienteHTTP: o mesmo para a Cloudflare e o Let's Encrypt (os testes trocam).
var clienteHTTP = &http.Client{}

// Cloudflare: token de API com permissão "Zone → DNS → Edit" só na zona do domínio.
type Cloudflare struct {
	Token string
	API   string // "" = servicos.json (variável SONDA_API_CLOUDFLARE)

	mu    sync.Mutex
	zonas map[string]string
}

func (c *Cloudflare) Descricao() string { return "Cloudflare" }

func (c *Cloudflare) chamar(ctx context.Context, caminho, metodo string, corpo any) (json.RawMessage, error) {
	api := c.API
	if api == "" {
		api = regras.Endereco("cloudflare")
	}
	var leitor io.Reader
	if corpo != nil {
		b, _ := json.Marshal(corpo)
		leitor = bytes.NewReader(b)
	}
	ctx, cancela := context.WithTimeout(ctx, 30*time.Second)
	defer cancela()
	q, err := http.NewRequestWithContext(ctx, metodo, api+caminho, leitor)
	if err != nil {
		return nil, err
	}
	q.Header.Set("Authorization", "Bearer "+c.Token)
	q.Header.Set("Content-Type", "application/json")
	r, err := clienteHTTP.Do(q)
	if err != nil {
		return nil, errors.New("Cloudflare: " + err.Error())
	}
	defer r.Body.Close()
	var j struct {
		Success *bool                      `json:"success"`
		Errors  []struct{ Message string } `json:"errors"`
		Result  json.RawMessage            `json:"result"`
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	json.Unmarshal(b, &j)
	if r.StatusCode < 200 || r.StatusCode > 299 || (j.Success != nil && !*j.Success) {
		var msgs []string
		for _, e := range j.Errors {
			msgs = append(msgs, e.Message)
		}
		m := strings.Join(msgs, "; ")
		if m == "" {
			m = fmt.Sprintf("HTTP %d", r.StatusCode)
		}
		if r.StatusCode == 401 || r.StatusCode == 403 {
			m += ". Confira se o token tem a permissão Zone → DNS → Edit nesta zona."
		}
		return nil, errors.New("Cloudflare: " + m)
	}
	return j.Result, nil
}

type cfRegistro struct {
	ID string `json:"id"`
}

func (c *Cloudflare) zonaDe(ctx context.Context, nome string) (string, error) {
	partes := strings.Split(nome, ".")
	for i := 0; i < len(partes)-1; i++ {
		candidata := strings.Join(partes[i:], ".")
		c.mu.Lock()
		id, ok := c.zonas[candidata]
		c.mu.Unlock()
		if ok {
			return id, nil
		}
		res, err := c.chamar(ctx, "/zones?name="+url.QueryEscape(candidata), "GET", nil)
		if err != nil {
			return "", err
		}
		var l []cfRegistro
		json.Unmarshal(res, &l)
		if len(l) > 0 {
			c.mu.Lock()
			if c.zonas == nil {
				c.zonas = map[string]string{}
			}
			c.zonas[candidata] = l[0].ID
			c.mu.Unlock()
			return l[0].ID, nil
		}
	}
	return "", fmt.Errorf("Cloudflare: o token não enxerga nenhuma zona de %s.", nome)
}

func (c *Cloudflare) Apontar(ctx context.Context, nome, ip string, proxy bool) error {
	z, err := c.zonaDe(ctx, nome)
	if err != nil {
		return err
	}
	res, err := c.chamar(ctx, "/zones/"+z+"/dns_records?type=A&name="+url.QueryEscape(nome), "GET", nil)
	if err != nil {
		return err
	}
	var existentes []cfRegistro
	json.Unmarshal(res, &existentes)
	ttl := 300
	if proxy {
		ttl = 1
	}
	dados := map[string]any{"type": "A", "name": nome, "content": ip, "ttl": ttl, "proxied": proxy}
	if len(existentes) > 0 {
		_, err = c.chamar(ctx, "/zones/"+z+"/dns_records/"+existentes[0].ID, "PUT", dados)
	} else {
		_, err = c.chamar(ctx, "/zones/"+z+"/dns_records", "POST", dados)
	}
	return err
}

func (c *Cloudflare) IncluirTxt(ctx context.Context, nome, valor string) (string, error) {
	z, err := c.zonaDe(ctx, nome)
	if err != nil {
		return "", err
	}
	res, err := c.chamar(ctx, "/zones/"+z+"/dns_records", "POST", map[string]any{"type": "TXT", "name": nome, "content": valor, "ttl": 60})
	if err != nil {
		return "", err
	}
	var r cfRegistro
	json.Unmarshal(res, &r)
	return r.ID, nil
}

func (c *Cloudflare) RemoverTxt(ctx context.Context, nome, id string) error {
	z, err := c.zonaDe(ctx, nome)
	if err != nil {
		return err
	}
	_, err = c.chamar(ctx, "/zones/"+z+"/dns_records/"+id, "DELETE", nil)
	return err
}
