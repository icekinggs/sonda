package motor

// Subdomínio que pode ser tomado: segue a cadeia de CNAME. Se o último alvo não existe (NXDOMAIN), o nome
// está "pendurado"; num provedor de nuvem, qualquer um cria o serviço com aquele nome. Se o alvo ainda existe,
// só nos provedores conhecidos abre a página inicial uma vez para ver a mensagem de "serviço não existe".
// Provedores em rede.json (tomada).

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

type Tomada struct {
	Alvo     string `json:"alvo"`
	Provedor string `json:"provedor"`
	Sev      string `json:"sev"`
	Motivo   string `json:"motivo"`
}

// Buscador: abre um endereço e devolve o texto da página (o fetch do JavaScript; injetável no teste).
type Buscador func(ctx context.Context, url string) (string, error)

// m2Buscar: GET sem seguir redirecionamento, conferindo o certificado, com o agente "Sonda".
func m2Buscar(ctx context.Context, url string) (string, error) {
	rt := regras.Rede().Tomada
	ctx, fim := context.WithTimeout(ctx, time.Duration(rt.PaginaTempoMs)*time.Millisecond)
	defer fim()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", rt.Agente)
	cli := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{}, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(rt.MaxPagina)*4))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return m2Utf8(b), nil
}

// RiscoTomada: nil = sem risco. dns nil = o do sistema; buscar nil = a página de verdade.
func RiscoTomada(ctx context.Context, nome string, dns Resolvedor, buscar Buscador) *Tomada {
	rt := regras.Rede().Tomada
	dns = m2Dns(dns)
	if buscar == nil {
		buscar = m2Buscar
	}
	var cadeia []string
	atual, pendurado := nome, false
	for i := 0; i < rt.MaxSaltos; i++ {
		r, err := m2ComTempo(ctx, rt.DnsTempoMs, func(c context.Context) ([]string, error) { return dns.Cname(c, atual) })
		if err != nil {
			pendurado = errors.Is(err, ErrDnsNaoExiste) && len(cadeia) > 0
			break
		}
		if len(r) == 0 {
			break
		}
		atual = strings.ToLower(strings.TrimSuffix(r[0], "."))
		cadeia = append(cadeia, atual)
	}
	if len(cadeia) == 0 {
		return nil
	}
	var prov *regras.ProvedorTomada
	for i := range rt.Provedores {
		for _, n := range cadeia {
			if rt.Provedores[i].ReNome.MatchString(n) {
				prov = &rt.Provedores[i]
				break
			}
		}
		if prov != nil {
			break
		}
	}
	ultimo := cadeia[len(cadeia)-1]
	if pendurado {
		t := &Tomada{Alvo: ultimo, Sev: "média", Motivo: nome + " aponta para " + ultimo + ", que não existe mais"}
		if prov != nil {
			t.Provedor, t.Sev = prov.Provedor, "alta"
			t.Motivo = nome + " aponta para " + ultimo + " (" + prov.Provedor + "), que não existe mais"
		}
		return t
	}
	if prov == nil || prov.RePagina == nil {
		return nil
	}
	for _, esquema := range []string{"https", "http"} {
		pagina, err := buscar(ctx, esquema+"://"+nome+"/")
		if err != nil {
			continue // tenta http
		}
		texto := m2Fatiar16(pagina, rt.MaxPagina)
		if i := prov.RePagina.FindStringIndex(texto); i != nil {
			m := texto[i[0]:i[1]]
			return &Tomada{Alvo: ultimo, Provedor: prov.Provedor, Sev: "alta",
				Motivo: nome + " aponta para " + ultimo + " (" + prov.Provedor + `), que responde "` + m + `": o serviço não existe mais`}
		}
		return nil
	}
	return nil
}
