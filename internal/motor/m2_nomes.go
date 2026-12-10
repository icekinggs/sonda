package motor

// Descoberta: nomes do domínio que já ganharam certificado HTTPS. Todo certificado público fica registrado
// (Certificate Transparency) e o crt.sh deixa consultar. Não acessa os sites: só pergunta ao DNS se o nome
// existe (e se o CNAME está pendurado). Endereço do crt.sh: regras.Endereco("crtsh") (SONDA_CRTSH_URL).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// DominioOk: o texto é um nome de domínio aceitável (minúsculo, com ao menos um ponto).
// No JavaScript o tamanho era um lookahead (?=.{3,253}$); aqui é conferido à parte.
func DominioOk(d string) bool {
	rd := regras.Rede().Descoberta
	n := m2Tam16(d)
	return n >= rd.DominioOk.Min && n <= rd.DominioOk.Max && !strings.ContainsAny(d, "\n\r  ") && rd.ReDominio.MatchString(d)
}

// NomeEsquecido: a parte do nome antes do domínio sugere homologação, teste, admin etc.
func NomeEsquecido(prefixo string) bool {
	return regras.Rede().Descoberta.ReEsquecido.MatchString(prefixo)
}

type NomeDescoberto struct {
	Nome     string
	Primeiro string // AAAA-MM-DD
	Ultimo   string
	IP       string // "" = não responde no DNS
	Atencao  bool
	Tomada   *Tomada
}

// DescobrirNomes: nomes do domínio nos certificados públicos, com IP e risco de tomada. dns nil = o do sistema.
// Erros com mensagem pronta para a tela.
func DescobrirNomes(ctx context.Context, dominio string, dns Resolvedor) ([]NomeDescoberto, error) {
	rd := regras.Rede().Descoberta
	dominio = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(m2Trim(dominio)), "*."), ".")
	if !DominioOk(dominio) {
		return nil, errors.New("Domínio inválido. Use algo como empresa.com.br.")
	}
	consulta := strings.ReplaceAll(rd.Consulta, "{q}", m2CodificarComponente(rd.PrefixoConsulta+dominio))
	cctx := ctx
	if _, tem := ctx.Deadline(); !tem {
		var fim context.CancelFunc
		cctx, fim = context.WithTimeout(ctx, time.Duration(rd.TempoMs)*time.Millisecond)
		defer fim()
	}
	falhou := func(err error) error {
		motivo := "fetch failed"
		switch {
		case errors.Is(cctx.Err(), context.DeadlineExceeded):
			motivo = "demorou demais"
		case errors.Is(ctx.Err(), context.Canceled):
			motivo = "This operation was aborted"
		}
		return fmt.Errorf("O crt.sh não respondeu (%s). Tente de novo em alguns minutos.", motivo)
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, regras.Endereco("crtsh")+consulta, nil)
	if err != nil {
		return nil, falhou(err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, falhou(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("O crt.sh respondeu HTTP %d. Tente de novo em alguns minutos.", resp.StatusCode)
	}
	txt, err := io.ReadAll(io.LimitReader(resp.Body, int64(rd.MaxResposta)+1))
	if err != nil {
		return nil, falhou(err)
	}
	if len(txt) > rd.MaxResposta {
		return nil, errors.New("Resposta grande demais do crt.sh.")
	}
	if len(txt) == 0 {
		txt = []byte("[]")
	}
	var bruta any
	if json.Unmarshal([]byte(m2Utf8(txt)), &bruta) != nil {
		return nil, errors.New("O crt.sh mandou uma resposta que não é JSON.")
	}
	lista, _ := bruta.([]any)

	texto := func(v any) string {
		if !m2Verdadeiro(v) {
			return ""
		}
		return m2TextoJs(v)
	}
	nomes := map[string]*NomeDescoberto{}
	for _, item := range lista {
		c, _ := item.(map[string]any)
		for _, n := range strings.Split(texto(c["name_value"]), "\n") {
			n = strings.TrimPrefix(strings.ToLower(m2Trim(n)), "*.")
			if !(n == dominio || strings.HasSuffix(n, "."+dominio)) || !DominioOk(n) {
				continue
			}
			desde, ate := m2Fatiar16(texto(c["not_before"]), 10), m2Fatiar16(texto(c["not_after"]), 10)
			x := nomes[n]
			if x == nil {
				x = &NomeDescoberto{Nome: n, Primeiro: desde, Ultimo: ate}
				nomes[n] = x
			}
			if desde != "" && (x.Primeiro == "" || desde < x.Primeiro) {
				x.Primeiro = desde
			}
			if ate != "" && ate > x.Ultimo {
				x.Ultimo = ate
			}
		}
		if len(nomes) >= rd.MaxNomes {
			break
		}
	}

	todos := make([]*NomeDescoberto, 0, len(nomes))
	for _, x := range nomes {
		todos = append(todos, x)
	}
	sort.Slice(todos, func(i, j int) bool { return todos[i].Nome < todos[j].Nome })
	// Responde no DNS? (16 por vez, no máximo 3 s cada)
	dns = m2Dns(dns)
	for i := 0; i < len(todos); i += rd.DnsPorVez {
		var g sync.WaitGroup
		for _, x := range todos[i:min(i+rd.DnsPorVez, len(todos))] {
			g.Add(1)
			go func() {
				defer g.Done()
				x.IP, _ = m2ComTempo(ctx, rd.DnsTempoMs, func(c context.Context) (string, error) { return dns.Endereco(c, x.Nome) })
				x.Atencao = NomeEsquecido(x.Nome[:len(x.Nome)-len(dominio)])
				x.Tomada = RiscoTomada(ctx, x.Nome, dns, nil)
			}()
		}
		g.Wait()
	}
	out := make([]NomeDescoberto, len(todos))
	for i, x := range todos {
		out[i] = *x
	}
	return out, nil
}
