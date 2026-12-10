package motor

// E-mail do domínio (SPF e DMARC). Domínio "da empresa" a partir do nome do site: portal.empresa.com.br →
// empresa.com.br. Sem lista pública de sufixos: sufixo de 2 partes (com.br, co.uk, gov.br...) quando o
// penúltimo rótulo é um dos de segundo nível (rede.json + cadastro.json) e o último tem 2 letras.

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/icekinggs/sonda/internal/regras"
)

// AchadoRede: um achado das conferências de rede (portas, e-mail). Sev "" = a do catálogo.
type AchadoRede struct {
	ID        string
	Evidencia string
	Sev       string
}

func DominioDeEmail(host string) string {
	re := regras.Rede().Email
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !strings.Contains(host, ".") || net.ParseIP(m2Host(host)) != nil {
		return ""
	}
	for _, s := range re.Internos {
		if strings.HasSuffix(host, "."+s) {
			return ""
		}
	}
	p := strings.Split(host, ".")
	n := 2
	if len(p) >= 3 && m2Tam16(p[len(p)-1]) == 2 && re.Rotulos[p[len(p)-2]] {
		n = 3
	}
	if len(p) < n {
		return ""
	}
	return strings.Join(p[len(p)-n:], ".")
}

// AvaliarEmail: avalia os registros (TXT do domínio, TXT de _dmarc, MX). Domínio sem MX (não recebe e-mail)
// ainda pode ser usado para golpe, mas o risco é menor: baixa.
func AvaliarEmail(dominio string, txt, dmarc [][]string, mx []Mx) []AchadoRede {
	re := regras.Rede().Email
	achados := []AchadoRede{}
	semMx := len(mx) == 0
	sev := ""
	if semMx {
		sev = "baixa"
	}
	var spfs []string
	for _, t := range txt {
		if j := strings.Join(t, ""); re.ReSpf.MatchString(m2Trim(j)) {
			spfs = append(spfs, j)
		}
	}
	ev := func(t string) string {
		s := dominio + ": " + t
		if semMx {
			s += " (o domínio não recebe e-mail, mas pode ser usado como remetente falso)"
		}
		return s
	}
	switch {
	case len(spfs) == 0:
		achados = append(achados, AchadoRede{"email_sem_spf", ev("nenhum registro SPF"), sev})
	case len(spfs) > 1:
		achados = append(achados, AchadoRede{"email_sem_spf", ev(m2NumeroJs(float64(len(spfs))) + " registros SPF: os provedores tratam como inválido"), sev})
	default:
		todos := re.ReSpfTodos.FindStringSubmatch(spfs[0])
		q := ""
		if todos != nil {
			q = todos[2]
			if q == "" {
				q = "+"
			}
		}
		trecho := m2Fatiar16(spfs[0], 120)
		if q == "+" {
			achados = append(achados, AchadoRede{"email_sem_spf", ev(`SPF "` + trecho + `" termina em +all: autoriza qualquer servidor`), "alta"})
		} else if q == "?" || (todos == nil && !re.ReSpfRedirect.MatchString(spfs[0])) {
			achados = append(achados, AchadoRede{"email_sem_spf", ev(`SPF "` + trecho + `" não recusa ninguém (falta -all ou ~all)`), sev})
		}
	}
	var d []string
	for _, t := range dmarc {
		if j := strings.Join(t, ""); re.ReDmarc.MatchString(m2Trim(j)) {
			d = append(d, j)
		}
	}
	if len(d) == 0 {
		achados = append(achados, AchadoRede{"email_sem_dmarc", ev("nenhum registro em _dmarc." + dominio), sev})
	} else {
		p := ""
		if m := re.ReDmarcPolitica.FindStringSubmatch(d[0]); m != nil {
			p = strings.ToLower(m[1])
		}
		if p == "" || p == "none" {
			achados = append(achados, AchadoRede{"email_sem_dmarc", ev(`DMARC "` + m2Fatiar16(d[0], 120) + `" só monitora (p=none): e-mail falso continua sendo entregue`), "baixa"})
		}
	}
	return achados
}

// ConferirEmail: consulta o DNS (dns nil = o do sistema). Domínio que não existe ou DNS fora: não conclui nada.
func ConferirEmail(ctx context.Context, host string, dns Resolvedor) []AchadoRede {
	dominio := DominioDeEmail(host)
	if dominio == "" {
		return []AchadoRede{}
	}
	dns = m2Dns(dns)
	ms := regras.Rede().Email.DnsTempoMs
	semNada := func(err error) error {
		if errors.Is(err, ErrDnsNaoExiste) || errors.Is(err, ErrDnsSemDados) {
			return nil
		}
		return err
	}
	var (
		txt, dmarc [][]string
		mx         []Mx
		e1, e2, e3 error
		g          sync.WaitGroup
	)
	g.Add(3)
	go func() {
		defer g.Done()
		txt, e1 = m2ComTempo(ctx, ms, func(c context.Context) ([][]string, error) { return dns.Txt(c, dominio) })
		e1 = semNada(e1)
	}()
	go func() {
		defer g.Done()
		dmarc, e2 = m2ComTempo(ctx, ms, func(c context.Context) ([][]string, error) { return dns.Txt(c, "_dmarc."+dominio) })
		e2 = semNada(e2)
	}()
	go func() {
		defer g.Done()
		mx, e3 = m2ComTempo(ctx, ms, func(c context.Context) ([]Mx, error) { return dns.Mx(c, dominio) })
		e3 = semNada(e3)
	}()
	g.Wait()
	if e1 != nil || e2 != nil || e3 != nil {
		return []AchadoRede{}
	}
	if len(txt) == 0 && len(mx) == 0 {
		ns, err := m2ComTempo(ctx, ms, func(c context.Context) ([]string, error) { return dns.Ns(c, dominio) })
		if semNada(err) != nil || len(ns) == 0 {
			return []AchadoRede{} // domínio que não existe no DNS público
		}
	}
	return AvaliarEmail(dominio, txt, dmarc, mx)
}
