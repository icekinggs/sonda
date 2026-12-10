package motor

// DNS injetável (o parâmetro dns do JavaScript): o motor usa só estas consultas, e o teste troca por uma tabela.

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

var (
	// ErrDnsNaoExiste: o nome não existe (ENOTFOUND / NXDOMAIN).
	ErrDnsNaoExiste = errors.New("ENOTFOUND")
	// ErrDnsSemDados: o nome existe mas não tem registro do tipo pedido (ENODATA).
	ErrDnsSemDados = errors.New("ENODATA")
)

type Mx struct {
	Servidor   string
	Prioridade int
}

// Resolvedor: as consultas de DNS do motor. Erros: ErrDnsNaoExiste, ErrDnsSemDados ou outro (DNS fora).
type Resolvedor interface {
	Cname(ctx context.Context, nome string) ([]string, error) // só o próximo salto (resolveCname)
	Txt(ctx context.Context, nome string) ([][]string, error) // cada registro em pedaços (resolveTxt)
	Mx(ctx context.Context, nome string) ([]Mx, error)
	Ns(ctx context.Context, nome string) ([]string, error)
	Endereco(ctx context.Context, nome string) (string, error) // o primeiro endereço (lookup)
}

// ResolvedorSistema: o DNS do sistema (net.Resolver). R nil = net.DefaultResolver.
type ResolvedorSistema struct{ R *net.Resolver }

func (s ResolvedorSistema) r() *net.Resolver {
	if s.R != nil {
		return s.R
	}
	return net.DefaultResolver
}

func m2ErroDns(err error) error {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return ErrDnsNaoExiste
	}
	return err
}

// Cname: o net.Resolver não pergunta só um salto; se o nome não tem CNAME ele devolve o próprio nome
// (vira ErrDnsSemDados). Numa cadeia que existe, pode devolver já o fim dela.
func (s ResolvedorSistema) Cname(ctx context.Context, nome string) ([]string, error) {
	c, err := s.r().LookupCNAME(ctx, nome)
	if err != nil {
		return nil, m2ErroDns(err)
	}
	if strings.EqualFold(strings.TrimSuffix(c, "."), strings.TrimSuffix(nome, ".")) || c == "" {
		return nil, ErrDnsSemDados
	}
	return []string{c}, nil
}

func (s ResolvedorSistema) Txt(ctx context.Context, nome string) ([][]string, error) {
	l, err := s.r().LookupTXT(ctx, nome)
	if err != nil {
		return nil, m2ErroDns(err)
	}
	out := make([][]string, len(l))
	for i, t := range l {
		out[i] = []string{t}
	}
	return out, nil
}

func (s ResolvedorSistema) Mx(ctx context.Context, nome string) ([]Mx, error) {
	l, err := s.r().LookupMX(ctx, nome)
	if err != nil {
		return nil, m2ErroDns(err)
	}
	out := make([]Mx, len(l))
	for i, m := range l {
		out[i] = Mx{Servidor: strings.TrimSuffix(m.Host, "."), Prioridade: int(m.Pref)}
	}
	return out, nil
}

func (s ResolvedorSistema) Ns(ctx context.Context, nome string) ([]string, error) {
	l, err := s.r().LookupNS(ctx, nome)
	if err != nil {
		return nil, m2ErroDns(err)
	}
	out := make([]string, len(l))
	for i, n := range l {
		out[i] = strings.TrimSuffix(n.Host, ".")
	}
	return out, nil
}

func (s ResolvedorSistema) Endereco(ctx context.Context, nome string) (string, error) {
	l, err := s.r().LookupHost(ctx, nome)
	if err != nil {
		return "", m2ErroDns(err)
	}
	if len(l) == 0 {
		return "", ErrDnsSemDados
	}
	return l[0], nil
}

func m2Dns(dns Resolvedor) Resolvedor {
	if dns == nil {
		return ResolvedorSistema{}
	}
	return dns
}

// m2ComTempo: a consulta com prazo (o Promise.race com setTimeout do JavaScript).
func m2ComTempo[T any](ctx context.Context, ms int, f func(context.Context) (T, error)) (T, error) {
	ctx, fim := context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond)
	defer fim()
	type res struct {
		v   T
		err error
	}
	c := make(chan res, 1)
	go func() { v, err := f(ctx); c <- res{v, err} }()
	select {
	case r := <-c:
		return r.v, r.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}
