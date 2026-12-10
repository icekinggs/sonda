package motor

// Portas de serviços internos: só conexão TCP e um comando de leitura inofensivo; SSH, HTTP e HTTPS não entram.
// Lista, comandos e respostas esperadas em rede.json (portas).

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"

	"github.com/icekinggs/sonda/internal/regras"
)

// Conversar: abre a conexão, manda envio (se não for "") e devolve o que chegar até o servidor fechar, passar
// o tempo sem dados (2,5 s) ou juntar 4 KB. ok false = a porta não abriu.
func Conversar(ctx context.Context, host string, porta int, envio string) (string, bool) {
	rp := regras.Rede().Portas
	tempo := time.Duration(rp.TempoMs) * time.Millisecond
	d := net.Dialer{Timeout: tempo}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(m2Host(host), strconv.Itoa(porta)))
	if err != nil {
		return "", false
	}
	defer c.Close()
	if envio == "" {
		return "", true
	}
	parar := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer parar()
	c.SetWriteDeadline(time.Now().Add(tempo))
	if _, err := c.Write([]byte(envio)); err != nil {
		return "", true
	}
	var sb strings.Builder
	buf := make([]byte, 4096)
	for lidos := 0; lidos <= rp.MaxDados; {
		c.SetReadDeadline(time.Now().Add(tempo))
		n, err := c.Read(buf)
		lidos += n
		for _, b := range buf[:n] { // latin1: cada byte um caractere
			sb.WriteRune(rune(b))
		}
		if err != nil {
			break
		}
	}
	return sb.String(), true
}

// m2SemSenha: "" se o serviço pediu senha (ou não respondeu); senão o que ele fez sem pedir.
func m2SemSenha(ctx context.Context, host string, p regras.PortaServico) string {
	rp := regras.Rede().Portas
	if t, ok := rp.SemSenha[p.Teste]; ok && p.Teste != "" {
		if r, _ := Conversar(ctx, host, p.Porta, t.Envio); t.Re.MatchString(r) {
			return t.Diz
		}
		return ""
	}
	if p.HTTP == nil {
		return ""
	}
	r, _ := Conversar(ctx, host, p.Porta, "GET "+p.HTTP.Caminho+" HTTP/1.0\r\nHost: "+host+"\r\nConnection: close\r\n\r\n")
	partes := strings.Split(r, "\r\n\r\n")
	corpo := strings.Join(partes[1:], "")
	if (strings.HasPrefix(r, "HTTP/1.0 200") || strings.HasPrefix(r, "HTTP/1.1 200")) && p.HTTP.Re.MatchString(corpo) {
		return "GET " + p.HTTP.Caminho + " respondeu sem pedir senha"
	}
	return ""
}

var m2Ordem = collate.New(language.BrazilianPortuguese, collate.Numeric)
var m2OrdemMu sync.Mutex

// ConferirPortas: portas abertas (porta_exposta) e serviços que respondem sem senha (servico_sem_senha).
// lista nil = a das regras; a própria máquina só é testada com lista explícita (no teste, portas do servidor falso).
func ConferirPortas(ctx context.Context, host string, lista []regras.PortaServico) []AchadoRede {
	rp := regras.Rede().Portas
	host = m2Host(host)
	if lista == nil {
		if rp.ReLocal.MatchString(host) {
			return []AchadoRede{}
		}
		lista = rp.Lista
	}
	var (
		mu      sync.Mutex
		g       sync.WaitGroup
		achados = []AchadoRede{}
	)
	for _, p := range lista {
		g.Add(1)
		go func() {
			defer g.Done()
			if _, ok := Conversar(ctx, host, p.Porta, ""); !ok {
				return
			}
			porta := strconv.Itoa(p.Porta)
			a := AchadoRede{ID: "porta_exposta", Evidencia: "Porta " + porta + " aberta: " + p.Nome}
			if p.Teste != "" || p.HTTP != nil {
				if aberto := m2SemSenha(ctx, host, p); aberto != "" {
					a = AchadoRede{ID: "servico_sem_senha", Evidencia: "Porta " + porta + ": " + p.Nome + " " + aberto}
				}
			}
			mu.Lock()
			achados = append(achados, a)
			mu.Unlock()
		}()
	}
	g.Wait()
	m2OrdemMu.Lock() // o Collator não é seguro entre goroutines
	defer m2OrdemMu.Unlock()
	for i := 1; i < len(achados); i++ { // inserção estável: localeCompare('pt-BR', { numeric: true })
		for j := i; j > 0 && m2Ordem.CompareString(achados[j-1].Evidencia, achados[j].Evidencia) > 0; j-- {
			achados[j-1], achados[j] = achados[j], achados[j-1]
		}
	}
	return achados
}
