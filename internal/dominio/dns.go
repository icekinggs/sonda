package dominio

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Mensagens DNS (formato de rede) ----------

const (
	tipoA    = 1
	tipoSOA  = 6
	tipoTXT  = 16
	tipoTSIG = 250
	classeIN = 1
	classeNO = 254 // NONE: apaga um valor
	classeQQ = 255 // ANY: apaga o conjunto
)

var tipos = map[string]uint16{"A": tipoA, "TXT": tipoTXT, "SOA": tipoSOA}

func nomeWire(nome string) []byte {
	var out []byte
	for _, p := range strings.Split(strings.TrimSuffix(nome, "."), ".") {
		if p == "" {
			continue
		}
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	return append(out, 0)
}

func u16(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
func u32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

func juntar(partes ...[]byte) []byte {
	var out []byte
	for _, p := range partes {
		out = append(out, p...)
	}
	return out
}

func rdata(tipo, valor string) []byte {
	if tipo == "A" {
		ip := net.ParseIP(valor).To4()
		if ip == nil {
			return []byte{0, 0, 0, 0}
		}
		return []byte(ip)
	}
	t := []byte(valor)
	var out []byte
	for i := 0; i < len(t) || i == 0; i += 255 { // TXT: textos de até 255 bytes
		fim := min(i+255, len(t))
		out = append(out, byte(fim-i))
		out = append(out, t[i:fim]...)
	}
	return out
}

func registro(nome string, tipo, classe uint16, ttl int, dados []byte) []byte {
	return juntar(nomeWire(nome), u16(int(tipo)), u16(int(classe)), u32(ttl), u16(len(dados)), dados)
}

// Tsig: chave TSIG em base64, como o "secret" do BIND / tsig-keygen.
type Tsig struct {
	Nome      string
	Segredo   string
	Algoritmo string // hmac-sha256 (padrão), hmac-sha512, hmac-sha1
}

// AssinarTsig assina a mensagem com TSIG (RFC 8945). agora = 0 usa a hora atual.
func AssinarTsig(msg []byte, k Tsig, agora int64) ([]byte, error) {
	alg := k.Algoritmo
	if alg == "" {
		alg = "hmac-sha256"
	}
	var h func() hash.Hash
	switch regras.RegrasDominio().AlgoritmosTsig[alg] {
	case "sha256":
		h = sha256.New
	case "sha512":
		h = sha512.New
	case "sha1":
		h = sha1.New
	default:
		return nil, errors.New("Algoritmo TSIG não suportado: " + alg)
	}
	segredo, err := base64.StdEncoding.DecodeString(k.Segredo)
	if err != nil {
		return nil, errors.New("o segredo da chave TSIG não está em base64")
	}
	if agora == 0 {
		agora = time.Now().Unix()
	}
	chaveN := strings.ToLower(k.Nome)
	tempo := binary.BigEndian.AppendUint64(nil, uint64(agora))[2:]
	variaveis := juntar(nomeWire(chaveN), u16(255), u32(0), nomeWire(alg+"."), tempo, u16(300), u16(0), u16(0))
	m := hmac.New(h, segredo)
	m.Write(msg)
	m.Write(variaveis)
	mac := m.Sum(nil)
	dados := juntar(nomeWire(alg+"."), tempo, u16(300), u16(len(mac)), mac, msg[0:2], u16(0), u16(0))
	assinada := juntar(msg, registro(chaveN, tipoTSIG, 255, 0, dados))
	binary.BigEndian.PutUint16(assinada[10:], binary.BigEndian.Uint16(msg[10:])+1) // ARCOUNT + 1
	return assinada, nil
}

// Mudanca: uma alteração da atualização dinâmica.
type Mudanca struct {
	Acao  string // trocar | incluir | remover
	Nome  string
	Tipo  string // A | TXT
	Valor string
	TTL   int // 0 = padrão (300 ao trocar, 60 ao incluir)
}

// MensagemAtualizacao (RFC 2136): apaga o conjunto (ou um valor) e/ou acrescenta um registro. id < 0 sorteia.
func MensagemAtualizacao(zona string, mudancas []Mudanca, id int) []byte {
	if id < 0 {
		b := make([]byte, 2)
		rand.Read(b)
		id = int(binary.BigEndian.Uint16(b))
	}
	var corpo []byte
	qtd := 0
	for _, m := range mudancas {
		t := tipos[m.Tipo]
		switch m.Acao {
		case "trocar":
			ttl := m.TTL
			if ttl == 0 {
				ttl = 300
			}
			corpo = juntar(corpo, registro(m.Nome, t, classeQQ, 0, nil), registro(m.Nome, t, classeIN, ttl, rdata(m.Tipo, m.Valor)))
			qtd += 2
		case "incluir":
			ttl := m.TTL
			if ttl == 0 {
				ttl = 60
			}
			corpo = juntar(corpo, registro(m.Nome, t, classeIN, ttl, rdata(m.Tipo, m.Valor)))
			qtd++
		default: // remover um valor: classe NONE
			corpo = juntar(corpo, registro(m.Nome, t, classeNO, 0, rdata(m.Tipo, m.Valor)))
			qtd++
		}
	}
	return juntar(u16(id), u16(5<<11), u16(1), u16(0), u16(qtd), u16(0), nomeWire(zona), u16(tipoSOA), u16(classeIN), corpo)
}

// enderecoDNS: "1.1.1.1" ou "127.0.0.1:8053" → host:porta.
func enderecoDNS(servidor string, porta int) string {
	if h, p, err := net.SplitHostPort(servidor); err == nil {
		return net.JoinHostPort(h, p)
	}
	if porta == 0 {
		porta = 53
	}
	return net.JoinHostPort(servidor, strconv.Itoa(porta))
}

// trocarUDP manda a mensagem e espera a resposta com o mesmo id.
func trocarUDP(ctx context.Context, endereco string, msg []byte, espera time.Duration) ([]byte, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp4", endereco)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	prazo := time.Now().Add(espera)
	if dl, ok := ctx.Deadline(); ok && dl.Before(prazo) {
		prazo = dl
	}
	c.SetDeadline(prazo)
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 12 && buf[0] == msg[0] && buf[1] == msg[1] {
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

// ---------- Consulta ----------

// pular: o fim de um nome (com ponteiros de compressão).
func pularNome(b []byte, p int) (int, error) {
	for {
		if p >= len(b) {
			return 0, errors.New("resposta DNS cortada")
		}
		n := int(b[p])
		switch {
		case n == 0:
			return p + 1, nil
		case n&0xc0 == 0xc0:
			return p + 2, nil
		default:
			p += n + 1
		}
	}
}

// consultaUm: os valores do tipo pedido na seção de respostas (A: IPs; TXT: textos juntados; SOA: o nome).
func consultaUm(ctx context.Context, endereco, nome string, tipo uint16) ([]string, error) {
	id := make([]byte, 2)
	rand.Read(id)
	q := juntar(id, u16(0x0100), u16(1), u16(0), u16(0), u16(0), nomeWire(nome), u16(int(tipo)), u16(classeIN))
	r, err := trocarUDP(ctx, endereco, q, esperaConsulta)
	if err != nil {
		return nil, err
	}
	if rc := r[3] & 0xf; rc != 0 {
		return nil, fmt.Errorf("rcode %d", rc)
	}
	qd, an := int(binary.BigEndian.Uint16(r[4:])), int(binary.BigEndian.Uint16(r[6:]))
	p := 12
	for i := 0; i < qd; i++ {
		if p, err = pularNome(r, p); err != nil {
			return nil, err
		}
		p += 4
	}
	out := []string{}
	for i := 0; i < an; i++ {
		if p, err = pularNome(r, p); err != nil {
			return nil, err
		}
		if p+10 > len(r) {
			return nil, errors.New("resposta DNS cortada")
		}
		t := binary.BigEndian.Uint16(r[p:])
		tam := int(binary.BigEndian.Uint16(r[p+8:]))
		p += 10
		if p+tam > len(r) {
			return nil, errors.New("resposta DNS cortada")
		}
		d := r[p : p+tam]
		p += tam
		if t != tipo {
			continue
		}
		switch t {
		case tipoA:
			if len(d) == 4 {
				out = append(out, net.IP(d).String())
			}
		case tipoTXT:
			var s []byte
			for j := 0; j < len(d); {
				n := int(d[j])
				if j+1+n > len(d) {
					break
				}
				s = append(s, d[j+1:j+1+n]...)
				j += 1 + n
			}
			out = append(out, string(s))
		default:
			out = append(out, nome)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("sem resposta")
	}
	return out, nil
}

// resolver: como o Resolver do Node (timeout 4 s, 2 tentativas por servidor).
func resolver(ctx context.Context, servidores []string, nome string, tipo uint16) ([]string, error) {
	var ultimo error = errors.New("sem servidores")
	for t := 0; t < 2; t++ {
		for _, s := range servidores {
			r, err := consultaUm(ctx, enderecoDNS(s, 53), nome, tipo)
			if err == nil {
				return r, nil
			}
			ultimo = err
			var ne net.Error
			if !errors.As(err, &ne) { // respondeu (sem o registro): não adianta tentar de novo
				return nil, err
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, ultimo
}

// Consultar pergunta direto a um servidor DNS (o da empresa ou um público). Erro = lista vazia.
func Consultar(ctx context.Context, servidores []string, nome, tipo string) []string {
	r, err := resolver(ctx, servidores, nome, tipos[tipo])
	if err != nil {
		return []string{}
	}
	return r
}

// DNSPublicos: os servidores públicos que o Let's Encrypt também enxerga.
func DNSPublicos() []string { return dnsPublicos() }

// dnsPublicos: variável para os testes não dependerem da internet.
var dnsPublicos = func() []string { return regras.RegrasDominio().DNSPublicos }

// ---------- Provedores: onde criar o registro ----------

// Provedor: DNS da empresa ou Cloudflare.
type Provedor interface {
	Descricao() string
	Apontar(ctx context.Context, nome, ip string, proxy bool) error
	// IncluirTxt devolve o que RemoverTxt precisa para apagar o registro.
	IncluirTxt(ctx context.Context, nome, valor string) (string, error)
	RemoverTxt(ctx context.Context, nome, id string) error
}

// DNSEmpresa: servidor DNS da empresa (Windows Server DNS, BIND...): atualização dinâmica direto no IP dele.
type DNSEmpresa struct {
	Servidor string
	Porta    int // 0 = 53
	Zona     string
	Tsig     *Tsig
}

func (e *DNSEmpresa) Descricao() string { return "servidor DNS " + e.Servidor }

func (e *DNSEmpresa) endereco() string { return enderecoDNS(e.Servidor, e.Porta) }

func (e *DNSEmpresa) zonaDe(ctx context.Context, nome string) (string, error) {
	if e.Zona != "" {
		return e.Zona, nil
	}
	partes := strings.Split(nome, ".")
	for i := 0; i < len(partes)-1; i++ {
		candidata := strings.Join(partes[i:], ".")
		if _, err := resolver(ctx, []string{e.endereco()}, candidata, tipoSOA); err == nil {
			return candidata, nil
		}
	}
	return "", fmt.Errorf("Não achei a zona de %s no servidor DNS %s. Informe a zona (por exemplo, empresa.com.br).", nome, e.Servidor)
}

func (e *DNSEmpresa) enviar(ctx context.Context, nome string, mudancas []Mudanca) error {
	z, err := e.zonaDe(ctx, nome)
	if err != nil {
		return err
	}
	msg := MensagemAtualizacao(z, mudancas, -1)
	if e.Tsig != nil {
		if msg, err = AssinarTsig(msg, *e.Tsig, 0); err != nil {
			return err
		}
	}
	r, err := trocarUDP(ctx, e.endereco(), msg, esperaAtualizacao)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return fmt.Errorf("O servidor DNS %s não respondeu.", e.Servidor)
		}
		return err
	}
	if rc := int(binary.BigEndian.Uint16(r[2:]) & 0xf); rc != 0 {
		texto, ok := regras.RegrasDominio().CodigosDNS[strconv.Itoa(rc)]
		if !ok {
			texto = "erro " + strconv.Itoa(rc)
		}
		return fmt.Errorf("Servidor DNS %s: %s.", e.Servidor, texto)
	}
	return nil
}

func (e *DNSEmpresa) Apontar(ctx context.Context, nome, ip string, _ bool) error {
	return e.enviar(ctx, nome, []Mudanca{{Acao: "trocar", Nome: nome, Tipo: "A", Valor: ip}})
}

func (e *DNSEmpresa) IncluirTxt(ctx context.Context, nome, valor string) (string, error) {
	return valor, e.enviar(ctx, nome, []Mudanca{{Acao: "incluir", Nome: nome, Tipo: "TXT", Valor: valor}})
}

func (e *DNSEmpresa) RemoverTxt(ctx context.Context, nome, valor string) error {
	return e.enviar(ctx, nome, []Mudanca{{Acao: "remover", Nome: nome, Tipo: "TXT", Valor: valor}})
}

// ---------- IPs desta máquina ----------

// IPDaMaquina: um IPv4 e o nome da placa de rede.
type IPDaMaquina struct{ IP, Rede string }

// IPsDaMaquina: os IPv4 que não são internos nem automáticos (169.254), para escolher para onde o nome aponta.
func IPsDaMaquina() []IPDaMaquina {
	out := []IPDaMaquina{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		ends, _ := i.Addrs()
		for _, a := range ends {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := n.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, IPDaMaquina{IP: ip.String(), Rede: i.Name})
		}
	}
	return out
}

// Esperas (variáveis para os testes encurtarem).
var (
	esperaConsulta    = 4 * time.Second
	esperaAtualizacao = 6 * time.Second
)
