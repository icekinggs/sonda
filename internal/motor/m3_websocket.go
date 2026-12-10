package motor

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Cliente WebSocket mínimo (RFC 6455), só o que o protocolo de depuração do navegador precisa:
// mensagens de texto, fragmentos, ping/pong e fechamento. Sem extensões nem compressão.

const m3MaxMensagem = 64 << 20 // o HTML montado vem inteiro numa mensagem; 64 MB é folga de sobra

type m3WebSocket struct {
	con    net.Conn
	ler    *bufio.Reader
	escMu  sync.Mutex
	fechou sync.Once
}

// m3ConectarWebSocket abre a conexão ws:// (só ws: o navegador escuta em 127.0.0.1).
func m3ConectarWebSocket(endereco string, prazo time.Duration) (*m3WebSocket, error) {
	u, err := url.Parse(endereco)
	if err != nil || u.Scheme != "ws" {
		return nil, fmt.Errorf("endereço de depuração inválido: %q", endereco)
	}
	con, err := net.DialTimeout("tcp", u.Host, prazo)
	if err != nil {
		return nil, err
	}
	_ = con.SetDeadline(time.Now().Add(prazo))
	var k [16]byte
	_, _ = rand.Read(k[:])
	chave := base64.StdEncoding.EncodeToString(k[:])
	caminho := u.RequestURI()
	pedido := "GET " + caminho + " HTTP/1.1\r\nHost: " + u.Host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + chave + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(con, pedido); err != nil {
		con.Close()
		return nil, err
	}
	ler := bufio.NewReaderSize(con, 64<<10)
	resp, err := http.ReadResponse(ler, &http.Request{Method: "GET"})
	if err != nil {
		con.Close()
		return nil, err
	}
	resp.Body.Close()
	h := sha1.Sum([]byte(chave + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(h[:]) {
		con.Close()
		return nil, fmt.Errorf("o navegador recusou a conexão (HTTP %d)", resp.StatusCode)
	}
	_ = con.SetDeadline(time.Time{})
	return &m3WebSocket{con: con, ler: ler}, nil
}

// quadro escreve um quadro com máscara (obrigatória do lado do cliente).
func (w *m3WebSocket) quadro(op byte, dados []byte) error {
	w.escMu.Lock()
	defer w.escMu.Unlock()
	cab := []byte{0x80 | op}
	n := len(dados)
	switch {
	case n < 126:
		cab = append(cab, 0x80|byte(n))
	case n <= 0xFFFF:
		cab = append(cab, 0x80|126, byte(n>>8), byte(n))
	default:
		cab = append(cab, 0x80|127)
		cab = binary.BigEndian.AppendUint64(cab, uint64(n))
	}
	var m [4]byte
	_, _ = rand.Read(m[:])
	cab = append(cab, m[:]...)
	corpo := make([]byte, n)
	for i, b := range dados {
		corpo[i] = b ^ m[i%4]
	}
	_ = w.con.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_, err := w.con.Write(append(cab, corpo...))
	return err
}

// Enviar manda uma mensagem de texto.
func (w *m3WebSocket) Enviar(texto []byte) error { return w.quadro(0x1, texto) }

// Receber devolve a próxima mensagem de texto ou binária (junta os fragmentos; responde ping).
func (w *m3WebSocket) Receber() ([]byte, error) {
	var msg []byte
	for {
		var cab [2]byte
		if _, err := io.ReadFull(w.ler, cab[:]); err != nil {
			return nil, err
		}
		fim, op := cab[0]&0x80 != 0, cab[0]&0x0F
		n := uint64(cab[1] & 0x7F)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.ler, b[:]); err != nil {
				return nil, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.ler, b[:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		var mascara []byte
		if cab[1]&0x80 != 0 {
			mascara = make([]byte, 4)
			if _, err := io.ReadFull(w.ler, mascara); err != nil {
				return nil, err
			}
		}
		if n > m3MaxMensagem || uint64(len(msg))+n > m3MaxMensagem {
			return nil, errors.New("mensagem grande demais do navegador")
		}
		dados := make([]byte, n)
		if _, err := io.ReadFull(w.ler, dados); err != nil {
			return nil, err
		}
		for i := range dados {
			if mascara != nil {
				dados[i] ^= mascara[i%4]
			}
		}
		switch op {
		case 0x8: // fechamento
			_ = w.quadro(0x8, nil)
			return nil, io.EOF
		case 0x9: // ping
			if err := w.quadro(0xA, dados); err != nil {
				return nil, err
			}
			continue
		case 0xA: // pong
			continue
		}
		msg = append(msg, dados...)
		if fim {
			return msg, nil
		}
	}
}

// Fechar encerra a conexão (pode ser chamado mais de uma vez).
func (w *m3WebSocket) Fechar() {
	// Sem o quadro de fechamento: logo depois o processo do navegador morre, e esperar por ele só atrasaria.
	w.fechou.Do(func() { _ = w.con.Close() })
}
