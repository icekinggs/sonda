package motor

// ---------- Navegador sem janela (Edge ou Chrome), para sistemas em React, Angular, Vue... ----------
//
// Parte M3 do motor (a do navegador no scanner.js). O conhecimento (onde o navegador fica, argumentos,
// sinais de SPA, scripts injetados, tempos) está em regras/padrao/navegador.json; aqui só o motor.
//
// API exportada:
//
//	AcharNavegador() string                                   // caminho do Edge/Chrome; "" = nenhum (respeita SONDA_NAVEGADOR)
//	EhSPA(corpo string) bool                                  // a página parece montada por JavaScript
//	AbrirNavegador(ctx, inseguro bool) (*Navegador, error)    // abre sem janela e conecta (CDP); sempre chame Fechar
//	  (*Navegador).Comando(ctx, metodo, params) (json.RawMessage, error)
//	  (*Navegador).Avaliar(ctx, expr) json.RawMessage          // valor da expressão; nil se falhou
//	  (*Navegador).AvaliarTexto(ctx, expr) string
//	  (*Navegador).EsperarCarga(ctx, acao, limite)             // faz a ação e espera a página carregar
//	  (*Navegador).AoEvento(func(EventoNavegador))             // eventos da aba
//	  (*Navegador).SemSandbox() bool
//	  (*Navegador).Fechar()                                    // mata o navegador e os filhos e apaga o perfil
//	Navegar(ctx, OpcoesNavegar) ResultadoNavegar              // visita páginas e devolve links, HTML montado e chamadas de API
//	LoginNavegador(ctx, OpcoesLoginNavegador) (ResultadoLoginNavegador, error) // login por SSO; erro só se cancelado
//
// Erros com mensagem pronta para a tela são *ErroNavegador (o "simples" do JavaScript).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

// ErroNavegador: erro com a mensagem já pronta para mostrar (sem prefixo técnico).
type ErroNavegador struct{ Msg string }

func (e *ErroNavegador) Error() string { return e.Msg }

// AcharNavegador: o caminho da variável de ambiente (SONDA_NAVEGADOR), ou o primeiro Edge/Chrome instalado; "" = nenhum.
func AcharNavegador() string {
	rn := regras.Navegador()
	if rn.VariavelAmbiente != "" {
		if v := os.Getenv(rn.VariavelAmbiente); v != "" {
			return v
		}
	}
	for _, c := range rn.CaminhosPara(runtime.GOOS) {
		p := c.Caminho
		if c.Variavel != "" {
			base := os.Getenv(c.Variavel)
			if base == "" {
				continue
			}
			p = filepath.Join(base, p)
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// EhSPA: a página tem sinais de ser montada por JavaScript (React, Angular, Vue, Next, Nuxt).
func EhSPA(corpo string) bool { return regras.Navegador().ReSPA().MatchString(corpo) }

// EventoNavegador: um evento do protocolo de depuração (ex.: Network.requestWillBeSent).
type EventoNavegador struct {
	Metodo string
	Params json.RawMessage
	Sessao string
}

type m3Resposta struct {
	resultado json.RawMessage
	err       error
}

// Navegador: o navegador aberto, com uma aba pronta para usar.
type Navegador struct {
	rn         *regras.RegrasNavegador
	cmd        *exec.Cmd
	grupo      *m3Grupo
	saiu       chan struct{}
	perfil     string
	semSandbox bool
	ws         *m3WebSocket
	sessao     string

	mu        sync.Mutex
	seq       int64
	pendentes map[int64]chan m3Resposta
	eventos   []func(EventoNavegador)
	carga     chan struct{}
	caiu      chan struct{} // fechado quando a conexão cai
	fechar    sync.Once
}

func m3Dormir(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func m3Ms(ms int) time.Duration { return time.Duration(ms) * time.Millisecond }

// AbrirNavegador abre o navegador sem janela e conecta pelo protocolo de depuração (CDP).
// Quem chama tem de chamar Fechar (de preferência com defer), inclusive se der erro depois.
func AbrirNavegador(ctx context.Context, inseguro bool) (n *Navegador, err error) {
	exe := AcharNavegador()
	if exe == "" {
		return nil, &ErroNavegador{"Nenhum navegador (Edge ou Chrome) encontrado no servidor da Sonda."}
	}
	rn := regras.Navegador()
	m3ApagarPerfisEsquecidos(rn)
	pasta, err := os.MkdirTemp("", rn.PrefixoPerfil+"*")
	if err != nil {
		return nil, err
	}
	n = &Navegador{rn: rn, perfil: pasta, pendentes: map[int64]chan m3Resposta{}, caiu: make(chan struct{})}
	// Se der erro ou pânico daqui em diante, o navegador morre e o perfil some.
	ok := false
	defer func() {
		if !ok {
			n.Fechar()
		}
	}()

	args := make([]string, 0, len(rn.Argumentos))
	for _, a := range rn.Argumentos {
		args = append(args, strings.ReplaceAll(a, "{perfil}", pasta))
	}
	// Primeiro com a sandbox do navegador. No Linux, se o sistema não deixar (serviço, root, AppArmor), tenta sem ela.
	porta, err := n.abrirProcesso(ctx, exe, args)
	if err != nil {
		return nil, err
	}
	if porta == "" && slices.Contains(rn.SemSandbox.Sistemas, runtime.GOOS) {
		n.semSandbox = true
		if porta, err = n.abrirProcesso(ctx, exe, append(slices.Clone(rn.SemSandbox.Argumentos), args...)); err != nil {
			return nil, err
		}
	}
	if porta == "" {
		return nil, &ErroNavegador{"O navegador não abriu."}
	}

	// Endereço do WebSocket do navegador. Cliente sem proxy: é a própria máquina.
	cli := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: m3Ms(rn.Tempos.ComandoMs)}
	pedido, _ := http.NewRequestWithContext(ctx, "GET", strings.ReplaceAll(rn.EnderecoVersao, "{porta}", porta), nil)
	resp, err := cli.Do(pedido)
	if err != nil {
		return nil, err
	}
	var versao struct {
		WS string `json:"webSocketDebuggerUrl"`
	}
	err = json.NewDecoder(resp.Body).Decode(&versao)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if n.ws, err = m3ConectarWebSocket(versao.WS, m3Ms(rn.Tempos.ComandoMs)); err != nil {
		return nil, errors.New("não conectou no navegador")
	}
	go n.ler()

	var alvo struct {
		TargetID string `json:"targetId"`
	}
	if err := n.comandoEm(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &alvo); err != nil {
		return nil, err
	}
	var sessao struct {
		SessionID string `json:"sessionId"`
	}
	if err := n.comandoEm(ctx, "", "Target.attachToTarget", map[string]any{"targetId": alvo.TargetID, "flatten": true}, &sessao); err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.sessao = sessao.SessionID
	n.mu.Unlock()
	for _, m := range []string{"Page.enable", "Network.enable"} {
		if _, err := n.Comando(ctx, m, nil); err != nil {
			return nil, err
		}
	}
	if inseguro {
		if _, err := n.Comando(ctx, "Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}); err != nil {
			return nil, err
		}
	}
	ok = true
	return n, nil
}

// m3ApagarPerfisEsquecidos: se a Sonda caiu com o navegador aberto, o perfil temporário ficou. O navegador
// morreu junto (job do Windows, Pdeathsig no Linux); a pasta é apagada na próxima vez, quando já é velha.
func m3ApagarPerfisEsquecidos(rn *regras.RegrasNavegador) {
	if rn.Tempos.PerfilEsquecido <= 0 || rn.PrefixoPerfil == "" {
		return
	}
	l, _ := filepath.Glob(filepath.Join(os.TempDir(), rn.PrefixoPerfil+"*"))
	for _, p := range l {
		if st, err := os.Stat(p); err == nil && st.IsDir() && time.Since(st.ModTime()) > time.Duration(rn.Tempos.PerfilEsquecido)*time.Hour {
			_ = os.RemoveAll(p)
		}
	}
}

// abrirProcesso abre o navegador e espera ele gravar a porta de depuração. "" = não abriu (o processo já foi morto).
func (n *Navegador) abrirProcesso(ctx context.Context, exe string, args []string) (string, error) {
	cmd := exec.Command(exe, args...)
	cmd.Env = os.Environ()
	if os.Getenv("HOME") == "" {
		cmd.Env = append(cmd.Env, "HOME="+n.perfil)
	}
	m3Preparar(cmd)
	if err := cmd.Start(); err != nil {
		return "", nil
	}
	saiu := make(chan struct{})
	n.mu.Lock()
	n.cmd, n.grupo, n.saiu = cmd, m3Agrupar(cmd.Process), saiu
	n.mu.Unlock()
	go func() { _ = cmd.Wait(); close(saiu) }()

	t := n.rn.Tempos
	for i := 0; i < t.AbrirTentativas; i++ {
		select {
		case <-saiu:
			i = t.AbrirTentativas
			continue
		default:
		}
		if b, err := os.ReadFile(filepath.Join(n.perfil, n.rn.ArquivoPorta)); err == nil {
			if p := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0]); p != "" {
				return p, nil
			}
		}
		if err := m3Dormir(ctx, m3Ms(t.AbrirIntervaloMs)); err != nil {
			n.matarProcesso()
			return "", err
		}
	}
	n.matarProcesso()
	return "", nil
}

// matarProcesso mata o navegador atual (e os filhos) e espera ele sair.
func (n *Navegador) matarProcesso() {
	n.mu.Lock()
	cmd, grupo, saiu := n.cmd, n.grupo, n.saiu
	n.cmd, n.grupo, n.saiu = nil, nil, nil
	n.mu.Unlock()
	if cmd == nil {
		return
	}
	grupo.Matar(cmd.Process)
	select {
	case <-saiu:
	case <-time.After(10 * time.Second):
	}
}

// ler recebe as mensagens do navegador: respostas vão para quem pediu; o resto são eventos.
func (n *Navegador) ler() {
	var errFinal error
	defer func() {
		n.mu.Lock()
		for id, ch := range n.pendentes {
			ch <- m3Resposta{err: fmt.Errorf("a conexão com o navegador caiu (%v)", errFinal)}
			delete(n.pendentes, id)
		}
		n.mu.Unlock()
		close(n.caiu)
	}()
	for {
		msg, err := n.ws.Receber()
		if err != nil {
			errFinal = err
			return
		}
		var m struct {
			ID     int64           `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
			Method    string          `json:"method"`
			Params    json.RawMessage `json:"params"`
			SessionID string          `json:"sessionId"`
		}
		if json.Unmarshal(msg, &m) != nil {
			continue
		}
		n.mu.Lock()
		if ch, ok := n.pendentes[m.ID]; m.ID != 0 && ok {
			delete(n.pendentes, m.ID)
			n.mu.Unlock()
			if m.Error != nil {
				ch <- m3Resposta{err: errors.New(m.Error.Message)}
			} else {
				ch <- m3Resposta{resultado: m.Result}
			}
			continue
		}
		if m.Method == "Page.loadEventFired" && m.SessionID == n.sessao && n.carga != nil {
			close(n.carga)
			n.carga = nil
		}
		ouvintes := slices.Clone(n.eventos)
		n.mu.Unlock()
		if m.Method != "" {
			ev := EventoNavegador{Metodo: m.Method, Params: m.Params, Sessao: m.SessionID}
			for _, f := range ouvintes {
				f(ev)
			}
		}
	}
}

// comandoEm manda um comando (sessao "" = ao navegador) e decodifica a resposta em saida (se não for nil).
func (n *Navegador) comandoEm(ctx context.Context, sessao, metodo string, params any, saida any) error {
	if params == nil {
		params = map[string]any{}
	}
	ch := make(chan m3Resposta, 1)
	n.mu.Lock()
	n.seq++
	id := n.seq
	n.pendentes[id] = ch
	n.mu.Unlock()
	cancelar := func() {
		n.mu.Lock()
		delete(n.pendentes, id)
		n.mu.Unlock()
	}
	pedido := map[string]any{"id": id, "method": metodo, "params": params}
	if sessao != "" {
		pedido["sessionId"] = sessao
	}
	b, err := json.Marshal(pedido)
	if err != nil {
		cancelar()
		return err
	}
	select {
	case <-n.caiu:
		cancelar()
		return errors.New("a conexão com o navegador caiu")
	default:
	}
	if err := n.ws.Enviar(b); err != nil {
		cancelar()
		return err
	}
	prazo := time.NewTimer(m3Ms(n.rn.Tempos.ComandoMs))
	defer prazo.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return r.err
		}
		if saida != nil && len(r.resultado) > 0 {
			return json.Unmarshal(r.resultado, saida)
		}
		return nil
	case <-prazo.C:
		cancelar()
		return errors.New("o navegador não respondeu: " + metodo)
	case <-ctx.Done():
		cancelar()
		return ctx.Err()
	}
}

// Comando manda um comando à aba e devolve o resultado cru.
func (n *Navegador) Comando(ctx context.Context, metodo string, params any) (json.RawMessage, error) {
	var r json.RawMessage
	err := n.comandoEm(ctx, n.sessao, metodo, params, &r)
	return r, err
}

// Avaliar roda a expressão JavaScript na página e devolve o valor (nil se falhou).
func (n *Navegador) Avaliar(ctx context.Context, expr string) json.RawMessage {
	var r struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	if n.comandoEm(ctx, n.sessao, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, &r) != nil {
		return nil
	}
	return r.Result.Value
}

// AvaliarTexto: Avaliar de uma expressão que devolve texto ("" se não for texto).
func (n *Navegador) AvaliarTexto(ctx context.Context, expr string) string {
	var s string
	if v := n.Avaliar(ctx, expr); v != nil {
		_ = json.Unmarshal(v, &s)
	}
	return s
}

// EsperarCarga faz a ação (navegar, clicar) e espera a página carregar, no máximo o limite.
// Se a ação falhar, não espera.
func (n *Navegador) EsperarCarga(ctx context.Context, acao func() error, limite time.Duration) {
	ch := make(chan struct{})
	n.mu.Lock()
	n.carga = ch
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		if n.carga == ch {
			n.carga = nil
		}
		n.mu.Unlock()
	}()
	if acao() != nil {
		return
	}
	t := time.NewTimer(limite)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	case <-ctx.Done():
	case <-n.caiu:
	}
}

// AoEvento registra quem recebe os eventos. A função roda na leitura das mensagens: tem de ser rápida e
// não pode mandar comandos ao navegador.
func (n *Navegador) AoEvento(f func(EventoNavegador)) {
	n.mu.Lock()
	n.eventos = append(n.eventos, f)
	n.mu.Unlock()
}

// Sessao: a sessão da aba (para filtrar eventos).
func (n *Navegador) Sessao() string { return n.sessao }

// SemSandbox: o navegador só abriu sem a sandbox (o servidor não permitiu).
func (n *Navegador) SemSandbox() bool { return n.semSandbox }

// Fechar desconecta, mata o navegador (e os filhos) e apaga o perfil temporário. Pode ser chamado mais de uma vez.
func (n *Navegador) Fechar() {
	n.fechar.Do(func() {
		if n.ws != nil {
			n.ws.Fechar()
		}
		n.matarProcesso()
		if n.perfil == "" {
			return
		}
		// No Windows os arquivos do perfil ficam presos por um instante depois que o processo sai.
		for i := 0; i < 20; i++ {
			if os.RemoveAll(n.perfil) == nil {
				return
			}
			time.Sleep(m3Ms(n.rn.Tempos.FecharMs) / 2)
		}
	})
}
