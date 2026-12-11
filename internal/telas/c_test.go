package telas

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
)

// Telas de administração (sistemas, usuários, auditoria, configurações, backup), comparadas com a referência gerada
// pela versão em JavaScript (ferramentas/gerar-referencia-telas-c.mjs), com os dados de testdata/dados-c.

var (
	refCUma sync.Once
	refC    map[string]json.RawMessage
	dadosC  *banco.Dados
	agoraC  time.Time
	errC    error
	versaoC struct {
		Commit string
		Notas  []NotaVersao
	}
)

// usarDadosC troca D pelos dados destas telas durante o teste (e volta no fim).
func usarDadosC(t *testing.T) {
	t.Helper()
	refCUma.Do(func() {
		var b []byte
		if b, errC = os.ReadFile("testdata/referencia-c.json"); errC != nil {
			return
		}
		if errC = json.Unmarshal(b, &refC); errC != nil {
			return
		}
		var x struct{ Agora string }
		json.Unmarshal(b, &x)
		json.Unmarshal(b, &versaoC)
		agoraC, _ = time.Parse(time.RFC3339, x.Agora)
		dir, err := os.MkdirTemp("", "sonda-telas-c-")
		if errC = err; err != nil {
			return
		}
		copiar("testdata/dados-c", dir)
		dadosC, errC = banco.Abrir(dir)
	})
	if errC != nil {
		t.Fatal(errC)
	}
	antes, prefs := D, dadosC.Preferencias
	at, commit := Atualizacao(), Versao.Commit
	D, Versao.Commit = dadosC, versaoC.Commit
	MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo, e.Notas = nil, versaoC.Notas })
	t.Setenv("TZ", "Europe/Lisbon") // o fuso do servidor no gerador
	t.Cleanup(func() {
		D, Versao.Commit = antes, commit
		dadosC.Preferencias = prefs
		MudarAtualizacao(func(e *EstadoAtualizacao) { e.Ultimo, e.Notas = at.Ultimo, at.Notas })
	})
}

func jsC(t *testing.T, chave string, v any) {
	t.Helper()
	if err := json.Unmarshal(refC[chave], v); err != nil {
		t.Fatalf("%s: %v", chave, err)
	}
}

// ctxJS: o contexto como o gerador grava ({ u: id, ... }).
type ctxJS struct {
	U, Aviso, Erro, Alvo, Nome, Login, Papel, Email, NavegadorServidor string
	Form                                                               map[string]string
}

func (x ctxJS) ctx() *Ctx {
	u := x.U
	if u == "" {
		u = "u-admin"
	}
	return &Ctx{U: D.Usuario(u), CSRF: "tok", Aviso: x.Aviso, Erro: x.Erro, Alvo: x.Alvo, Nome: x.Nome, Login: x.Login, Papel: x.Papel, Email: x.Email,
		NavegadorServidor: x.NavegadorServidor, Form: x.Form, Agora: agoraC}
}

func usarPrefsC(t *testing.T, b json.RawMessage) {
	t.Helper()
	var p banco.Preferencias
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	D.Preferencias = p
}

func TestTelaSistemas(t *testing.T) {
	usarDadosC(t)
	var l []struct {
		Prefs json.RawMessage
		C     ctxJS
		IDs   []string
		Nomes map[string]string
		HTML  string
	}
	jsC(t, "sistemas", &l)
	for i, x := range l {
		usarPrefsC(t, x.Prefs)
		var ss []*banco.Sistema
		for _, id := range x.IDs {
			ss = append(ss, D.Sistema(id))
		}
		texto(t, "telaSistemas "+itoa(i), TelaSistemas(x.C.ctx(), ss, x.Nomes, todas()), x.HTML)
	}
	var f []struct {
		Prefs    json.RawMessage
		C        ctxJS
		ID       string
		Rascunho json.RawMessage
		HTML     string
	}
	jsC(t, "sistemaForm", &f)
	for i, x := range f {
		usarPrefsC(t, x.Prefs)
		var s *banco.Sistema
		if x.ID != "" {
			s = D.Sistema(x.ID)
		} else if len(x.Rascunho) > 0 && string(x.Rascunho) != "null" {
			s = &banco.Sistema{}
			if err := json.Unmarshal(x.Rascunho, s); err != nil {
				t.Fatal(err)
			}
		}
		rede := ""
		if s != nil {
			rede = s.Rede
		}
		html := strings.Replace(TelaSistemaForm(x.C.ctx(), s), "\n  "+campoRede(rede), "", 1) // campo novo da Sonda 2
		html = strings.Replace(html, dicaPaginaLogin, "Apague para desligar o login automático.", 1)
		texto(t, "telaSistemaForm "+itoa(i)+" "+x.ID, html, x.HTML)
	}
}

func TestTelaUsuarios(t *testing.T) {
	usarDadosC(t)
	var l []struct {
		Prefs     json.RawMessage
		C         ctxJS
		IDs       []string
		SenhaNova *SenhaProvisoria
		HTML      string
	}
	jsC(t, "usuarios", &l)
	for i, x := range l {
		usarPrefsC(t, x.Prefs)
		var us []*banco.Usuario
		for _, id := range x.IDs {
			us = append(us, D.Usuario(id))
		}
		texto(t, "telaUsuarios "+itoa(i), TelaUsuarios(x.C.ctx(), us, x.SenhaNova), x.HTML)
	}
}

type igJS struct {
	OK       bool
	Problema *string
	Em       *string
	Total    int64
	Antigos  int
	Desde    *string
	Ultimo   *struct {
		N int64
		H string
	}
}

func (x *igJS) conferencia() *banco.Conferencia {
	if x == nil {
		return nil
	}
	s := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	c := &banco.Conferencia{OK: x.OK, Problema: s(x.Problema), Em: s(x.Em), Total: x.Total, Antigos: x.Antigos, Desde: s(x.Desde)}
	if x.Ultimo != nil {
		c.UltimoN, c.UltimoH = x.Ultimo.N, x.Ultimo.H
	}
	return c
}

func TestTelaAuditoria(t *testing.T) {
	usarDadosC(t)
	var regs []banco.Registro
	jsC(t, "registros", &regs)
	var l []struct {
		Filtro    FiltroAuditoria
		Ig        *igJS
		C         ctxJS
		HTML      string
		Filtrados int
		Resumo    string
		Csv       string
	}
	jsC(t, "auditoria", &l)
	for i, x := range l {
		nome := "auditoria " + itoa(i)
		texto(t, nome, TelaAuditoria(x.C.ctx(), regs, OpcoesAuditoria{Filtro: x.Filtro, Usuarios: D.Usuarios, Integridade: x.Ig.conferencia()}), x.HTML)
		f := FiltrarAuditoria(regs, x.Filtro, D.Usuarios, agoraC)
		if len(f) != x.Filtrados {
			t.Errorf("%s: filtrou %d, JS %d", nome, len(f), x.Filtrados)
		}
		texto(t, nome+" resumo", ResumoFiltroAuditoria(x.Filtro, D.Usuarios), x.Resumo)
		texto(t, nome+" csv", AuditoriaCsv(f, D.Usuarios), x.Csv)
	}
	var h string
	jsC(t, "auditoriaVazia", &h)
	texto(t, "auditoria vazia", TelaAuditoria(ctxJS{}.ctx(), nil, OpcoesAuditoria{Usuarios: D.Usuarios}), h)
	jsC(t, "auditoriaVaziaFiltro", &h)
	texto(t, "auditoria vazia com filtro", TelaAuditoria(ctxJS{}.ctx(), nil, OpcoesAuditoria{Filtro: FiltroAuditoria{Periodo: "7d"}, Usuarios: D.Usuarios}), h)
}

func TestFalhasCsv(t *testing.T) {
	usarDadosC(t)
	var l []struct {
		Filtro    FiltroFalhas
		Base      string
		Varredura string
		Csv       string
	}
	jsC(t, "falhasCsv", &l)
	for i, x := range l {
		var v *banco.Varredura
		if x.Varredura != "" {
			v = D.Varreduras[x.Varredura]
		}
		texto(t, "falhasCsv "+itoa(i), FalhasCsv(OpcoesFalhasCsv{Sistemas: D.Sistemas, Lista: todas(), Base: x.Base, Varredura: v, Filtro: x.Filtro}, agoraC), x.Csv)
	}
}

func TestTelaConfiguracoes(t *testing.T) {
	usarDadosC(t)
	var l []struct {
		Prefs  json.RawMessage
		C      ctxJS
		Resumo ResumoConfiguracoes
		HTML   string
	}
	jsC(t, "configuracoes", &l)
	for i, x := range l {
		usarPrefsC(t, x.Prefs)
		texto(t, "telaConfiguracoes "+itoa(i), TelaConfiguracoes(x.C.ctx(), x.Resumo), x.HTML)
	}
}

func TestTelaBackup(t *testing.T) {
	usarDadosC(t)
	var l []struct {
		C ctxJS
		O struct {
			B         *banco.Backup
			Guardados []struct {
				Nome    string
				Tamanho int64
				Em      time.Time
			}
			Pasta, Antes  string
			Inicializador bool
			Rodando       int
			Minimo        int
		}
		HTML string
	}
	jsC(t, "backup", &l)
	for i, x := range l {
		o := OpcoesBackup{B: x.O.B, Pasta: x.O.Pasta, Antes: x.O.Antes, Inicializador: x.O.Inicializador, Rodando: x.O.Rodando, Minimo: x.O.Minimo}
		for _, g := range x.O.Guardados {
			o.Guardados = append(o.Guardados, banco.BackupGuardado{Nome: g.Nome, Tamanho: g.Tamanho, Em: g.Em})
		}
		texto(t, "telaBackup "+itoa(i), TelaBackup(x.C.ctx(), o), x.HTML)
	}
	var r []struct {
		R    Restaurado
		HTML string
	}
	jsC(t, "restaurando", &r)
	for i, x := range r {
		texto(t, "telaRestaurando "+itoa(i), TelaRestaurando(x.R), x.HTML)
	}
}
