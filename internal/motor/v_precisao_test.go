package motor

// Precisão (2.1): confirmação antes de relatar, página "não encontrado" disfarçada, firewall que barra os testes.

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icekinggs/sonda/internal/regras"
)

func vHtml(w http.ResponseWriter, status int, corpo string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write([]byte("<!doctype html><html><head><title>t</title></head><body>" + corpo + "</body></html>"))
}

// Site que devolve 200 e "conteúdo de .env" para qualquer endereço e lista "pasta" em qualquer caminho:
// nada disso pode virar falha.
func TestVPrecisaoNaoEncontradoDisfarcado(t *testing.T) {
	if testing.Short() {
		t.Skip("varredura")
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			vHtml(w, 200, `<a href="/docs/">docs</a>`)
		case strings.HasSuffix(r.URL.Path, "/"):
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><head><title>Index of /` + r.URL.Path + `</title></head><body>x</body></html>`))
		default:
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("APP_KEY=qualquer\nDB_PASSWORD=x\n"))
		}
	}))
	defer site.Close()
	r := vVarrer(t, OpcoesVarrer{Alvo: site.URL + "/", MaxPaginas: 5})
	for _, a := range r.Achados {
		if a.ID == "arquivo_sensivel" || a.ID == "listagem_diretorio" {
			t.Errorf("acusou %s em site que responde igual para tudo: %s", a.ID, a.URL)
		}
	}
	if r.Precisao == nil || r.Precisao.Descartados == 0 {
		t.Errorf("os alarmes descartados entram na contagem: %+v", r.Precisao)
	}
}

// Firewall que barra todo teste de ataque: o relatório avisa que está incompleto e diz qual firewall.
func TestVPrecisaoFirewall(t *testing.T) {
	if testing.Short() {
		t.Skip("varredura")
	}
	suspeito := regexp.MustCompile(`['"<>;|$` + "`" + `]|(?i)sleep|select|\.\./|http`)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cf-Ray", "8f00000000000000-GRU")
		if suspeito.MatchString(r.URL.RawQuery) || suspeito.MatchString(strings.ReplaceAll(r.URL.Query().Encode(), "+", " ")) {
			vHtml(w, 403, "Attention Required! | Cloudflare. Sorry, you have been blocked")
			return
		}
		links := ""
		for i := 0; i < 6; i++ {
			links += `<a href="/item?id=` + strconv.Itoa(i) + `&cor=azul">i</a>`
		}
		vHtml(w, 200, "Página com conteúdo normal. "+links)
	}))
	defer site.Close()
	r := vVarrer(t, OpcoesVarrer{Alvo: site.URL + "/", MaxPaginas: 10})
	a := vUm(r.Achados, "testes_bloqueados")
	if a == nil {
		t.Fatalf("deveria avisar que o firewall barrou os testes; precisão %+v achados %v", r.Precisao, r.Achados)
	}
	if !strings.Contains(a.Evidencia, "Cloudflare") || a.Certeza != regras.CertezaConfirmada {
		t.Errorf("evidência/certeza: %q %q", a.Evidencia, a.Certeza)
	}
	if r.Precisao == nil || r.Precisao.Bloqueados == 0 || r.Precisao.Firewall != "Cloudflare" {
		t.Errorf("contagem: %+v", r.Precisao)
	}
}

// Lentidão que acontece uma vez só (rede, servidor ocupado) não vira SQL Injection por tempo.
func TestVPrecisaoTempoNaoRepete(t *testing.T) {
	if testing.Short() {
		t.Skip("varredura com espera real")
	}
	var usou atomic.Bool
	reTempo := regexp.MustCompile(`(?i)sleep\((\d+)\)|pg_sleep\((\d+)\)|delay '0:0:(\d+)'`)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			vHtml(w, 200, `<a href="/lento?id=1">x</a>`)
			return
		}
		if m := reTempo.FindStringSubmatch(r.URL.Query().Get("id")); m != nil && m[0] != "" && !usou.Load() {
			n, _ := strconv.Atoi(m[1] + m[2] + m[3])
			if n > 0 {
				usou.Store(true)
				time.Sleep(time.Duration(n) * time.Second)
			}
		}
		vHtml(w, 200, "ok")
	}))
	defer site.Close()
	r := vVarrer(t, OpcoesVarrer{Alvo: site.URL + "/", MaxPaginas: 3})
	if vUm(r.Achados, "sqli_cego") != nil {
		t.Error("atraso que não se repete não pode virar falha")
	}
	if !usou.Load() {
		t.Fatal("o teste por tempo nem rodou")
	}
	if r.Precisao == nil || r.Precisao.Descartados == 0 {
		t.Errorf("o alarme descartado entra na contagem: %+v", r.Precisao)
	}
}
