package telas

import (
	"strconv"
	"strings"
	"time"
)

// ---------- Diário da varredura (o que ela está fazendo agora) ----------

// LinhaDiario: uma requisição (Metodo, URL, Status, Ms) ou uma etapa nova (Fase).
type LinhaDiario struct {
	Em     time.Time
	Fase   string
	Metodo string
	URL    string
	Status int // 0 = sem resposta
	Ms     int
}

// DiarioDe: as linhas da varredura em andamento (mais antigas primeiro) e o total de requisições. O servidor liga.
var DiarioDe func(id string) ([]LinhaDiario, int)

// NomeDaFase: o nome da etapa, sem o detalhe que muda a cada passo.
func NomeDaFase(f string) string { return lerFase(f).Nome }

const diarioNaTela = 60

func diarioStatus(s int) string {
	switch {
	case s == 0:
		return `<span class="diario-status diario-status--erro" title="Sem resposta">—</span>`
	case s >= 500:
		return `<span class="diario-status diario-status--erro">` + strconv.Itoa(s) + `</span>`
	case s >= 400:
		return `<span class="diario-status diario-status--aviso">` + strconv.Itoa(s) + `</span>`
	case s >= 300:
		return `<span class="diario-status diario-status--redir">` + strconv.Itoa(s) + `</span>`
	}
	return `<span class="diario-status">` + strconv.Itoa(s) + `</span>`
}

// diarioHTML: o quadro da tela de andamento ("" se não há diário, como nos testes e nas varreduras antigas).
func diarioHTML(id string) string {
	if DiarioDe == nil {
		return ""
	}
	linhas, total := DiarioDe(id)
	if len(linhas) == 0 {
		return ""
	}
	var b strings.Builder
	n := 0
	for i := len(linhas) - 1; i >= 0 && n < diarioNaTela; i-- {
		l := linhas[i]
		hora := `<time class="diario-hora" datetime="` + l.Em.UTC().Format(time.RFC3339) + `">` + l.Em.Local().Format("15:04:05") + `</time>`
		if l.Fase != "" {
			b.WriteString(`<li class="diario-linha diario-linha--etapa">` + hora + `<span class="diario-etapa">` + Esc(l.Fase) + `</span></li>`)
		} else {
			b.WriteString(`<li class="diario-linha">` + hora + diarioStatus(l.Status) + `<span class="diario-metodo">` + Esc(l.Metodo) + `</span><span class="diario-url">` + Esc(l.URL) + `</span><span class="diario-ms">` + strconv.Itoa(l.Ms) + ` ms</span></li>`)
		}
		n++
	}
	return `<section class="secao diario" aria-labelledby="t-diario">
  <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-diario">O que está fazendo agora</h2><span class="minimo texto-3">` + dMilhar(total) + ` ` + dSe(total == 1, "requisição", "requisições") + ` até agora · mais recentes primeiro</span></div>
  <ol class="diario-lista" reversed>` + b.String() + `</ol>
  <p class="minimo texto-3 mt-2">Senhas e tokens no endereço aparecem como ***. Este registro só existe enquanto a varredura roda.</p>
</section>`
}
