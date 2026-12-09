package telas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/icekinggs/sonda/internal/banco"
	"github.com/icekinggs/sonda/internal/regras"
)

// ---------- Integrações (CI/CD) ----------

// ContagemOrdenada: { gravidade: n } com as chaves na ordem das gravidades das regras (como o JSON do JavaScript).
type ContagemOrdenada struct {
	Ordem []string
	N     map[string]int
}

func (x ContagemOrdenada) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range x.Ordem {
		if i > 0 {
			b.WriteByte(',')
		}
		kb, err := JSONComoJS(k)
		if err != nil {
			return nil, err
		}
		b.Write(kb)
		fmt.Fprintf(&b, ":%d", x.N[k])
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ResultadoAPI: o resultado de uma varredura para o pipeline (GET /api/varreduras/<id>).
// Grave com JSONComoJS para sair igual ao JavaScript.
type ResultadoAPI struct {
	ID        string           `json:"id"`
	Sistema   string           `json:"sistema"`
	SistemaID string           `json:"sistemaId"`
	Alvo      string           `json:"alvo"`
	Situacao  string           `json:"situacao"`
	Fase      *string          `json:"fase"`
	Inicio    string           `json:"inicio"`
	Fim       *string          `json:"fim"`
	Erro      *string          `json:"erro"`
	Abertas   ContagemOrdenada `json:"abertas"`
	Nota      *string          `json:"nota"`
	Relatorio string           `json:"relatorio"`
	Sarif     string           `json:"sarif"`
	FalharEm  *string          `json:"falharEm,omitempty"`
	Aprovada  *bool            `json:"aprovada,omitempty"`
	Motivo    *string          `json:"motivo,omitempty"`
}

func dNulo(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ResultadoApi: contagem das falhas abertas e se passou no corte pedido (falharEm: gravidade; "" = sem corte).
func ResultadoApi(v *banco.Varredura, falharEm, base string, agora time.Time) ResultadoAPI {
	grupos := Agrupar(abertos(v))
	sevs := regras.Atual().Gravidades
	n := map[string]int{}
	for _, s := range sevs {
		n[s] = 0
	}
	for _, g := range grupos {
		if _, ok := n[g.Info.Sev]; ok {
			n[g.Info.Sev]++
		}
	}
	r := ResultadoAPI{ID: v.ID, Sistema: v.Sistema, SistemaID: v.SistemaID, Alvo: v.Alvo, Situacao: v.Situacao, Fase: dNulo(v.Fase), Inicio: v.Inicio,
		Fim: dNulo(v.Fim), Erro: dNulo(v.Erro), Abertas: ContagemOrdenada{Ordem: sevs, N: n},
		Relatorio: base + "/varreduras/" + v.ID, Sarif: base + "/api/varreduras/" + v.ID + "/sarif"}
	if v.Situacao == "concluída" {
		l := NotaDe(v, agora).Letra
		r.Nota = &l
	}
	corte, temCorte := nivelSev[falharEm]
	if temCorte && v.Situacao != "rodando" {
		acima := 0
		for _, g := range grupos {
			if x, ok := nivelSev[g.Info.Sev]; ok && x >= corte {
				acima++
			}
		}
		aprovada := v.Situacao == "concluída" && acima == 0
		motivo := ""
		if v.Situacao != "concluída" {
			motivo = "A varredura terminou como " + v.Situacao + "."
		} else if acima > 0 {
			motivo = itoa(acima) + " " + dSe(acima == 1, "falha aberta", "falhas abertas") + " de gravidade " + falharEm + " ou maior."
		}
		r.FalharEm, r.Aprovada, r.Motivo = &falharEm, &aprovada, &motivo
	}
	return r
}

// ---------- SARIF 2.1.0: o formato que o GitHub, o Azure DevOps e o GitLab leem ----------
// O mapeamento da gravidade para o nível e a nota do SARIF é do formato (security-severity do GitHub).

var dSarifNivel = map[string]string{"crítica": "error", "alta": "error", "média": "warning", "baixa": "note", "info": "note"}
var dSarifNota = map[string]string{"crítica": "9.5", "alta": "8.0", "média": "5.5", "baixa": "3.0", "info": "0.0"}

type SarifTexto struct {
	Text string `json:"text"`
}

type SarifRegra struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	ShortDescription     SarifTexto `json:"shortDescription"`
	FullDescription      SarifTexto `json:"fullDescription"`
	Help                 SarifTexto `json:"help"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties struct {
		SecuritySeverity string   `json:"security-severity"`
		Tags             []string `json:"tags"`
	} `json:"properties"`
}

type SarifLocal struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
	LogicalLocations []SarifLocalLogico `json:"logicalLocations,omitempty"`
}

type SarifLocalLogico struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type SarifSupressao struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type SarifResultado struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             SarifTexto        `json:"message"`
	Locations           []SarifLocal      `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          struct {
		Gravidade  string `json:"gravidade"`
		Tratamento string `json:"tratamento,omitempty"`
	} `json:"properties"`
	Suppressions []SarifSupressao `json:"suppressions,omitempty"`
}

type SarifExecucao struct {
	Tool struct {
		Driver struct {
			Name            string       `json:"name"`
			SemanticVersion string       `json:"semanticVersion,omitempty"`
			InformationURI  string       `json:"informationUri"`
			Rules           []SarifRegra `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	AutomationDetails struct {
		ID string `json:"id"`
	} `json:"automationDetails"`
	Invocations []struct {
		ExecutionSuccessful bool   `json:"executionSuccessful"`
		StartTimeUtc        string `json:"startTimeUtc"`
		EndTimeUtc          string `json:"endTimeUtc,omitempty"`
	} `json:"invocations"`
	Properties struct {
		Sistema   string `json:"sistema"`
		Alvo      string `json:"alvo"`
		Relatorio string `json:"relatorio"`
	} `json:"properties"`
	Results []SarifResultado `json:"results"`
}

// Sarif: o documento SARIF. Grave com JSONComoJS para sair igual ao JavaScript.
type Sarif struct {
	Schema  string          `json:"$schema"`
	Version string          `json:"version"`
	Runs    []SarifExecucao `json:"runs"`
}

// dPaginaProjeto: a página do projeto no GitHub (informationUri do SARIF).
const dPaginaProjeto = "https://github.com/icekinggs/sonda"

var dNaoAlfaNum = regexp.MustCompile(`[^A-Za-z0-9]+`)

// dTags: o [].concat(info.tags || []) do JavaScript.
func dTags(t any) []string {
	switch x := t.(type) {
	case nil:
		return nil
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	case []string:
		return x
	case []any:
		var l []string
		for _, e := range x {
			l = append(l, fmt.Sprint(e))
		}
		return l
	}
	return []string{fmt.Sprint(t)}
}

// SarifDe: a varredura no formato SARIF 2.1.0 (falso positivo e risco aceito vão como suprimidos).
func SarifDe(v *banco.Varredura, base string) Sarif {
	grupos := Agrupar(v.Achados)
	R := regras.Atual()
	rules := []SarifRegra{}
	for _, g := range grupos {
		var cves []regras.CVE
		for _, x := range g.Info.CVEs {
			cves = append(cves, regras.CVE{ID: x.ID, Sev: x.Sev, Resumo: x.Resumo, CVSS: x.CVSS})
		}
		var evid []string
		for _, i := range g.Itens {
			evid = append(evid, i.Evidencia)
		}
		cv, cw := R.ReferenciasDe(g.ID, cves, g.Info.CWEs, evid)
		var r SarifRegra
		r.ID, r.Name = g.ID, dNaoAlfaNum.ReplaceAllString(g.ID, "_")
		r.ShortDescription.Text = g.Info.Titulo
		r.FullDescription.Text = dSe(g.Info.Risco != "", g.Info.Risco, g.Info.Titulo)
		r.Help.Text = dSe(g.Info.Correcao != "", g.Info.Correcao, "Veja o relatório da Sonda.")
		r.DefaultConfiguration.Level = dSarifOu(dSarifNivel, g.Info.Sev, "note")
		r.Properties.SecuritySeverity = dSarifOu(dSarifNota, g.Info.Sev, "0.0")
		tags := []string{"security"}
		for _, n := range cw {
			tags = append(tags, fmt.Sprintf("external/cwe/cwe-%d", n))
		}
		if nm := R.NormasDe(g.ID, dTags(g.Info.Tags)); nm != nil && nm.Owasp != "" {
			tags = append(tags, "owasp-"+strings.ToLower(nm.Owasp))
		}
		for _, x := range cv {
			tags = append(tags, x.ID)
		}
		r.Properties.Tags = tags
		rules = append(rules, r)
	}
	results := []SarifResultado{}
	for _, g := range grupos {
		t := tratamentoDe(v.SistemaID, g.ID)
		for _, a := range g.Itens {
			l := lerLocal(a.URL)
			var r SarifResultado
			r.RuleID, r.Level = g.ID, dSarifOu(dSarifNivel, g.Info.Sev, "note")
			r.Message.Text = g.Info.Titulo + " em " + l.URL + dSe(l.Param != "", ` (parâmetro "`+l.Param+`")`, "")
			var loc SarifLocal
			loc.PhysicalLocation.ArtifactLocation.URI = l.URL
			if l.Param != "" {
				loc.LogicalLocations = []SarifLocalLogico{{Name: l.Param, Kind: "parameter"}}
			}
			r.Locations = []SarifLocal{loc}
			h := sha256.Sum256([]byte(g.ID + "|" + l.Metodo + "|" + l.URL + "|" + l.Param))
			r.PartialFingerprints = map[string]string{"sonda/v1": hex.EncodeToString(h[:])[:32]}
			r.Properties.Gravidade = g.Info.Sev
			if t != nil {
				r.Properties.Tratamento = Estados[t.Estado]
				if t.Estado == "risco_aceito" || t.Estado == "falso_positivo" {
					j := Estados[t.Estado]
					if t.Nota != "" {
						j += ": " + t.Nota
					}
					r.Suppressions = []SarifSupressao{{Kind: "external", Status: "accepted", Justification: j}}
				}
			}
			results = append(results, r)
		}
	}
	var run SarifExecucao
	run.Tool.Driver.Name = "Sonda"
	run.Tool.Driver.SemanticVersion = Versao.Numero
	run.Tool.Driver.InformationURI = dPaginaProjeto
	run.Tool.Driver.Rules = rules
	run.AutomationDetails.ID = "sonda/" + dSe(v.SistemaID != "", v.SistemaID, "sem-sistema") + "/" + v.ID
	run.Invocations = make([]struct {
		ExecutionSuccessful bool   `json:"executionSuccessful"`
		StartTimeUtc        string `json:"startTimeUtc"`
		EndTimeUtc          string `json:"endTimeUtc,omitempty"`
	}, 1)
	run.Invocations[0].ExecutionSuccessful = v.Situacao == "concluída"
	run.Invocations[0].StartTimeUtc = v.Inicio
	run.Invocations[0].EndTimeUtc = v.Fim
	run.Properties.Sistema, run.Properties.Alvo, run.Properties.Relatorio = v.Sistema, v.Alvo, base+"/varreduras/"+v.ID
	run.Results = results
	return Sarif{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []SarifExecucao{run}}
}

func dSarifOu(m map[string]string, k, padrao string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return padrao
}

// OpcoesIntegracoes: o que a tela Integrações recebe.
type OpcoesIntegracoes struct {
	Tokens   []banco.Integracao
	Sistemas []*banco.Sistema
	Novo     *ChaveNova // a chave recém-criada (aparece uma vez só); nil = nenhuma
	Base     string     // endereço da Sonda, para o exemplo
}

// ChaveNova: a chave criada agora.
type ChaveNova struct {
	Nome, Chave string
}

// TelaIntegracoes: chaves do pipeline (CI/CD) e o exemplo para o GitHub Actions.
func TelaIntegracoes(c Ctx, o OpcoesIntegracoes) string {
	nomeSis := func(id string) string {
		for _, s := range o.Sistemas {
			if s.ID == id && s.Nome != "" {
				return s.Nome
			}
			if s.ID == id {
				break
			}
		}
		return "sistema removido"
	}
	lista := `<p class="texto-3">Nenhuma chave criada.</p>`
	if len(o.Tokens) > 0 {
		var b strings.Builder
		b.WriteString(`<ul class="lista-simples">`)
		for _, t := range o.Tokens {
			sis := "Todos os sistemas"
			if t.SistemaID != "" {
				sis = Esc(nomeSis(t.SistemaID))
			}
			uso := "nunca usada"
			if t.UltimoUso != "" {
				uso = "usada " + relativa(t.UltimoUso, c.Agora)
			}
			b.WriteString(`<li class="backup-item"><span class="backup-item-nome"><strong>` + Esc(t.Nome) + `</strong><span class="minimo texto-3">` + sis + ` · criada ` + relativa(t.CriadoEm, c.Agora) + ` por ` + Esc(t.Por) + ` · ` + uso + `</span></span><form method="post" action="/integracoes/revogar">` + campoCsrf(&c) + `<input type="hidden" name="id" value="` + Esc(t.ID) + `"><button class="botao botao--perigo botao--pequeno" type="submit">Revogar</button></form></li>`)
		}
		b.WriteString(`</ul>`)
		lista = b.String()
	}
	exemplo := `# GitHub Actions: varre e manda o resultado para a aba Security
- name: Varredura da Sonda
  env:
    SONDA: ` + dSe(o.Base != "", o.Base, "https://sonda.empresa.com.br") + `
    SONDA_CHAVE: ${{ secrets.SONDA_CHAVE }}
  run: |
    ID=$(curl -fsS -X POST "$SONDA/api/varreduras" -H "Authorization: Bearer $SONDA_CHAVE" \
         -H "Content-Type: application/json" -d '{"sistema":"Portal do cliente"}' | jq -r .id)
    while [ "$(curl -fsS "$SONDA/api/varreduras/$ID" -H "Authorization: Bearer $SONDA_CHAVE" | jq -r .situacao)" = rodando ]; do sleep 20; done
    curl -fsS "$SONDA/api/varreduras/$ID/sarif" -H "Authorization: Bearer $SONDA_CHAVE" -o sonda.sarif
    curl -fsS "$SONDA/api/varreduras/$ID?falharEm=alta" -H "Authorization: Bearer $SONDA_CHAVE" | jq -e .aprovada
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: sonda.sarif }`
	novo := ""
	if o.Novo != nil {
		novo = `<div class="alerta alerta--sucesso chave-nova" role="status">` + ic("check") + `<div><p><strong>Chave "` + Esc(o.Novo.Nome) + `" criada.</strong> Copie agora: ela não aparece de novo.</p><pre class="evidencia chave-nova-valor">` + Esc(o.Novo.Chave) + `</pre><p class="minimo">Guarde como segredo do pipeline (no GitHub: Settings → Secrets → <span class="mono">SONDA_CHAVE</span>).</p></div></div>`
	}
	fNome, fSis := "", ""
	if c.Form != nil {
		fNome, fSis = c.Form["nome"], c.Form["sistema"]
	}
	var ops strings.Builder
	for _, x := range o.Sistemas {
		ops.WriteString(`<option value="` + Esc(x.ID) + `"` + dSelected(c.Form != nil && fSis == x.ID && dTemCampo(c.Form, "sistema")) + `>` + Esc(x.Nome) + `</option>`)
	}
	return Layout("Integrações", cabecalho("Integrações", opCabecalho{Sub: "Chaves para o pipeline (GitHub Actions, Azure DevOps, GitLab, Jenkins) varrer o sistema antes de publicar e barrar a versão com falha grave."})+avisos(&c)+`
`+novo+`
<div class="grade-lateral grade-lateral--larga">
<div>
  <section class="secao" aria-labelledby="t-chaves">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-chaves">Chaves</h2></div>
    `+lista+`
  </section>
  <form class="formulario mt-4" method="post" action="/integracoes">`+campoCsrf(&c)+`
    <fieldset class="formulario-grupo"><legend class="formulario-grupo-titulo">Nova chave</legend>
      <div class="duas-colunas">
        `+campo("int-nome", "Nome", `<input class="entrada" id="int-nome" name="nome" type="text" maxlength="60" required placeholder="Pipeline do portal" value="`+Esc(fNome)+`">`, opCampo{Dica: "Para saber de onde vem cada varredura na auditoria."})+`
        <div class="campo"><label class="campo-rotulo" for="int-sistema">Pode varrer</label><span class="selecao"><select class="entrada" id="int-sistema" name="sistema"><option value="">Todos os sistemas</option>`+ops.String()+`</select>`+ic("baixo")+`</span><p class="campo-dica">Prefira um sistema só: se a chave vazar, o estrago fica menor.</p></div>
      </div>
    </fieldset>
    <div class="formulario-acoes"><button class="botao botao--primario" type="submit">`+ic("cadeado")+`Criar chave</button></div>
  </form>
  <section class="secao mt-6" aria-labelledby="t-exemplo">
    <div class="secao-cabecalho"><h2 class="secao-titulo" id="t-exemplo">Exemplo para o GitHub Actions</h2></div>
    <pre class="evidencia exemplo-ci">`+Esc(exemplo)+`</pre>
    <p class="minimo texto-3 mt-2">No Azure DevOps e no GitLab, os mesmos comandos <span class="mono">curl</span> funcionam num passo de script.</p>
  </section>
</div>
<aside class="prosa pequeno">
  <h2 class="lado-titulo">Como usar</h2>
  <p><span class="mono">POST /api/varreduras</span> com <span class="mono">{"sistema": "nome ou id"}</span> começa a varredura. <span class="mono">GET /api/varreduras/&lt;id&gt;</span> diz a situação e quantas falhas abertas há; com <span class="mono">?falharEm=alta</span>, diz se passou (<span class="mono">aprovada</span>). <span class="mono">/sarif</span> baixa o resultado no formato SARIF, que o GitHub, o Azure DevOps e o GitLab mostram na aba de segurança.</p>
  <p>Falso positivo e risco aceito não barram o pipeline e vão no SARIF como suprimidos.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>A chave só começa varreduras e lê resultados do que ela pode varrer. Não entra nas telas nem muda nada. Fica guardada só como impressão digital (hash): nem quem tem acesso ao servidor consegue lê-la. Horário proibido e limite de varreduras valem igual.</p>
</aside>
</div>`, &c, "integracoes", "")
}

func dTemCampo(m map[string]string, k string) bool { _, ok := m[k]; return ok }
