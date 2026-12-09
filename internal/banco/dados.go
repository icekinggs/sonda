package banco

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // fusos embutidos: o Windows não tem a base de fusos do sistema
)

// Dados: tudo o que a Sonda guarda, carregado na memória ao subir (como na versão anterior).
// Quem mexe em qualquer lista segura Mu; gravar é atômico e pode ser feito depois de soltar.
type Dados struct {
	Dir          string
	Mu           sync.RWMutex
	Config       Config
	Preferencias Preferencias
	Usuarios     []*Usuario
	Sistemas     []*Sistema
	Tratamentos  Tratamentos
	Varreduras   map[string]*Varredura
	Cofre        *Cofre
	Auditoria    *Auditoria
}

// Abrir aplica uma restauração pendente e lê todos os arquivos.
func Abrir(dir string) (*Dados, error) {
	if err := os.MkdirAll(filepath.Join(dir, "varreduras"), 0o755); err != nil {
		return nil, err
	}
	if err := AplicarRestauracao(dir); err != nil {
		return nil, err
	}
	d := &Dados{Dir: dir, Config: Config{Host: "0.0.0.0", Porta: 8095, MaxSimultaneas: 2}, Tratamentos: Tratamentos{}, Varreduras: map[string]*Varredura{}}
	for arq, destino := range map[string]any{"config.json": &d.Config, "preferencias.json": &d.Preferencias, "usuarios.json": &d.Usuarios, "sistemas.json": &d.Sistemas, "tratamentos.json": &d.Tratamentos} {
		if err := LerJSON(filepath.Join(dir, arq), destino); err != nil {
			return nil, err
		}
	}
	// Valores padrão por cima do que faltar (prazos que o admin não mudou).
	prazos := map[string]int{}
	for k, v := range PrazosPadrao {
		prazos[k] = v
	}
	for k, v := range d.Preferencias.Prazos {
		prazos[k] = v
	}
	d.Preferencias.Prazos = prazos
	if d.Tratamentos == nil {
		d.Tratamentos = Tratamentos{}
	}
	ents, err := os.ReadDir(filepath.Join(dir, "varreduras"))
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		var v Varredura
		b, err := os.ReadFile(filepath.Join(dir, "varreduras", e.Name()))
		if err != nil || json.Unmarshal(b, &v) != nil || v.ID == "" {
			continue // arquivo estragado não derruba a Sonda
		}
		if v.Situacao == "rodando" { // a Sonda caiu no meio
			v.Situacao, v.Fase = "interrompida", ""
		}
		if v.Achados == nil {
			v.Achados = []Achado{}
		}
		d.Varreduras[v.ID] = &v
	}
	if d.Cofre, err = AbrirCofre(dir); err != nil {
		return nil, err
	}
	if d.Auditoria, err = AbrirAuditoria(dir, d.Cofre); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *Dados) arq(n string) string { return filepath.Join(d.Dir, n) }

// As funções Salvar* leem a lista sob a trava de leitura e gravam o arquivo.
func (d *Dados) SalvarUsuarios() error {
	d.Mu.RLock()
	b, err := JSONRecuado(naoNula(d.Usuarios))
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(d.arq("usuarios.json"), b, 0o644)
}

func (d *Dados) SalvarSistemas() error {
	d.Mu.RLock()
	b, err := JSONRecuado(naoNula(d.Sistemas))
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(d.arq("sistemas.json"), b, 0o644)
}

func (d *Dados) SalvarPreferencias() error {
	d.Mu.RLock()
	b, err := JSONRecuado(d.Preferencias)
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(d.arq("preferencias.json"), b, 0o644)
}

func (d *Dados) SalvarTratamentos() error {
	d.Mu.RLock()
	b, err := JSONRecuado(d.Tratamentos)
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(d.arq("tratamentos.json"), b, 0o644)
}

func (d *Dados) SalvarConfig() error {
	d.Mu.RLock()
	b, err := JSONRecuado(d.Config)
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(d.arq("config.json"), b, 0o644)
}

func (d *Dados) SalvarVarredura(v *Varredura) error {
	d.Mu.RLock()
	b, err := JSONRecuado(v)
	d.Mu.RUnlock()
	if err != nil {
		return err
	}
	return GravarBytes(filepath.Join(d.Dir, "varreduras", v.ID+".json"), b, 0o644)
}

func (d *Dados) ExcluirVarredura(id string) {
	d.Mu.Lock()
	delete(d.Varreduras, id)
	d.Mu.Unlock()
	t := travaDe(filepath.Join(d.Dir, "varreduras", id+".json"))
	t.Lock()
	os.Remove(filepath.Join(d.Dir, "varreduras", id+".json"))
	t.Unlock()
}

// Auditar é um atalho; erro de gravação vai para o log (a ação em si não deve falhar por isso).
func (d *Dados) Auditar(usuario, acao, detalhe, ip string) {
	if err := d.Auditoria.Auditar(usuario, acao, detalhe, ip); err != nil {
		println("Falha na auditoria:", err.Error())
	}
}

// Buscas (seguram a trava de leitura).
func (d *Dados) Usuario(id string) *Usuario {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	for _, u := range d.Usuarios {
		if u.ID == id {
			return u
		}
	}
	return nil
}

func (d *Dados) UsuarioPorLogin(login string) *Usuario {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	for _, u := range d.Usuarios {
		if strings.EqualFold(u.Login, login) {
			return u
		}
	}
	return nil
}

func (d *Dados) Sistema(id string) *Sistema {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	for _, s := range d.Sistemas {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// ListaVarreduras: da mais nova para a mais antiga.
func (d *Dados) ListaVarreduras() []*Varredura {
	d.Mu.RLock()
	l := make([]*Varredura, 0, len(d.Varreduras))
	for _, v := range d.Varreduras {
		l = append(l, v)
	}
	d.Mu.RUnlock()
	sort.Slice(l, func(a, b int) bool { return l[a].Inicio > l[b].Inicio })
	return l
}

// ---------- Fuso ----------
// Telas, relatórios e agenda usam o fuso escolhido; servidor em UTC (comum em nuvem) vira Brasília.

var Fusos = [][2]string{
	{"America/Sao_Paulo", "Brasília (UTC−3)"}, {"America/Noronha", "Fernando de Noronha (UTC−2)"}, {"America/Manaus", "Amazonas e Roraima (UTC−4)"},
	{"America/Cuiaba", "Mato Grosso e Mato Grosso do Sul (UTC−4)"}, {"America/Porto_Velho", "Rondônia (UTC−4)"}, {"America/Rio_Branco", "Acre (UTC−5)"}, {"UTC", "UTC"},
}

// FusoServidor: TZ do ambiente, ou o nome do fuso local.
func FusoServidor() string {
	if tz := os.Getenv("TZ"); tz != "" {
		return tz
	}
	if n := time.Local.String(); n != "Local" {
		return n
	}
	return "UTC"
}

func FusoPadrao() string {
	switch strings.ToLower(FusoServidor()) {
	case "utc", "etc/utc", "etc/gmt", "gmt", "etc/universal", "universal", "zulu", "etc/zulu":
		return "America/Sao_Paulo"
	}
	return FusoServidor()
}

func (d *Dados) FusoAtual() string {
	d.Mu.RLock()
	defer d.Mu.RUnlock()
	if d.Preferencias.Fuso != "" {
		return d.Preferencias.Fuso
	}
	return FusoPadrao()
}

// Local: o *time.Location do fuso atual (UTC se o nome for inválido).
func (d *Dados) Local() *time.Location {
	l, err := time.LoadLocation(d.FusoAtual())
	if err != nil {
		return time.UTC
	}
	return l
}

// naoNula: lista vazia grava "[]", não "null".
func naoNula[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}
