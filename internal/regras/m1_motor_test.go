package regras

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Todo campo dos arquivos tem lugar nos tipos (nada lido e jogado fora sem querer).
func TestM1MotorCamposConhecidos(t *testing.T) {
	for _, x := range []struct {
		nome    string
		destino any
	}{{"motor.json", &RegrasMotor{}}, {"motor-componentes.json", &RegrasComponentes{}}} {
		b, _ := padrao.ReadFile("padrao/" + x.nome)
		var bruto map[string]json.RawMessage
		json.Unmarshal(b, &bruto)
		delete(bruto, "comentario")
		if c, ok := bruto["base"]; ok {
			var base map[string]json.RawMessage
			json.Unmarshal(c, &base)
			delete(base, "comentario")
			bruto["base"], _ = json.Marshal(base)
		}
		if c, ok := bruto["pacote"]; ok {
			var p map[string]json.RawMessage
			json.Unmarshal(c, &p)
			delete(p, "comentario")
			bruto["pacote"], _ = json.Marshal(p)
		}
		limpo, _ := json.Marshal(bruto)
		d := json.NewDecoder(bytes.NewReader(limpo))
		d.DisallowUnknownFields()
		if err := d.Decode(x.destino); err != nil {
			t.Fatalf("%s: %v", x.nome, err)
		}
	}
}

func TestM1MotorEmbutido(t *testing.T) {
	m := Motor()
	e := m.Expressoes
	casos := []struct {
		re   ExprRegra
		sim  []string
		nao  []string
		nome string
	}{
		{e.Estatico, []string{"/a/b.JPG", "/x.js?v=1", "/f.woff2"}, []string{"/pagina", "/a.jsp"}, "estatico"},
		{e.Perigoso, []string{"/logout", "/conta/Sign-Out", "/excluir?id=1"}, []string{"/produtos"}, "perigoso"},
		{e.SQLErro, []string{"You have an error in your SQL syntax; check the manual that corresponds to your MySQL", "ORA-01756"}, []string{"ok"}, "sqlErro"},
		{e.Erro, []string{"Traceback (most recent call last)", "at com.x.Y(Foo.java:12)"}, []string{"Erro"}, "erro"},
		{e.NomesRedir, []string{"returnUrl", "next", "R"}, []string{"nexty"}, "nomesRedir"},
		{e.DistroNoCabecalho, []string{"Apache/2.4.49 (Ubuntu)", "nginx el8"}, []string{"Apache/2.4.49 (Unix)"}, "distro"},
		{e.Negado, []string{"Você NÃO tem permissão"}, []string{"bem-vindo"}, "negado"},
		{e.ArquivoLido, []string{"root:x:0:0:root", "[fonts]"}, []string{"root"}, "arquivoLido"},
	}
	for _, c := range casos {
		for _, s := range c.sim {
			if !c.re.MatchString(s) {
				t.Errorf("%s deveria aceitar %q", c.nome, s)
			}
		}
		for _, s := range c.nao {
			if c.re.MatchString(s) {
				t.Errorf("%s não deveria aceitar %q", c.nome, s)
			}
		}
	}
	if len(m.Arquivos) != 45 || len(m.Segredos) != 6 || len(m.SegredosJS) != 4 || m.Tempo.Atraso != 5 || len(m.Comp.Componentes) != 14 {
		t.Fatal("contagens das regras do motor")
	}
	if got := m.Msg("faseParametros", "n", "3", "total", "9"); got != "Testando parâmetros (3 de 9)" {
		t.Fatal(got)
	}
	if got := m.ComTempo(m.Tempo.SQLi[0], 5); got != "'||pg_sleep(5)--" {
		t.Fatal(got)
	}
	if got := Preencher(m.Payloads.SSTI, "marca", "M"); got != "M{{13*97}}M${13*97}M" {
		t.Fatal(got)
	}
	// Lodash: a janela de 30000 caracteres (o RE2 não repete mais de 1000).
	lo := m.Comp.Componente("lodash").JS
	if v := lo.Versao("/** @license Lodash <x> " + strings.Repeat("a", 20000) + " var VERSION = '4.17.11';"); v != "4.17.11" {
		t.Fatal("lodash dentro da janela:", v)
	}
	if v := lo.Versao("/** @license Lodash " + strings.Repeat("a", 30001) + "'4.17.11'"); v != "" {
		t.Fatal("lodash fora da janela:", v)
	}
	if v := lo.Versao("/** @license Lodash " + strings.Repeat("a", 30001) + " @license Lodash '4.17.11'"); v != "4.17.11" {
		t.Fatal("lodash: segunda licença", v)
	}
	if v := m.Comp.Componente("jqueryui").URL.Versao("/ui/1.12.1/jquery-ui.min.js"); v != "1.12.1" {
		t.Fatal("primeiro grupo não vazio:", v)
	}
	// Ciclos: ordem do JavaScript (inteiros primeiro).
	var c Ciclos
	json.Unmarshal([]byte(`{"1.2":"2020-01-01","4":"2023-01-01","3":true,"1.10":"2021-01-01"}`), &c)
	if b, _ := json.Marshal(c); string(b) != `{"3":true,"4":"2023-01-01","1.2":"2020-01-01","1.10":"2021-01-01"}` {
		t.Fatal(string(b))
	}
}

func TestM1MotorPastaEProprias(t *testing.T) {
	dir := t.TempDir()
	// Arquivo da pasta por cima do embutido: só o que traz muda.
	os.WriteFile(filepath.Join(dir, "motor.json"), []byte(`{"ua":"Outro/1.0","segredos":[{"nome":"X","expressao":"XYZ[0-9]+"}],"mensagens":{"faseFim":"Fim"}}`), 0o644)
	m, err := CarregarMotor(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if m.UA != "Outro/1.0" || len(m.Segredos) != 1 || m.Segredos[0].Nome != "X" || m.Msg("faseFim") != "Fim" || m.Msg("faseLogin") != "Fazendo login" || len(m.Arquivos) != 45 {
		t.Fatal("sobreposição da pasta")
	}
	os.WriteFile(filepath.Join(dir, "motor.json"), []byte(`{"expressoes":{"perigoso":"(("}}`), 0o644)
	if _, err := CarregarMotor(dir, ""); err == nil {
		t.Fatal("expressão inválida deveria recusar")
	}
	os.Remove(filepath.Join(dir, "motor.json"))

	prop := filepath.Join(dir, "proprias")
	os.MkdirAll(prop, 0o755)
	os.WriteFile(filepath.Join(prop, "a.json"), []byte(`{
	 "comentario": "da empresa",
	 "segredos": [{"nome": "Token interno", "expressao": "INT-[0-9a-f]{8}"}],
	 "arquivos": [{"caminho": "/backup.zip", "assinatura": "^PK", "tipo": "arquivo_sensivel"}],
	 "jwtSegredos": ["empresa", "secret"],
	 "expressoes": {"perigoso": "desativar"},
	 "componentes": [{"chave": "jquery", "falhas": [["CVE-2099-0009", "alta", [[null, "9.0.0"]], "teste"]]},
	                 {"chave": "meu", "nome": "Meu", "url": "(?i)/meu-(\\d+\\.\\d+\\.\\d+)", "falhas": [["CVE-2099-0010", "baixa", [[null, "2.0.0"]], "x"]]}]
	}`), 0o644)
	m, err = CarregarMotor(dir, prop)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Segredos) != 7 || len(m.Arquivos) != 46 || len(m.JWTSegredos) != 11 || !m.Expressoes.Perigoso.MatchString("/desativar") || !m.Expressoes.Perigoso.MatchString("/logout") {
		t.Fatal("soma das regras próprias")
	}
	jq := m.Comp.Componente("jquery")
	if jq.Falhas[len(jq.Falhas)-1].ID != "CVE-2099-0009" || m.Comp.Componente("meu") == nil {
		t.Fatal("componentes próprios")
	}
	if Motor().Comp.Componente("meu") != nil || len(Motor().Comp.Componente("jquery").Falhas) != 5 {
		t.Fatal("as próprias não podem mexer nas embutidas")
	}
	for _, ruim := range []string{`{"desconhecido": 1}`, `{"expressoes": {"sair": "x"}}`, `{"arquivos": [{"caminho": "/../x", "assinatura": "a", "tipo": "arquivo_sensivel"}]}`,
		`{"arquivos": [{"caminho": "/x", "assinatura": "a", "tipo": "inventado"}]}`, `{"tempo": {"sqli": ["sem marcador"]}}`, `{"componentes": [{"chave": "novo", "nome": "N"}]}`} {
		os.WriteFile(filepath.Join(prop, "b.json"), []byte(ruim), 0o644)
		if _, err := CarregarMotor(dir, prop); err == nil {
			t.Fatal("deveria recusar:", ruim)
		}
	}
}
