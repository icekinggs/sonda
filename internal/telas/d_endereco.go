package telas

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// ---------- Endereço e HTTPS ----------
// Sem JavaScript: as partes de cada escolha aparecem pelo CSS (:has) conforme o botão marcado.

// Os tipos abaixo são o que a tela lê do módulo de domínio (dominio.js, ainda não portado):
// o conf (dominio.json), a tarefa em andamento e as portas que o proxy da Cloudflare repassa.

// DNSDominio: onde criar o registro do nome (conf.dns).
type DNSDominio struct {
	Tipo        string `json:"tipo"` // empresa | cloudflare | manual
	Servidor    string `json:"servidor,omitempty"`
	Zona        string `json:"zona,omitempty"`
	Porta       int    `json:"porta,omitempty"`
	TsigNome    string `json:"tsigNome,omitempty"`
	TsigAlg     string `json:"tsigAlg,omitempty"`
	TsigSegredo string `json:"tsigSegredo,omitempty"` // cifrado; a tela só vê se existe
}

// CertPedido: o certificado escolhido (conf.cert).
type CertPedido struct {
	Tipo      string `json:"tipo"`                // proprio | gratuito | cloudflare
	Validacao string `json:"validacao,omitempty"` // cloudflare | empresa | manual
	Email     string `json:"email,omitempty"`
	Teste     bool   `json:"teste,omitempty"`
}

// CertInstalado: o certificado em uso (conf.certificado).
type CertInstalado struct {
	Ativo     bool     `json:"ativo"`
	Tipo      string   `json:"tipo"`
	Emissor   string   `json:"emissor"`
	ValidoAte string   `json:"validoAte"`
	Nomes     []string `json:"nomes"`
}

// Apontado: o registro do nome que a Sonda criou no DNS.
type Apontado struct {
	IP    string `json:"ip"`
	Proxy bool   `json:"proxy,omitempty"`
	Em    string `json:"em"`
}

// ConfDominio: o conf do dominio.js.
type ConfDominio struct {
	Nome        string         `json:"nome,omitempty"`
	IP          string         `json:"ip,omitempty"`
	IPAuto      *bool          `json:"ipAuto,omitempty"` // nil = nunca escolhido
	Apontado    *Apontado      `json:"apontado,omitempty"`
	DNS         *DNSDominio    `json:"dns,omitempty"`
	Cert        *CertPedido    `json:"cert,omitempty"`
	Certificado *CertInstalado `json:"certificado,omitempty"`
	CfToken     string         `json:"cfToken,omitempty"` // cifrado; a tela só vê se existe
}

// RegistroTXT: registro de validação que a pessoa cria à mão.
type RegistroTXT struct {
	Nome  string `json:"nome"`
	Valor string `json:"valor"`
}

// TarefaDominio: a tarefa em andamento ou o resultado da última.
type TarefaDominio struct {
	Rodando    bool
	Aguardando bool // esperando o TXT criado à mão
	Fase       string
	Erro       string
	Ok         string
	Registros  []RegistroTXT
}

// EstadoDominio: o módulo de domínio carregado (o "D" da tela no JavaScript).
type EstadoDominio struct {
	Conf                  ConfDominio
	Tarefa                TarefaDominio
	PortasProxyCloudflare []int // portas que o proxy da Cloudflare repassa
}

// IPMaquina: um IP desta máquina e o nome da placa de rede.
type IPMaquina struct {
	IP   string
	Rede string
}

// ConferenciaDNS: o que o DNS respondeu ao conferir o nome.
type ConferenciaDNS struct {
	Empresa  []string // nil = não consultou o servidor DNS da empresa
	Publico  []string
	Esperado string
}

// PortaFalhou: a porta nova não abriu e a Sonda voltou para a anterior (porta-falhou.json).
type PortaFalhou struct {
	Porta int    `json:"porta"`
	Erro  string `json:"erro"`
}

// OpcoesEndereco: o que a tela Endereço e HTTPS recebe.
type OpcoesEndereco struct {
	D             *EstadoDominio // nil = falta o módulo de domínio nesta versão
	Porta         int
	HTTPS         bool
	IPs           []IPMaquina
	Conferencia   *ConferenciaDNS
	Linux         bool
	PortaFalhou   *PortaFalhou
	SoCloudflare  bool
	ViaCloudflare bool
}

var dTipoCert = map[string]string{"proprio": "Próprio (gerado pela Sonda)", "gratuito": "Gratuito (Let's Encrypt)", "cloudflare": "Próprio, atrás do proxy da Cloudflare"}

// TelaEndereco: nome da Sonda no DNS, certificado HTTPS, porta e acesso só pela Cloudflare.
func TelaEndereco(c Ctx, o OpcoesEndereco) string {
	topo := cabecalho("Endereço e HTTPS", opCabecalho{Sub: "Um nome fácil para a equipe acessar a Sonda e o certificado do HTTPS."})
	if o.D == nil {
		return Layout("Endereço e HTTPS", topo+avisos(&c)+alerta("aviso", "<strong>Falta um arquivo desta versão.</strong> Ela foi baixada por um atualizador antigo. A Sonda está buscando o arquivo no GitHub e reinicia sozinha; recarregue a página em um minuto."), &c, "endereco", "")
	}
	conf := o.D.Conf
	t := o.D.Tarefa
	porta := o.Porta
	ps := strconv.Itoa(porta)
	ips := o.IPs
	v := func(campo, padrao string) string {
		if x, ok := dForm(&c, campo); ok {
			return Esc(x)
		}
		return Esc(padrao)
	}
	marcado := func(campo, valor, padrao string) string {
		x, ok := dForm(&c, campo)
		if !ok {
			x = padrao
		}
		return dChecked(x == valor)
	}
	dns := conf.DNS
	if dns == nil {
		dns = &DNSDominio{}
	}
	certP := conf.Cert
	if certP == nil {
		certP = &CertPedido{}
	}
	cert := conf.Certificado
	endereco := ""
	if conf.Nome != "" {
		endereco = "https://" + conf.Nome + dSe(porta == 443, "", ":"+ps)
	}

	// Situação
	enderecoDD := `<span class="texto-3">nenhum nome configurado</span>`
	if endereco != "" {
		enderecoDD = `<span class="mono">` + Esc(endereco) + `</span>`
	}
	dnsDD := `<span class="texto-3">ainda não apontado</span>`
	if conf.Apontado != nil {
		dnsDD = Esc(conf.Nome) + ` → <span class="mono">` + Esc(conf.Apontado.IP) + `</span>` + dSe(conf.Apontado.Proxy, " (proxy da Cloudflare)", "") + ` <span class="texto-3">` + relativa(conf.Apontado.Em, c.Agora) + `</span>`
	} else if dns.Tipo == "manual" {
		dnsDD = "criado à mão (use Conferir)"
	}
	certDD := `<span class="texto-3">sem HTTPS</span>`
	if cert != nil && cert.Ativo {
		tipo, ok := dTipoCert[cert.Tipo]
		if !ok {
			tipo = "Próprio"
		}
		certDD = tipo + `<span class="texto-3"> · emitido por ` + Esc(cert.Emissor) + `</span>`
	} else if o.HTTPS {
		certDD = "O do instalador (próprio)"
	}
	valeDD := "—"
	if cert != nil && cert.ValidoAte != "" {
		dias := 0
		if fim, ok := ms(cert.ValidoAte); ok {
			dias = int(math.Floor((fim - float64(c.Agora.UnixMilli())) / 864e5))
		}
		valeDD = dataCurta(cert.ValidoAte) + ` <span class="` + dSe(dias < 30, "atraso atraso--erro", "texto-3") + `">` + dSe(dias < 0, "vencido", plural(dias, "dia", "dias")) + `</span>`
	}
	valePara := ""
	if cert != nil && len(cert.Nomes) > 0 {
		var l []string
		for _, n := range cert.Nomes {
			l = append(l, Esc(n))
		}
		valePara = `<p class="minimo texto-3 mt-2">Vale para: <span class="mono">` + strings.Join(l, ", ") + `</span></p>`
	}
	listaOuNada := func(l []string) string {
		var e []string
		for _, x := range l {
			e = append(e, Esc(x))
		}
		if s := strings.Join(e, ", "); s != "" {
			return s
		}
		return "nada"
	}
	confHTML := ""
	if k := o.Conferencia; k != nil {
		empresa := ""
		if k.Empresa != nil {
			empresa = `<li>` + dSe(slices.Contains(k.Empresa, k.Esperado), ic("check"), ic("aviso", "icone--alerta")) + `<span>Servidor DNS ` + Esc(dns.Servidor) + `: <span class="mono">` + listaOuNada(k.Empresa) + `</span></span></li>`
		}
		esperado := k.Esperado
		if esperado == "" {
			esperado = "—"
		}
		confHTML = `<div class="conferencia mt-4"><h3 class="lado-titulo">O que o DNS responde para ` + Esc(conf.Nome) + `</h3><ul class="lista-corrigidas">
    ` + empresa + `
    <li>` + dSe(slices.Contains(k.Publico, k.Esperado), ic("check"), ic("info", "icone--neutro")) + `<span>DNS público: <span class="mono">` + listaOuNada(k.Publico) + `</span>` + dSe(certP.Tipo == "cloudflare", " (com o proxy ligado, aparecem os IPs da Cloudflare)", "") + `</span></li>
    <li>` + ic("info", "icone--neutro") + `<span>IP esperado: <span class="mono">` + Esc(esperado) + `</span></span></li></ul></div>`
	}
	rodapeSit := ""
	if conf.Nome != "" {
		gerar := ""
		if (cert != nil && cert.Ativo) || conf.Cert != nil {
			gerar = formBotao(&c, "/endereco/certificado", ic("atualizar")+dSe(certP.Tipo == "gratuito", "Renovar certificado agora", "Gerar o certificado de novo"))
		}
		rodapeSit = `<div class="painel-rodape"><div class="formulario-acoes">` + formBotao(&c, "/endereco/conferir", ic("globo")+"Conferir DNS") + gerar + `</div></div>`
	}
	situacao := `<section class="painel secao mb-6" aria-labelledby="t-situacao"><div class="painel-corpo">
  <h2 class="secao-titulo mb-4" id="t-situacao">Situação</h2>
  <dl class="metadados">
    <div class="metadado"><dt>Endereço</dt><dd>` + enderecoDD + `</dd></div>
    <div class="metadado"><dt>DNS</dt><dd>` + dnsDD + `</dd></div>
    <div class="metadado"><dt>Certificado</dt><dd>` + certDD + `</dd></div>
    <div class="metadado"><dt>Vale até</dt><dd>` + valeDD + `</dd></div>
  </dl>
  ` + valePara + `
  ` + confHTML + `
  </div>
  ` + rodapeSit + `
</section>`

	// Tarefa em andamento / resultado / TXT manual
	andamento := ""
	switch {
	case t.Rodando:
		andamento = alerta("info", `<strong>`+Esc(t.Fase)+`…</strong> Esta página se atualiza sozinha.`)
	case t.Aguardando:
		regs := ""
		for _, r := range t.Registros {
			regs += `<tr><td>TXT</td><td class="mono quebra">` + Esc(r.Nome) + `</td><td class="mono quebra">` + Esc(r.Valor) + `</td></tr>`
		}
		andamento = `<section class="painel secao" aria-labelledby="t-txt"><div class="painel-corpo prosa">
  <h2 class="secao-titulo" id="t-txt">Crie ` + dSe(len(t.Registros) > 1, "estes registros", "este registro") + ` no DNS público do domínio</h2>
  <p>O Let's Encrypt confere se você controla o domínio procurando um registro TXT. Crie no painel do DNS público de <strong>` + Esc(conf.Nome) + `</strong>:</p>
  <div class="tabela-envoltorio"><table class="tabela tabela--densa"><thead><tr><th scope="col">Tipo</th><th scope="col">Nome</th><th scope="col">Valor</th></tr></thead><tbody>` + regs + `</tbody></table></div>
  <p class="pequeno texto-2">Alguns painéis pedem só a parte antes do domínio (por exemplo <span class="mono">_acme-challenge.sonda</span>). Use um TTL baixo, como 60 ou 300 segundos. Depois de criar, espere um ou dois minutos e clique em continuar. O registro pode ser apagado depois que o certificado sair.</p>
  </div><div class="painel-rodape"><div class="formulario-acoes">` + formBotao(&c, "/endereco/continuar", "Já criei, continuar", "botao botao--primario") + formBotao(&c, "/endereco/cancelar", "Cancelar", "botao botao--fantasma") + `</div></div></section>`
	case t.Erro != "":
		andamento = alerta("erro", `<strong>Não deu certo:</strong> `+Esc(t.Erro))
	case t.Ok != "":
		andamento = alerta("sucesso", Esc(t.Ok))
	}

	// Formulário
	ipAtual := "outro"
	switch {
	case conf.IPAuto != nil && *conf.IPAuto:
		ipAtual = "auto"
	case conf.IP != "":
		ipAtual = conf.IP
	case len(ips) > 0 && ips[0].IP != "":
		ipAtual = ips[0].IP
	}
	ipSel, ok := dForm(&c, "ip")
	if !ok {
		conhecido := false
		for _, x := range ips {
			if x.IP == ipAtual {
				conhecido = true
			}
		}
		ipSel = ipAtual
		if ipAtual != "auto" && !conhecido {
			ipSel = "outro"
		}
	}
	opcao := func(nome, valor, titulo, texto, padrao, id string) string {
		return `<label class="papel-opcao"><input type="radio" name="` + nome + `" value="` + valor + `" id="` + id + `"` + marcado(nome, valor, padrao) + `><span class="papel-opcao-nome">` + titulo + `</span><span class="papel-opcao-texto">` + texto + `</span></label>`
	}
	dnsPadrao := dSe(dns.Tipo != "", dns.Tipo, "empresa")
	certPadrao := dSe(certP.Tipo != "", certP.Tipo, "proprio")
	valPadrao := dSe(certP.Validacao != "", certP.Validacao, "cloudflare")
	tokenCampo := func(id string) string {
		return campo(id, "Token de API da Cloudflare", `<input class="entrada" name="cfToken" type="password" autocomplete="off" maxlength="200"`+dSe(conf.CfToken != "", ` placeholder="••••••••••••  (salvo)"`, "")+`>`, opCampo{Dica: dSe(conf.CfToken != "", "Salvo. Deixe em branco para manter. ", "") + `No painel da Cloudflare: My Profile → API Tokens → Create Token → modelo "Edit zone DNS", só na zona do domínio. Fica cifrado no servidor.`})
	}
	opsIP := ""
	for _, x := range ips {
		opsIP += `<option value="` + Esc(x.IP) + `"` + dSelected(ipSel == x.IP) + `>` + Esc(x.IP) + ` (` + Esc(x.Rede) + `)</option>`
	}
	tsigAlg, ok := dForm(&c, "tsigAlg")
	if !ok {
		tsigAlg = dns.TsigAlg
	}
	opsAlg := ""
	for _, a := range []string{"hmac-sha256", "hmac-sha512", "hmac-sha1"} {
		opsAlg += `<option` + dSelected(tsigAlg == a) + `>` + a + `</option>`
	}
	dnsPorta := "53"
	if dns.Porta != 0 {
		dnsPorta = strconv.Itoa(dns.Porta)
	}
	teste, ok := dForm(&c, "teste")
	if !ok {
		teste = dSe(certP.Teste, "1", "")
	}
	ipOutro := ""
	if conf.IPAuto != nil && !*conf.IPAuto {
		ipOutro = conf.IP
	}
	portasCf := ""
	if !slices.Contains(o.D.PortasProxyCloudflare, porta) {
		var l []string
		for _, p := range o.D.PortasProxyCloudflare {
			l = append(l, strconv.Itoa(p))
		}
		portasCf = ` — e a Cloudflare só repassa as portas ` + strings.Join(l, ", ") + `; a Sonda está na ` + ps
	}
	form := `<form class="formulario form-endereco" method="post" action="/endereco">` + campoCsrf(&c) + `
  <h2 class="secao-titulo">1. Nome</h2>
  ` + campo("campo-nome", "Nome da Sonda", `<input class="entrada entrada--mono" name="nome" type="text" required maxlength="253" placeholder="sonda.empresa.com.br" spellcheck="false" autocapitalize="none" value="`+v("nome", conf.Nome)+`">`, opCampo{Dica: "A equipe vai acessar https://nome:" + ps + "."}) + `
  <div class="campo"><label class="campo-rotulo" for="campo-ip">IP desta máquina</label>
    <span class="selecao"><select class="entrada" id="campo-ip" name="ip">
      ` + opsIP + `
      <option value="auto"` + dSelected(ipSel == "auto") + `>Automático: o primeiro IP da máquina, e reaponta se ele mudar</option>
      <option value="outro"` + dSelected(ipSel == "outro") + `>Outro (por exemplo, o IP público do roteador)</option>
    </select>` + ic("baixo") + `</span></div>
  <div class="so-ip-outro">` + campo("campo-ip-outro", "Outro IP", `<input class="entrada entrada--mono" name="ipOutro" type="text" maxlength="15" inputmode="decimal" placeholder="200.100.50.10" value="`+v("ipOutro", ipOutro)+`">`) + `</div>

  <fieldset class="formulario-grupo"><legend class="visualmente-oculto">Onde criar o registro</legend><h2 class="secao-titulo" aria-hidden="true">2. Onde criar o registro do nome</h2>
  <div class="papel-opcoes">
    ` + opcao("dnsTipo", "empresa", "Servidor DNS da empresa", "A Sonda cria o registro sozinha no servidor DNS (Windows Server DNS, BIND…) pelo IP dele.", dnsPadrao, "dns-empresa") + `
    ` + opcao("dnsTipo", "cloudflare", "Cloudflare", "A Sonda cria o registro pela API da Cloudflare.", dnsPadrao, "dns-cloudflare") + `
    ` + opcao("dnsTipo", "manual", "Eu crio à mão", "Você cria o registro A no painel do seu DNS. A Sonda só confere se ele já responde.", dnsPadrao, "dns-manual") + `
  </div>
  <div class="so-dns-servidor">` + campo("campo-dns", "IP do servidor DNS", `<input class="entrada entrada--mono" name="dnsServidor" type="text" maxlength="15" inputmode="decimal" placeholder="192.168.0.10" value="`+v("dnsServidor", dns.Servidor)+`">`, opCampo{Dica: "O IP da máquina que roda o DNS. No modo à mão é opcional: serve para conferir."}) + `</div>
  <div class="so-dns-empresa">
    ` + campo("campo-zona", "Zona", `<input class="entrada entrada--mono" name="dnsZona" type="text" maxlength="253" placeholder="empresa.com.br" spellcheck="false" value="`+v("dnsZona", dns.Zona)+`">`, opCampo{Opc: true, Dica: "Em branco: a Sonda descobre."}) + `
    <details class="opcoes-avancadas"><summary>` + ic("direita", "icone--14") + `Chave TSIG e porta ` + opcional + `</summary><div class="opcoes-avancadas-corpo">
      ` + campo("campo-tsig-nome", "Nome da chave", `<input class="entrada entrada--mono" name="tsigNome" type="text" maxlength="200" spellcheck="false" value="`+v("tsigNome", dns.TsigNome)+`">`) + `
      <div class="campo"><label class="campo-rotulo" for="campo-tsig-alg">Algoritmo</label><span class="selecao"><select class="entrada" id="campo-tsig-alg" name="tsigAlg">` + opsAlg + `</select>` + ic("baixo") + `</span></div>
      ` + campo("campo-dns-porta", "Porta do DNS", `<input class="entrada num" name="dnsPorta" type="number" min="1" max="65535" value="`+v("dnsPorta", dnsPorta)+`">`) + `
      <div class="largura-total">` + campo("campo-tsig-segredo", "Segredo (base64)", `<input class="entrada entrada--mono" name="tsigSegredo" type="password" autocomplete="off" maxlength="200"`+dSe(dns.TsigSegredo != "", ` placeholder="••••••••••••  (salvo)"`, "")+`>`, opCampo{Dica: `Do BIND (tsig-keygen). Sem chave, a zona precisa aceitar atualização dinâmica não segura: no DNS do Windows, Propriedades da zona → Atualizações dinâmicas → "Não seguras e seguras".`}) + `</div>
    </div></details>
  </div>
  <div class="so-dns-cloudflare">` + tokenCampo("campo-cf-token") + `</div>
  </fieldset>

  <fieldset class="formulario-grupo"><legend class="visualmente-oculto">Certificado HTTPS</legend><h2 class="secao-titulo" aria-hidden="true">3. Certificado HTTPS</h2>
  <div class="papel-opcoes">
    ` + opcao("certTipo", "proprio", "Próprio", "Gerado pela Sonda na hora, funciona em qualquer rede. O navegador avisa que não reconhece o certificado.", certPadrao, "cert-proprio") + `
    ` + opcao("certTipo", "gratuito", "Gratuito do Let's Encrypt", "Reconhecido por todos os navegadores, sem aviso. Precisa de um domínio público; a máquina pode ficar só na rede interna. Renova sozinho a cada 60 dias.", certPadrao, "cert-gratuito") + `
    ` + opcao("certTipo", "cloudflare", "Proxy da Cloudflare", "A Cloudflare entrega o HTTPS de graça na frente da Sonda. A máquina precisa ser alcançável pela internet nesse IP.", certPadrao, "cert-cloudflare") + `
  </div>
  <div class="so-cert-gratuito">
    ` + campo("campo-email", "E-mail para avisos", `<input class="entrada" name="email" type="email" maxlength="120" autocomplete="email" placeholder="ti@empresa.com.br" value="`+v("email", certP.Email)+`">`, opCampo{Opc: true, Dica: "O Let's Encrypt avisa nele se algo der errado com o certificado."}) + `
    <p class="formulario-grupo-titulo">Como provar que o domínio é de vocês</p>
    <div class="papel-opcoes">
      ` + opcao("validacao", "cloudflare", "Cloudflare, sozinho", "A Sonda cria e apaga o registro TXT de validação pela API.", valPadrao, "val-cloudflare") + `
      ` + opcao("validacao", "empresa", "Servidor DNS da empresa, sozinho", "Só se esse servidor também responde pelo domínio na internet.", valPadrao, "val-empresa") + `
      ` + opcao("validacao", "manual", "Eu crio o TXT à mão", "A Sonda mostra o registro TXT e espera você criar. A renovação também é à mão: a Sonda avisa quando chegar a hora.", valPadrao, "val-manual") + `
    </div>
    <div class="so-val-cloudflare">` + tokenCampo("campo-cf-token-2") + `</div>
    <label class="caixa-selecao"><input type="checkbox" name="teste" value="1"` + dChecked(teste == "1") + `><span class="caixa-selecao-texto">Usar o ambiente de teste do Let's Encrypt</span><span class="campo-dica">Para experimentar sem gastar o limite de pedidos. O certificado de teste não é reconhecido pelos navegadores.</span></label>
  </div>
  <div class="so-cert-cloudflare">` + alerta("info", `Com o proxy ligado, a equipe acessa pela Cloudflare: ela precisa alcançar <strong>este IP na porta `+ps+`</strong> pela internet`+portasCf+`. A Sonda instala um certificado próprio por trás. Na Cloudflare, em SSL/TLS, deixe o modo <strong>Full</strong>.`) + `</div>
  </fieldset>
  <div class="formulario-acoes"><button class="botao botao--primario" type="submit"` + dSe(t.Rodando, " disabled", "") + `>Salvar e aplicar</button><span class="pequeno texto-2">Aponta o nome e gera o certificado. O HTTPS troca na hora, sem derrubar quem está usando.</span></div>
</form>`
	lado := `<aside class="prosa pequeno">
  <h2 class="lado-titulo">Qual certificado escolher</h2>
  <p><strong>Rede interna com domínio público</strong> (como sonda.empresa.com.br, acessada só por dentro): gratuito do Let's Encrypt, validando pela Cloudflare ou com o TXT à mão.</p>
  <p><strong>Nome só interno</strong> (.local, .corp): próprio. Nenhuma autoridade pública emite para esses nomes.</p>
  <p><strong>Sonda aberta na internet:</strong> proxy da Cloudflare ou Let's Encrypt.</p>
  <h2 class="lado-titulo mt-4">Segurança</h2>
  <p>Token, chave TSIG e chave da conta do Let's Encrypt ficam cifrados no servidor e nunca voltam para a tela. Cada mudança fica na auditoria.</p>
  ` + dSe(o.HTTPS, "", "<p><strong>A Sonda está rodando sem HTTPS.</strong> Ao gerar o certificado, ela reinicia em HTTPS.</p>") + `
</aside>`
	padrao := 80
	if o.HTTPS {
		padrao = 443
	}
	proto := dSe(o.HTTPS, "HTTPS", "HTTP")
	falhou := ""
	if pf := o.PortaFalhou; pf != nil {
		motivo := Esc(pf.Erro)
		switch pf.Erro {
		case "EACCES":
			motivo = "sem permissão"
		case "EADDRINUSE":
			motivo = "em uso por outro programa"
		}
		falhou = alerta("aviso", `A porta <strong>`+strconv.Itoa(pf.Porta)+`</strong> não abriu (`+motivo+`) e a Sonda voltou sozinha para a `+ps+`.`)
	}
	dicaPorta := `Com a ` + strconv.Itoa(padrao) + `, a porta padrão do ` + proto + `, o endereço fica sem ":` + ps + `" no final.`
	if porta == padrao {
		dicaPorta = `É a porta padrão do ` + proto + `: o endereço não precisa de ":` + ps + `".`
	}
	secaoPorta := `<section class="painel secao mb-6" aria-labelledby="t-porta"><form class="painel-corpo formulario formulario--compacto" method="post" action="/endereco/porta">` + campoCsrf(&c) + `
  <h2 class="secao-titulo" id="t-porta">Porta</h2>
  ` + falhou + `
  <div class="formulario-linha formulario-linha--porta">
    ` + campo("campo-porta", "Porta de acesso", `<input class="entrada num" name="porta" type="number" min="1" max="65535" required value="`+ps+`" aria-describedby="porta-dica">`) + `
    <button class="botao botao--secundario" type="submit">Mudar porta</button>
  </div>
  <p class="campo-dica" id="porta-dica">Hoje: ` + ps + `. ` + dicaPorta + ` A Sonda testa a porta antes de trocar, reinicia em poucos segundos e, se a porta nova não abrir, volta sozinha para a atual.</p>
  <p class="campo-dica">Depois, libere a porta nova no firewall` + dSe(o.Linux, `: <span class="mono">sudo ufw allow PORTA/tcp</span> ou <span class="mono">sudo firewall-cmd --permanent --add-port=PORTA/tcp &amp;&amp; sudo firewall-cmd --reload</span>.`, `. Instalações feitas pelo instalador 1.6.0 ou mais novo já liberam qualquer porta da Sonda no Firewall do Windows; nas mais antigas, rode o instalador de novo.`) + `</p>
</form></section>`
	soCf := o.SoCloudflare
	secaoCf := `<section class="painel secao mb-6" aria-labelledby="t-so-cf"><form class="painel-corpo formulario formulario--compacto" method="post" action="/endereco/so-cloudflare">` + campoCsrf(&c) + `
  <h2 class="secao-titulo" id="t-so-cf">Acesso só pela Cloudflare</h2>
  <p class="secao-descricao">` + dSe(soCf, `<strong>Ligado.</strong> A Sonda recusa conexões que não venham da Cloudflare. O próprio servidor continua acessando por <span class="mono">localhost</span>.`, `Com o proxy da Cloudflare na frente, quem souber o IP do servidor ainda abre a Sonda direto, sem a proteção dela. Ligando isto, a Sonda recusa essas conexões.`) + `</p>
  ` + dSe(soCf || o.ViaCloudflare, "", alerta("aviso", "Você está acessando a Sonda direto, sem passar pela Cloudflare. Para não se trancar do lado de fora, ligue isto abrindo a Sonda pelo nome que passa pela Cloudflare.")) + `
  <input type="hidden" name="ligar" value="` + dSe(soCf, "0", "1") + `">
  <div class="formulario-acoes"><button class="botao botao--secundario" type="submit"` + dSe(!soCf && !o.ViaCloudflare, " disabled", "") + `>` + dSe(soCf, "Desligar", "Ligar") + `</button><span class="pequeno texto-2">Para desfazer sem a tela: apague a linha <span class="mono">"soCloudflare"</span> do config.json e reinicie a Sonda.</span></div>
</form></section>`
	refresh := ""
	if t.Rodando {
		refresh = "3"
	}
	return Layout("Endereço e HTTPS", topo+avisos(&c)+andamento+situacao+secaoPorta+secaoCf+`
<div class="grade-lateral grade-lateral--larga">`+form+lado+`</div>`, &c, "endereco", refresh)
}

// OpcoesMudandoPorta: a porta nova, a anterior e o endereço novo.
type OpcoesMudandoPorta struct {
	Nova, Antiga int
	Destino      string
}

// TelaMudandoPorta: a Sonda reinicia e a página leva o navegador para o endereço novo.
func TelaMudandoPorta(c Ctx, o OpcoesMudandoPorta) string {
	nova := strconv.Itoa(o.Nova)
	return acesso("Mudando a porta", `<div class="reiniciando" role="status" aria-live="polite">
  `+marcaAcesso+`
  <h1 class="acesso-titulo">Mudando para a porta `+nova+`…</h1>
  <p class="texto-2">A Sonda está reiniciando. Em alguns segundos esta página abre o endereço novo:</p>
  <p class="mono"><a href="`+Esc(o.Destino)+`">`+Esc(o.Destino)+`</a></p>
  <div class="progresso progresso--indeterminado" role="progressbar" aria-label="Reiniciando"><span class="progresso-barra"></span></div>
  <p class="minimo texto-3">Se não abrir, a porta `+nova+` pode estar bloqueada no firewall. Se a porta não abrir no servidor, a Sonda volta sozinha para a `+strconv.Itoa(o.Antiga)+`.</p>
</div>`, "6;url="+o.Destino)
}
