<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/capa-escuro.png">
    <img src="docs/img/capa-claro.png" alt="Sonda: varredura de segurança para as aplicações web da empresa" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/icekinggs/sonda/releases/latest"><img alt="Versão" src="https://img.shields.io/github/v/release/icekinggs/sonda?style=flat-square&label=vers%C3%A3o&color=1D4ED8"></a>
  <img alt="Um programa só" src="https://img.shields.io/badge/instala%C3%A7%C3%A3o-um%20programa%20s%C3%B3-4A566C?style=flat-square">
  <img alt="Windows e Linux" src="https://img.shields.io/badge/roda%20em-Windows%20%C2%B7%20Linux-4A566C?style=flat-square">
  <img alt="Sem dependências" src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma-4A566C?style=flat-square">
</p>

<p align="center">
  <a href="#o-que-ela-testa">O que ela testa</a> ·
  <a href="#como-funciona">Como funciona</a> ·
  <a href="#telas">Telas</a> ·
  <a href="#instalar-no-servidor">Instalar</a> ·
  <a href="#usar">Usar</a> ·
  <a href="#segurança-da-própria-sonda">Segurança</a>
</p>

A **Sonda** é um sistema web para a equipe testar a segurança das **aplicações** da empresa: os portais, as intranets e as
APIs, não o servidor. Ela navega pelo sistema como um usuário, entra sozinha com um usuário de
teste e procura as falhas mais comuns da web. Cada falha vem com **o risco e como corrigir, em português**, além do prazo,
do tratamento e do mapa de normas.

Roda em **Windows e Linux** e é um programa só. Não tem banco de dados nem dependências para instalar.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/visao-geral-escuro.png">
  <img src="docs/img/visao-geral-claro.png" alt="Visão geral: falhas abertas por gravidade, gráfico por semana e sistemas ordenados por risco">
</picture>

## O que ela testa

Organizado pelas categorias do **OWASP Top 10 (2021)**, a lista das falhas web mais comuns:

| | Categoria | O que a Sonda procura |
|---|---|---|
| A01 | **Controle de acesso** | Página da área logada que abre sem login · usuário comum que abre página de administrador · rota de API que deveria exigir token · CSRF · CORS aberto · leitura de arquivos do servidor · redirecionamento aberto |
| A02 | **Criptografia** | Site sem HTTPS · certificado inválido ou vencendo · TLS 1.0/1.1 · formulário de senha sem HTTPS · token JWT fraco |
| A03 | **Injeção** | SQL Injection (com erro e cego) · XSS · injeção de comando · injeção em template · injeção de cabeçalho |
| A04 | **Design inseguro** | "Esqueci a senha" que responde diferente para quem tem conta e para quem não tem (com "Testar formulários POST") |
| A05 | **Configuração** | `.env`, `.git` e backups esquecidos · senhas e chaves no JavaScript · painéis de diagnóstico · listagem de pastas · cabeçalhos de segurança · cookies · mensagens de erro detalhadas · domínio sem SPF ou DMARC (e-mail falso em nome da empresa) · subdomínio que pode ser tomado · porta de banco de dados, acesso remoto (RDP, VNC) ou compartilhamento aberta para fora, e Redis, Elasticsearch, Memcached, CouchDB ou API do Docker respondendo sem senha |
| A06 | **Componentes** | Versão de bibliotecas (jQuery, Bootstrap, AngularJS, Lodash, Vue e outras) e de servidores (Apache, nginx, PHP, IIS, OpenSSL) com falha conhecida (CVE) ou sem suporte. Com o [Nuclei](https://github.com/projectdiscovery/nuclei), muito mais produtos |
| A07 | **Autenticação** | Login sem limite de tentativas · login que revela quais usuários existem · sessão que não troca depois do login |
| A08 | **Integridade** | Script de outro site sem verificação de integridade (SRI) |
| A10 | **SSRF** | Parâmetro que recebe endereço (url, link, callback, webhook, imagem) e faz o servidor buscar um endereço da própria Sonda, mostrando o conteúdo ou não |

Também cobre **APIs** pela especificação Swagger/OpenAPI (cada rota e cada campo do corpo JSON) e **sistemas feitos em React,
Angular ou Vue**: abre as telas num navegador sem janela e testa as chamadas que elas fazem.

> Os testes só mandam conteúdo inofensivo. A Sonda não clica em sair nem em excluir, não testa o formulário de login (para não
> bloquear o usuário de teste) e nunca sai do endereço cadastrado.

## Como funciona

```mermaid
flowchart LR
    A["Sistema cadastrado<br/>endereço + usuário de teste"] --> B["Entra sozinha<br/>login automático"]
    B --> C["Navega<br/>links, formulários,<br/>Swagger e telas em JS"]
    C --> D["Testa cada parâmetro<br/>e cada página"]
    D --> E["Relatório<br/>risco, correção,<br/>prazo e normas"]
    E --> F["Avisa<br/>e-mail, Teams,<br/>Telegram"]
    E --> G["Chamado<br/>Jira, GLPI,<br/>Azure DevOps"]
```

Do achado à correção, cada falha passa por este caminho, e a Sonda acompanha de uma varredura para a outra:

```mermaid
flowchart LR
    N(["Encontrada"]) --> A["Aberta<br/>com prazo para corrigir"]
    A -->|Abrir chamado| C["Em correção<br/>com o número do chamado"]
    A -->|com o motivo| F["Falso positivo<br/>ou risco aceito"]
    C -->|corrigiu| R{"Testar de novo<br/>só esta falha"}
    R -->|continua| C
    R -->|sumiu| OK(["Corrigida<br/>entra no tempo médio"])
    A -.->|passou do prazo| T["Atrasada<br/>aviso toda segunda"]
```

## Telas

**Relatório.** As falhas vêm agrupadas por tipo, da mais grave para a mais leve. Cada uma traz o risco, como corrigir, as
normas, onde apareceu, o prazo e o tratamento.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/relatorio-escuro.png">
  <img src="docs/img/relatorio-claro.png" alt="Relatório de varredura com a falha de SQL Injection aberta: risco, correção, normas, evidência e chamado no Jira">
</picture>

**Evolução de cada sistema.** O gráfico mostra as falhas abertas a cada varredura, e a tabela mostra as novas, as corrigidas e
as que estão fora do prazo. Também aparece o tempo médio de correção.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/evolucao-escuro.png">
  <img src="docs/img/evolucao-claro.png" alt="Evolução do sistema: gráfico de barras por varredura e tabela de novas, corrigidas e fora do prazo">
</picture>

**Para a gestão e para a auditoria.** O mapa de conformidade (OWASP Top 10, PCI DSS 4.0 e LGPD) e o relatório executivo
saem prontos para imprimir ou salvar em PDF.

<table>
  <tr>
    <td width="50%"><img src="docs/img/conformidade.png" alt="Mapa de conformidade com as dez categorias do OWASP e a situação de cada uma"></td>
    <td width="50%"><img src="docs/img/executivo.png" alt="Relatório executivo com falhas abertas, corrigidas e a situação de cada sistema"></td>
  </tr>
  <tr>
    <td align="center"><sub>Mapa de conformidade de uma varredura</sub></td>
    <td align="center"><sub>Relatório executivo de todos os sistemas</sub></td>
  </tr>
</table>

<sub>As telas acima usam dados fictícios.</sub>

## Instalar no servidor

Os tutoriais vão do download ao primeiro acesso e cobrem certificado da empresa, backup e problemas comuns:

- **[Instalar no Windows](docs/instalar-windows.md)**
- **[Instalar no Linux](docs/instalar-linux.md)**

**Windows** (Server 2016+ ou Windows 10/11): rode o **`Sonda-Setup-<versão>.exe`** da
[página de versões](https://github.com/icekinggs/sonda/releases/latest). Ele já traz a Sonda e o Nuclei, então não precisa
instalar nada antes. O instalador pergunta a porta e, no fim, mostra o endereço e o código do primeiro acesso.

**Linux** (Ubuntu, Debian, RHEL… com systemd):

```bash
curl -fsSL -o instalar-linux.sh https://github.com/icekinggs/sonda/releases/latest/download/instalar-linux.sh
sudo bash instalar-linux.sh       # pergunta a porta (8443 se só apertar Enter); ou: --porta 443
```

O instalador do Linux baixa a última versão e só instala se a assinatura dela conferir.

Os dois instaladores criam o serviço, que sobe junto com a máquina numa conta sem privilégio. Também geram um certificado
HTTPS próprio, liberam a porta no firewall e instalam o Nuclei. Depois, abra o endereço, informe o código do primeiro acesso e
crie o administrador.

| | Linux | Windows |
|---|---|---|
| Sistema | `/opt/sonda` | `C:\Program Files\Sonda` |
| Dados | `/var/lib/sonda` | `C:\ProgramData\Sonda` |
| Serviço | `systemctl restart sonda` · `journalctl -u sonda -f` | Agendador de Tarefas → tarefa **Sonda** |

## Usar

### 1. Cadastrar os sistemas

Em **Sistemas** (admin), cadastre cada sistema pelo endereço completo, por exemplo
`https://homologacao.empresa.com.br/portal`. A varredura nunca sai desse caminho e nada fora dos sistemas cadastrados pode
ser testado.

- **Login automático:** informe a página de login e um usuário criado só para testes. A Sonda entra sozinha, inclusive em
  formulário com token CSRF, mantém a sessão e entra de novo se ela cair. O botão **Testar login** confere na hora.
  - **Código de verificação (2 fatores):** cole a chave do app autenticador do usuário de teste (ou o endereço
    `otpauth://` do QR code). A Sonda gera o código de 6 dígitos sozinha. Fica cifrada.
  - **SSO (Microsoft Entra ID, Keycloak, ADFS, Okta):** marque **Entrar pelo navegador**. A Sonda abre o login num Edge ou
    Chrome sem janela, preenche cada etapa (usuário, senha, código, "continuar conectado") e volta ao sistema com a sessão.
    O Google costuma bloquear navegador automático.
- **Controle de acesso:** informe também um **segundo usuário, sem privilégios**. A Sonda navega com ele e tenta abrir,
  digitando o endereço, as páginas que só o usuário principal vê.
- **APIs e sistemas modernos:** informe a especificação Swagger/OpenAPI, ou deixe a Sonda procurar sozinha. Para sistemas em
  React, Angular ou Vue, marque **Abrir as páginas num navegador**. No Linux, isso precisa do Chrome instalado; o tutorial
  mostra como.
- **Agenda e horário proibido:** agende todo dia, toda semana ou todo mês. No horário proibido (ex.: das 08:00 às 18:00)
  ninguém inicia varredura, a agendada espera e a que estiver rodando para sozinha.
- **Janela de manutenção:** para uma parada planejada (até 30 dias), informe quando começa e termina. Nesse período
  ninguém varre o sistema, a varredura que estiver rodando para e nenhum aviso dele sai (falhas novas, atrasadas,
  certificado). A agenda não muda: a varredura que cair na janela roda uma vez quando ela acabar.
- Marque **aceitar certificado interno** para sistemas com HTTPS da própria empresa.

**Descobrir sistemas:** em Sistemas → **Descobrir sistemas**, informe o domínio da empresa. A Sonda procura nos
certificados HTTPS públicos (crt.sh) os nomes desse domínio, confere no DNS quais ainda existem e marca os que parecem
esquecidos (`homologacao.`, `teste.`, `antigo.`, `admin.`). Ela não testa esses sites: só mostra e oferece cadastrar.
Pode procurar toda semana e avisar quando aparecer nome novo.

Também marca o **subdomínio que pode ser tomado**: nome que aponta (CNAME) para um serviço de nuvem que não existe mais
(Azure, AWS, GitHub Pages, Heroku, Shopify e outros). Qualquer pessoa poderia criar o serviço com esse nome e responder
pela empresa. A varredura de cada sistema também confere isso.

### 2. Varrer e ler o relatório

Em **Varreduras**, escolha o sistema e, se quiser, um caminho inicial dentro dele. O relatório mostra se o login funcionou e
abre com as falhas mais graves expandidas. Tem versão para imprimir/PDF, JSON e o **mapa de conformidade**.

**Perfis de varredura:** escolha na hora de varrer, ou deixe um fixo no cadastro do sistema (vale para a agenda).

| Perfil | O que faz |
|---|---|
| **Rápida** | Até 20 páginas, sem navegador e sem Nuclei. Para conferir uma correção ou rodar no pipeline. |
| **Padrão** | Até 80 páginas (ou o que escolher) e todos os testes inofensivos. |
| **Completa** | Até 300 páginas, com formulários POST e Nuclei. Prefira homologação. |
| **Só configuração** | HTTPS, cabeçalhos, cookies, arquivos expostos e bibliotecas. Não testa parâmetros: seguro em produção. |

### 3. Tratar as falhas

Cada falha mostra se é **nova**, desde quando está aberta e o **prazo para corrigir**. Os prazos ficam em
**Configurações**: crítica 7 dias, alta 30, média 90 e baixa 180, por padrão.

- **Tratamento:** marque **Em correção**, **Falso positivo** ou **Risco aceito** (este, só administrador), com o motivo. Vale
  para as próximas varreduras do sistema.
- **Abrir chamado** no Jira, no GLPI ou no Azure DevOps. O chamado leva a gravidade, o risco, a correção, os locais e o link
  do relatório, e a falha passa para Em correção com o número do chamado. Em Chamados → **Automático**, a Sonda abre sozinha
  o chamado de cada falha nova (a partir da gravidade escolhida, até 10 por varredura) e comenta no chamado quando a falha
  some na varredura seguinte ou no "Testar de novo".
- **Prazo de guarda (LGPD):** em Configurações, escolha guardar os detalhes das varreduras por 6, 12, 24 ou 36 meses.
  Passado o prazo, evidências e endereços testados são apagados todo dia; ficam o tipo de cada falha e as contagens, então
  a evolução, o tempo de correção e as notas continuam certos. A última varredura de cada sistema fica sempre inteira.
- **Planilha de falhas:** na visão geral, baixe as falhas da última varredura de cada sistema (filtro por sistema e
  gravidade) num CSV que abre direto no Excel: gravidade, situação, desde quando está aberta, prazo, dias de atraso,
  chamado, CWE, OWASP e o link do relatório. No relatório, o botão **Planilha** baixa só aquela varredura.
- **Link para quem não tem conta:** no relatório, o administrador cria um link só de leitura (1, 3, 7 ou 30 dias) para
  mandar a um fornecedor ou auditor. Abre a versão para imprimir, sem o nome de quem executou e, se quiser, sem as
  evidências. O token fica guardado só como hash, cada abertura vai para a auditoria e o link pode ser revogado.
- **Testar de novo só esta falha:** depois de corrigir, refaz só aquela checagem, nos locais onde ela apareceu, em segundos.

### 4. Acompanhar

- **Visão geral:** falhas abertas de todos os sistemas e a tendência por semana. O minigráfico de cada sistema abre a
  **evolução** dele.
- **Nota de A a F:** cada sistema ganha uma nota pela última varredura: A sem falha aberta, B só baixas, C alguma média,
  D alguma alta e F alguma crítica. Falha fora do prazo derruba uma letra (D vira E). Aparece na visão geral, em Sistemas, na
  evolução, no relatório executivo e na API (`nota`).
- **Relatório executivo:** situação de todos os sistemas nos últimos 30 dias, 90 dias ou 12 meses, com o OWASP Top 10.
  Mostra o **tempo de correção** por sistema, por gravidade (comparado ao prazo) e por **responsável**: média, a mais
  lenta, quanto foi corrigido no prazo e o que está fora do prazo hoje.
- **Avisos** por e-mail, Microsoft Teams, Telegram, Slack ou **webhook** (POST com JSON para qualquer ferramenta, assinado
  com HMAC-SHA256 no cabeçalho `X-Sonda-Assinatura` se houver segredo):
  - falha nova;
  - varredura agendada que não conseguiu testar;
  - toda segunda, as falhas atrasadas;
  - todo dia 1º, o resumo executivo.

  Cada sistema pode ter um **responsável**, que recebe por e-mail só o que é do sistema dele.
- **Auditoria:** quem entrou, quem testou o quê, tentativas fora do escopo e alterações de sistemas, usuários e
  configurações. Os registros são **encadeados**: cada um leva uma impressão digital que depende do anterior. Se
  alguém mudar, inserir ou apagar uma linha direto no arquivo, a tela de Auditoria mostra onde.

### 5. Administrar

- **Usuários:** o **analista** faz varreduras e trata falhas. O **administrador** também gerencia sistemas, usuários,
  avisos, chamados e atualizações. A senha provisória aparece uma vez e a pessoa troca no primeiro acesso.
- **Conta da empresa (Usuários → Conta da empresa):** as pessoas entram com a conta **Microsoft (Entra ID)**, **Google
  Workspace** ou de outro provedor **OpenID Connect** (Keycloak, Okta, ADFS). A pessoa entra no usuário da Sonda que tem o
  mesmo e-mail; com a opção ligada, quem é dos domínios permitidos vira analista no primeiro login. A tela mostra o
  endereço de retorno para cadastrar no provedor. Usuário e senha da Sonda continuam funcionando, e a verificação em duas
  etapas da Sonda continua valendo.
- **Endereço e HTTPS:** dá um nome à Sonda (ex.: `sonda.empresa.com.br`) e cria o registro no DNS sozinha, no DNS da
  empresa ou na Cloudflare.
  - **Certificado:** próprio, **Let's Encrypt** (renova sozinho e funciona com a máquina só na rede interna) ou o proxy da
    Cloudflare.
  - **Porta:** também muda aqui. A Sonda testa a porta nova antes e volta sozinha para a anterior se ela não abrir.
- **Backup:** todo dia, um arquivo cifrado com senha guardado no servidor, e o botão para baixar um na hora. A restauração
  troca todos os dados pelos do backup, pela tela ou já no primeiro acesso de um servidor novo.
- **Integrações (CI/CD):** crie uma chave para o pipeline (GitHub Actions, Azure DevOps, GitLab, Jenkins). O pipeline
  começa a varredura, espera terminar, baixa o resultado em **SARIF** (aparece na aba Security do GitHub) e barra a versão
  se houver falha aberta acima da gravidade escolhida. A tela mostra um exemplo pronto. A chave aparece uma vez, fica
  guardada só como hash e pode ficar presa a um sistema.

  | Rota | O que faz |
  |---|---|
  | `GET /api/sistemas` | Sistemas que a chave pode varrer |
  | `POST /api/varreduras` | Começa: `{"sistema": "nome ou id", "max": 80}` |
  | `GET /api/varreduras/<id>?falharEm=alta` | Situação, falhas abertas por gravidade e `aprovada` |
  | `GET /api/varreduras/<id>/sarif` | Resultado em SARIF 2.1.0 |

- **Configurações:** nome da empresa, prazos de correção e **fuso horário**. Num servidor em UTC, a Sonda usa o horário de
  Brasília por padrão.

## Atualizações com um clique

A Sonda compara a versão instalada com este repositório a cada 30 minutos. Quando há versão nova, o administrador vê o aviso.
Em **Atualizações** aparecem a lista do que mudou e o botão **Atualizar agora**.

- **Como atualiza:** baixa só os arquivos do sistema, confere cada um e reinicia sozinha. Usuários, sistemas e histórico
  ficam.
- **Ninguém sai:** quem estava usando a Sonda continua logado depois da atualização. As sessões ficam gravadas só como
  impressão digital (hash), então o arquivo não serve para entrar no lugar de ninguém. Depois de restaurar um backup, todos
  entram de novo.
- **Se a versão nova não subir:** a Sonda volta sozinha para a anterior e avisa o administrador.
- **Repositório privado:** informe em Atualizações um *fine-grained token* do GitHub com acesso só de leitura. O token fica
  cifrado.

## Configuração (`config.json` na pasta de dados)

```json
{ "host": "0.0.0.0", "porta": 8443, "maxSimultaneas": 2,
  "https": { "cert": "/caminho/cert.pem", "key": "/caminho/chave.pem" } }
```

No Windows, o HTTPS usa `{ "pfx": "C:\\...\\sonda.pfx", "senha": "..." }`. Sem o campo `https`, a Sonda roda em HTTP, só
para teste local. O mais simples é configurar o certificado pela tela **Endereço e HTTPS**.

Para achar SSRF, a Sonda abre uma porta só durante a varredura, no endereço que o sistema testado enxerga. Se o firewall do
servidor da Sonda bloqueia portas aleatórias, fixe uma com a variável de ambiente `SONDA_SSRF_PORTA` e libere só ela.

## Desenvolvimento

Precisa do Go 1.27 ou mais novo.

```bash
go run ./cmd/sonda --dados ./dados    # sobe a Sonda (dados na pasta ./dados)
go test ./...                         # testes, inclusive a varredura contra um site vulnerável de mentira
```

O teste de ponta a ponta das telas roda contra o executável (precisa do Node.js):
`go build -tags testechave -o sonda-teste.exe ./cmd/sonda` e `SONDA_EXECUTAVEL=./sonda-teste.exe node testes/sistema.js`.

Para publicar uma versão: `ferramentas\publicar-go.ps1 -Versao X.Y.Z -Chave <chave privada>` gera os executáveis de
Windows e Linux, assina cada um, gera o `Sonda-Setup` (precisa do Inno Setup 6) e mostra o comando do `gh release`.
A chave privada nunca fica no repositório; a pública vai dentro do executável.

```text
cmd/sonda/            o executável: inicializador (mantém o servidor de pé, volta de versão) e servidor
internal/
  servidor/           rotas, sessões, agenda e avisos
  telas/              todas as telas, em HTML puro
  motor/              o motor de varredura (HTTP, navegador sem janela, componentes, rede)
  regras/             o conhecimento da varredura (falhas, normas, payloads, componentes), em arquivos JSON
  banco/              arquivos JSON com gravação atômica e cifragem dos segredos
  avisos/, chamados/  e-mail, Teams, Telegram, Slack; Jira, GLPI e Azure DevOps
  dominio/            DNS e certificados
  atualizador/        atualização pelo GitHub (só aceita versão assinada)
  assinatura/         confere as assinaturas Ed25519
instalar/
  linux.sh            instala como serviço no Linux (systemd)
  windows.ps1         instala como serviço no Windows
  exe/                gera o Sonda-Setup.exe (Inno Setup)
app/                  a Sonda 1 (Node.js), mantida para quem ainda não trocou e como referência dos testes
testes/               teste de ponta a ponta e o site vulnerável de mentira
docs/                 tutoriais de instalação e imagens deste README
```

## Segurança da própria Sonda

- **Navegador:** nenhuma linha de JavaScript (CSP `script-src 'none'`), token CSRF em todo formulário e cookie `HttpOnly` +
  `SameSite=Strict`.
- **Conta da empresa:** fluxo de código com PKCE. A Sonda confere a assinatura do token com as chaves públicas do provedor,
  o emissor, o aplicativo, a validade, o nonce e se o login começou no mesmo navegador. O locatário `common` da Microsoft é
  recusado, para não deixar entrar qualquer conta Microsoft.
- **Senhas dos usuários:** guardadas com scrypt e sal por usuário. Depois de 8 erros em 15 minutos, o IP e o usuário ficam
  bloqueados.
- **Segredos:** a senha do login automático e os tokens (GitHub, avisos, chamados) ficam cifrados com AES-256-GCM. A chave
  fica num arquivo separado, na pasta de dados restrita, e nenhum segredo volta para a tela.
- **Varredura:** no máximo 4 requisições ao mesmo tempo, só conteúdo inofensivo. Formulários POST só são enviados se marcado,
  porque podem criar cadastros ou disparar e-mails. Prefira o ambiente de homologação.
- **Acesso:** com o proxy da Cloudflare, a opção **Acesso só pela Cloudflare** recusa quem tenta entrar direto pelo IP do
  servidor.
