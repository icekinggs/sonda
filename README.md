# Sonda — varredura de aplicações web

Sistema web para a equipe testar a segurança das **aplicações** da empresa (não do servidor, como o Nessus):
SQL Injection, XSS, injeção em template, leitura de arquivos do servidor, redirecionamento aberto, arquivos
esquecidos (.env, .git, backups .sql), painéis de debug, CORS, cookies, cabeçalhos de segurança e certificado.
Cada falha vem com o risco e como corrigir, em português.

Roda em **Windows e Linux**. Só precisa do Node.js 20.11+. Não tem banco de dados nem dependências para instalar.

## Instalar no servidor

Tutoriais passo a passo, do download ao primeiro acesso, com certificado da empresa, backup e problemas comuns:

- **[Instalar no Windows](docs/instalar-windows.md)**
- **[Instalar no Linux](docs/instalar-linux.md)**

Resumo:

**Windows** (Server 2016+ ou Windows 10/11): rode o **`Sonda-Setup-<versão>.exe`**. Ele já traz o Node e o Nuclei
embutidos, então não precisa instalar nada antes. O instalador pergunta a porta e, no fim, mostra o endereço e o código do
primeiro acesso. A desinstalação fica em Configurações → Aplicativos e pergunta se apaga os dados.

**Linux** (Ubuntu, Debian, RHEL… com systemd), a partir de um clone do repositório:
```bash
git clone https://github.com/icekinggs/sonda.git && cd sonda
sudo ./instalar-linux.sh          # porta padrão 8443; para outra: sudo ./instalar-linux.sh 9443
```

Os dois instaladores:
- criam o serviço que sobe junto com a máquina, numa conta sem privilégio;
- geram um certificado HTTPS próprio;
- liberam a porta no firewall (no Linux, só no `ufw`; com `firewalld`, veja o tutorial);
- instalam o Nuclei.

Abra o endereço, informe o código do primeiro acesso e crie o administrador.

| | Linux | Windows |
|---|---|---|
| Sistema | `/opt/sonda` | `C:\Program Files\Sonda` |
| Dados | `/var/lib/sonda` | `C:\ProgramData\Sonda` |
| Serviço | `systemctl restart sonda` · `journalctl -u sonda -f` | Agendador de Tarefas → tarefa **Sonda** |

## Usar

1. **Sistemas** (admin): cadastre cada sistema pelo endereço completo, por exemplo
   `https://homologacao.empresa.com.br/portal`. A varredura nunca sai desse caminho e nada fora dos sistemas
   cadastrados pode ser testado.
   - **Login automático:** informe a página de login e um usuário criado só para testes. A Sonda entra sozinha (inclusive
     em formulário com token CSRF), mantém a sessão e entra de novo se a sessão cair. O botão **Testar login** confere na hora.
     A senha fica cifrada e nunca volta para a tela.
   - **Controle de acesso:** com login automático, a Sonda confere se as páginas da área logada abrem **sem login**. Informe
     também um **segundo usuário, sem privilégios**: a Sonda navega com ele e tenta abrir, digitando o endereço, as páginas que
     só aparecem para o usuário principal (por exemplo, a administração).
   - **APIs e sistemas modernos:** a Sonda procura a especificação Swagger/OpenAPI (em JSON) ou usa o endereço informado no
     cadastro, e testa cada rota, inclusive os campos do corpo JSON e as rotas que deveriam exigir token. Em sistemas feitos em
     React, Angular ou Vue, ela abre as telas num **navegador sem janela** (Edge ou Chrome do servidor) e testa as chamadas de
     API que elas fazem.
   - Marque "aceitar certificado interno" para sistemas com HTTPS autoassinado.
2. **Usuários** (admin): crie as contas da equipe. A senha provisória aparece uma vez e a pessoa troca no primeiro acesso.
   O **analista** faz varreduras. O **administrador** também gerencia sistemas, usuários, atualizações e vê a auditoria.
3. **Varreduras**: escolha o sistema e, se quiser, um caminho inicial dentro dele (`/cadastro/clientes`).
   Em "Opções avançadas" dá para colar `Cookie:`/`Authorization:` em vez do login automático.
4. **Relatório**: mostra se o login funcionou e abre com as falhas mais graves expandidas. Tem versão para imprimir/PDF e JSON.
5. **Gestão de falhas** (no relatório): cada falha mostra se é **nova** em relação à varredura anterior, desde quando
   está aberta e o **prazo para corrigir**. A lateral lista o que foi **corrigido** desde a anterior. Em **Tratamento**,
   marque a falha como **Em correção**, **Falso positivo** ou **Risco aceito** (este, só administrador), com o motivo ou o
   número do chamado. O tratamento vale para o sistema nas próximas varreduras. Falso positivo e risco aceito saem das
   contas e ficam numa seção separada. Os prazos de cada gravidade ficam em **Configurações** (padrão: crítica 7 dias,
   alta 30, média 90, baixa 180). Falhas atrasadas aparecem no relatório e na visão geral. Depois de corrigir, o botão
   **Testar de novo só esta falha** refaz só aquela checagem, nos locais onde ela apareceu, em segundos.
6. **Endereço e HTTPS** (admin): dá um nome à Sonda (ex.: `sonda.empresa.com.br`) e cria o registro no DNS sozinha: no servidor DNS da empresa pelo IP dele (atualização dinâmica, com chave TSIG opcional), na Cloudflare pela API, ou à mão, com conferência. O certificado pode ser **próprio**, **gratuito do Let's Encrypt** (validado pelo DNS, funciona com a máquina só na rede interna e renova sozinho) ou o **proxy da Cloudflare**. Troca o certificado sem reiniciar. Também muda a **porta** (por exemplo, para 443): testa antes, e se a porta nova não abrir, volta sozinha para a anterior. Com o proxy da Cloudflare, a opção **Acesso só pela Cloudflare** recusa quem tenta entrar direto pelo IP do servidor. Passo a passo nos tutoriais de instalação.
7. **Varredura agendada e avisos** (admin): no cadastro de cada sistema, agende todo dia, toda semana ou todo mês. Em **Avisos**,
   ligue e-mail (SMTP), Microsoft Teams e/ou Telegram: a Sonda avisa falha nova, varredura agendada que não conseguiu testar e,
   toda segunda, as falhas atrasadas. No cadastro também dá para definir um **horário proibido** (ex.: das 08:00 às 18:00):
   nele ninguém inicia varredura, a agendada espera e a que estiver rodando para sozinha.
8. **Evolução e relatório executivo**: na visão geral, o minigráfico de cada sistema abre a **evolução** dele: falhas abertas
   por gravidade a cada varredura, novas, corrigidas, fora do prazo e o tempo médio de correção. O botão **Relatório executivo**
   monta uma página para imprimir ou salvar em PDF com a situação de todos os sistemas nos últimos 30 dias, 90 dias ou 12 meses.
   Em **Avisos**, dá para receber esse resumo todo dia 1º, com o link do relatório.
9. **Chamados** (admin configura): ligue o **Jira**, o **GLPI** ou o **Azure DevOps**. No relatório, cada falha aberta
   ganha o botão **Abrir chamado**: o item é criado com a gravidade, o risco, como corrigir, os locais e o link do relatório, e a
   falha passa para **Em correção** com o número e o link do chamado. Os tokens ficam cifrados; se o endereço mudar, o token
   precisa ser digitado de novo.
10. **Mapa de conformidade**: cada falha mostra a categoria do **OWASP Top 10 (2021)**, os requisitos do **PCI DSS 4.0**
   que ela fere e se pode expor dados pessoais (**LGPD**, art. 46). No relatório, o botão **Mapa de conformidade** monta uma
   página para imprimir com a situação de cada categoria e requisito, dizendo também o que a varredura não alcança (por
   exemplo, registro e monitoramento). O relatório executivo traz o OWASP Top 10 de todos os sistemas. O mapa é apoio para
   auditoria, não certificação.
11. **Auditoria**: quem entrou, quem testou o quê, tentativas fora do escopo, alterações de sistemas e usuários.

## Atualizações (com um clique)

O sistema compara a versão instalada com o último commit do ramo `main` deste repositório, a cada 30 minutos.
Quando há commit novo, o administrador vê o aviso em todas as páginas. Em **Atualizações** aparece a lista do que mudou
e o botão **Atualizar agora**.

- **Repositório privado:** informe em Atualizações um *fine-grained token* do GitHub com acesso só de leitura ao conteúdo
  deste repositório. O token fica cifrado.
- **Como atualiza:** baixa só os arquivos do sistema e confere a sintaxe de cada um. O sistema reinicia sozinho; usuários,
  sistemas e histórico ficam.
- **Se a versão nova não subir:** o `iniciar.js` volta sozinho para a anterior e avisa o administrador.
- **Fluxo de trabalho:** desenvolve, faz commit e `git push` para a `main`. O servidor mostra a atualização.

## Configuração (`config.json` na pasta de dados)

```json
{ "host": "0.0.0.0", "porta": 8443, "maxSimultaneas": 2,
  "https": { "cert": "/caminho/cert.pem", "key": "/caminho/chave.pem" } }
```
No Windows o HTTPS usa `{ "pfx": "C:\\...\\sonda.pfx", "senha": "..." }`. Para usar o certificado da empresa,
troque esses caminhos e reinicie o serviço. Sem o campo `https`, o sistema roda em HTTP (só para teste local).

## Desenvolvimento

```bash
node iniciar.js     # dados em ./dados, porta 8095, sem HTTPS
npm test            # motor contra um site vulnerável de mentira + o sistema inteiro de ponta a ponta (inclui atualização)
```
Gerar o instalador Windows (precisa do Inno Setup 6: `winget install JRSoftware.InnoSetup`), depois do commit:
`powershell -ExecutionPolicy Bypass -File windows\gerar-instalador.ps1` → `dist\`.

## Segurança do próprio sistema

- **Navegador:** nenhuma linha de JavaScript (CSP `script-src 'none'`), token CSRF em todo formulário, cookie `HttpOnly` + `SameSite=Strict`.
- **Senhas dos usuários:** guardadas com scrypt e sal por usuário. Depois de 8 erros em 15 minutos, aquele IP e aquele usuário ficam bloqueados.
- **Segredos:** a senha do login automático e o token do GitHub ficam cifrados com AES-256-GCM. A chave fica num arquivo
  separado (`chave.bin`), na pasta de dados restrita.
- **Varredura:** os testes só mandam conteúdo inofensivo e fazem no máximo 4 requisições ao mesmo tempo. Ela não clica em
  sair/excluir e nunca testa o formulário de login (isso bloquearia o usuário de teste).
- **Formulários POST:** só são enviados se marcado, porque podem criar cadastros ou disparar e-mails. Prefira homologação.
