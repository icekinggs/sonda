# Instalar a Sonda no Windows

Passo a passo para instalar a Sonda num servidor ou computador com Windows e deixar a equipe acessando pelo navegador.

**Leva uns 10 minutos.** Você não precisa instalar nada antes: o instalador já traz a Sonda (um programa só) e o Nuclei.

## O que você precisa

- **Windows Server 2016 ou mais novo**, ou **Windows 10/11**, de 64 bits.
- **Uma conta de administrador** na máquina.
- **Acesso à internet durante a instalação**, para baixar o Nuclei. Sem internet, a Sonda funciona do mesmo jeito, só não
  roda os testes do Nuclei.
- **Acesso da máquina aos sistemas que vão ser testados.** Se ela não alcança o endereço, a varredura não alcança também.
- **Uma porta livre**, por exemplo `8443`. É por ela que a equipe vai entrar.

## 1. Baixar o instalador

1. Abra **https://github.com/icekinggs/sonda/releases/latest**.
2. Em **Assets**, baixe o arquivo **`Sonda-Setup-<versão>.exe`** (por exemplo, `Sonda-Setup-2.0.0.exe`).

## 2. Rodar o instalador

1. Dê dois cliques no `Sonda-Setup-<versão>.exe`.
2. Se aparecer **"O Windows protegeu o computador"**, clique em **Mais informações** e depois em **Executar assim mesmo**.
   O aviso aparece porque o instalador não tem assinatura digital paga. Não é sinal de problema.
3. Aceite o pedido de permissão de administrador.
4. Na tela **Porta de acesso**, deixe `8443` ou informe outra porta livre e clique em **Avançar**.
5. Clique em **Instalar** e espere terminar.

Na última tela aparecem duas informações. Anote as duas:

- **Endereço para a equipe**, por exemplo `https://192.168.0.50:8443`
- **Código do primeiro acesso**, uma sequência de letras e números

> **Perdeu o código?** Ele fica salvo em `C:\ProgramData\Sonda\codigo-instalacao.txt` e só vale até o administrador ser
> criado. Esse arquivo só abre com uma conta de administrador.

## 3. Primeiro acesso

1. No navegador, abra o endereço que o instalador mostrou.
2. O navegador vai avisar que **a conexão não é particular** ou que **o certificado não é confiável**. Isso é esperado:
   a Sonda gera um certificado próprio na instalação. Clique em **Avançado** e depois em **Continuar para o site**.
   Para tirar esse aviso, veja [Usar o certificado da empresa](#usar-o-certificado-da-empresa).
3. Informe o **código do primeiro acesso**, o nome da empresa (opcional), o seu nome, o usuário e uma senha de pelo
   menos 12 caracteres.
4. Clique em **Criar administrador** e entre com o usuário e a senha que você escolheu.

## 4. Deixar pronto para a equipe

1. **Sistemas:** cadastre cada sistema pelo endereço completo, por exemplo `https://homologacao.empresa.com.br/portal`.
   A Sonda só testa o que estiver cadastrado aqui.
2. **Usuários:** crie a conta de cada pessoa. A senha provisória aparece uma vez só, então passe para a pessoa na hora.
   Ela troca a senha no primeiro acesso.
3. **Configurações:** ajuste os prazos de correção de cada gravidade, se os padrões não servirem para a empresa.

Pronto. Mande o endereço para a equipe.

## Dar um nome e um certificado à Sonda (pela tela)

Em vez de acessar pelo IP, a equipe pode usar um nome como `https://sonda.empresa.com.br:8443`. Entre como
administrador e abra **Endereço e HTTPS**:

1. **Nome:** informe o nome completo e escolha o IP desta máquina. Escolha o IP da placa de rede da empresa, não o
   de uma VPN.
2. **Onde criar o registro do nome:**
   - **Servidor DNS da empresa:** informe o IP da máquina que roda o DNS. A Sonda cria o registro sozinha. No DNS do
     Windows, a zona precisa aceitar atualização dinâmica: **Gerenciador DNS → Propriedades da zona → Atualizações
     dinâmicas → "Não seguras e seguras"**. No BIND, use uma chave TSIG (campo em "Chave TSIG e porta").
   - **Cloudflare:** a Sonda cria o registro pela API. No painel da Cloudflare, crie um token em **My Profile → API
     Tokens → Create Token**, com o modelo **Edit zone DNS** e acesso só à zona do domínio.
   - **Eu crio à mão:** você cria um registro **A** (nome → IP) no seu DNS. O botão **Conferir DNS** mostra o que o
     DNS responde.
3. **Certificado HTTPS:**
   - **Próprio:** gerado pela Sonda na hora. Funciona em qualquer rede, mas o navegador avisa que não reconhece o
     certificado.
   - **Gratuito do Let's Encrypt:** reconhecido por todos os navegadores. Precisa de um domínio público
     (`.com.br`, `.com`…), mas a máquina pode ficar só na rede interna. A validação é feita por um registro TXT no
     DNS público: pela Cloudflare (a renovação também é automática) ou à mão (a Sonda mostra o registro e avisa
     quando for a hora de renovar).
   - **Proxy da Cloudflare:** a Cloudflare entrega o HTTPS na frente da Sonda. Só funciona se a máquina for
     alcançável pela internet, numa das portas que a Cloudflare repassa (443, 2053, 2083, 2087, 2096 ou 8443).
     Na Cloudflare, deixe o modo SSL/TLS em **Full**.
4. Clique em **Salvar e aplicar**. O certificado troca na hora, sem derrubar quem está usando.

O certificado escolhido nesta tela tem prioridade sobre o configurado no `config.json`.

## Mudar a porta (por exemplo, de 8443 para 443)

Com a 443, a porta padrão do HTTPS, o endereço fica sem o número no final: `https://sonda.empresa.com.br`.

1. Entre como administrador e abra **Endereço e HTTPS → Porta**.
2. Informe a porta nova e clique em **Mudar porta**.

A Sonda testa a porta antes de trocar. Se ela estiver ocupada por outro programa (no Windows, a 443 costuma ser do IIS), a troca é recusada na hora. Se estiver livre, a Sonda reinicia na porta nova e o navegador vai sozinho para o endereço novo. Se mesmo assim a porta nova não abrir, a Sonda volta sozinha para a anterior e avisa na tela.

O instalador 1.6.0 ou mais novo libera a Sonda no Firewall do Windows em qualquer porta, então não há mais nada a fazer.

> A regra do firewall vale para o programa da Sonda, em qualquer porta: trocar a porta por esta tela não exige mexer no firewall.

## Varredura agendada e avisos

**Agendar:** em **Sistemas → Editar**, na parte **Varredura agendada**, escolha todo dia, toda semana ou todo mês e o horário (hora do servidor). A varredura usa o login automático do sistema, se houver. A lista de sistemas mostra a próxima. Se a Sonda estiver desligada na hora marcada, ela roda assim que voltar.

**Avisos:** em **Avisos**, ligue um ou mais canais e clique em **Salvar e enviar teste** para conferir:

- **E-mail:** servidor SMTP, porta e criptografia (no Microsoft 365: `smtp.office365.com`, porta 587, STARTTLS, e a conta precisa ter o "SMTP autenticado" ligado). Servidor interno sem senha também funciona.
- **Teams:** no canal, **··· → Fluxos de trabalho → "Enviar alertas de webhook para um canal"**, e cole o endereço gerado.
- **Telegram:** crie um bot com o `@BotFather`, coloque-o no grupo e informe o token e o número do chat.

A Sonda avisa quando uma varredura encontra **falha nova** (a partir da gravidade escolhida), quando uma **varredura agendada não consegue testar** (sistema fora do ar, por exemplo) e, toda segunda às 8h, as **falhas atrasadas**. Senhas e tokens ficam cifrados.

**Responsável por sistema:** em **Sistemas → Editar**, informe o nome e o e-mail de quem cuida do sistema. Essa pessoa recebe por e-mail só o que é daquele sistema (precisa do e-mail ligado em **Avisos**).

**Horário proibido:** no mesmo cadastro, defina por exemplo das 08:00 às 18:00 para a Sonda nunca testar o sistema enquanto a equipe usa. A varredura que estiver rodando para sozinha quando o horário começa.

**Acesso só pela Cloudflare:** com o proxy da Cloudflare na frente, em **Endereço e HTTPS** ligue **Acesso só pela Cloudflare** (abrindo a Sonda pelo nome, não pelo IP). Quem tentar entrar direto pelo IP do servidor é recusado. Para desfazer sem a tela, apague a linha `"soCloudflare"` do `config.json` e reinicie a Sonda.

## Liberar o acesso de outros computadores

O instalador libera a Sonda no Firewall do Windows nas redes de **domínio** e **privadas** (regra **Sonda**, para o programa `C:\Program Files\Sonda\servidor\sonda-servidor.exe`, em qualquer porta). Se outros computadores não
conseguem abrir o endereço:

- Veja se a rede da máquina está marcada como **Pública**. Em **Configurações → Rede e Internet**, mude para
  **Privada**.
- Se existe um firewall da empresa entre os computadores e o servidor, peça a liberação da porta, por exemplo `8443`
  em TCP.

## Backup e mudança de servidor

Em **Backup**, ligue o **backup automático**: todo dia, no horário escolhido, a Sonda gera um arquivo cifrado com a senha que você definir e guarda os mais recentes em `dados/backups`. Guarde a senha num cofre de senhas: sem ela, ninguém restaura. De vez em quando, clique em **Baixar** num deles e guarde fora do servidor.

**Restaurar:** na mesma tela, envie o arquivo e a senha. Todos os dados são trocados pelos do backup e a Sonda reinicia. Os dados de antes ficam em `dados/antes-da-restauracao`.

**Servidor novo:** instale a Sonda e, na tela de **Primeiro acesso**, abra **Restaurar um backup**. Informe o código de instalação, o arquivo e a senha, e entre com um usuário do backup. Porta e HTTPS do instalador não vão no backup: configure no servidor novo.

## Usar o certificado da empresa

Para um certificado emitido pela CA da própria empresa (o que a tela Endereço e HTTPS não gera):

1. Peça à equipe de infraestrutura um certificado `.pfx` com o nome ou o IP do servidor, e a senha dele.
2. Copie o arquivo para `C:\ProgramData\Sonda\`.
3. Abra o Bloco de Notas **como administrador** e edite `C:\ProgramData\Sonda\config.json`:

   ```json
   { "host": "0.0.0.0", "porta": 8443, "maxSimultaneas": 2,
     "https": { "pfx": "C:\\ProgramData\\Sonda\\empresa.pfx", "senha": "SENHA-DO-PFX" } }
   ```

   No caminho, cada `\` precisa ser escrita duas vezes (`\\`).
4. Reinicie a Sonda, como mostra a seção abaixo.

## Ligar, desligar e reiniciar

A Sonda roda como uma tarefa chamada **Sonda**, que sobe junto com o Windows numa conta sem privilégios
(**Serviço Local**).

- **Pelo Agendador de Tarefas:** abra o **Agendador de Tarefas**, clique em **Biblioteca do Agendador de Tarefas**,
  selecione **Sonda** e use **Finalizar** e depois **Executar**.
- **Pelo PowerShell como administrador:**

  ```powershell
  Stop-ScheduledTask -TaskName Sonda; Start-ScheduledTask -TaskName Sonda
  ```

## Onde ficam as coisas

| O quê | Onde |
|---|---|
| Programa | `C:\Program Files\Sonda` (`sonda.exe`; a cópia que atende a equipe fica em `servidor\`) |
| Dados: usuários, sistemas, histórico, tratamento das falhas, auditoria e certificado | `C:\ProgramData\Sonda` |
| Configuração (porta e HTTPS) | `C:\ProgramData\Sonda\config.json` |
| Registro da instalação | `C:\ProgramData\Sonda\instalacao.log` |

**Backup:** copie a pasta `C:\ProgramData\Sonda` inteira. A pasta precisa ir completa: as senhas dos logins automáticos
ficam cifradas com a chave `chave.bin`, que está nela.

## Atualizar

- **Pela tela (o jeito normal):** quando sai versão nova, o administrador vê um aviso no topo de todas as páginas.
  Abra **Atualizações** e clique em **Atualizar agora**. A Sonda confere a assinatura da versão nova, reinicia sozinha
  em poucos segundos e, se a versão nova não subir, volta sozinha para a anterior.
- **Pelo instalador:** rode o `Sonda-Setup` da versão nova por cima da instalação atual. Usuários, sistemas e histórico
  ficam.

### Vindo da Sonda 1 (Node.js)

Rode o `Sonda-Setup` da Sonda 2 por cima, como numa atualização. Ele para a Sonda, tira os arquivos do Node, instala o
programa novo, troca a tarefa e a regra do firewall e sobe de novo na mesma porta. Os dados em `C:\ProgramData\Sonda`
continuam valendo (o formato é o mesmo). A tela **Atualizações** da Sonda 1.47 ou mais nova mostra o link do instalador.

## Desinstalar

Em **Configurações → Aplicativos**, procure **Sonda** e clique em **Desinstalar**. No fim, o desinstalador pergunta se
apaga também os dados. Se você pretende reinstalar depois, responda **Não**.

## Problemas comuns

| O que acontece | O que fazer |
|---|---|
| A página não abre nem no próprio servidor | Veja se a tarefa **Sonda** está **Em execução** no Agendador de Tarefas. Se não estiver, clique em **Executar**. |
| Abre no servidor, mas não abre nos outros computadores | Veja [Liberar o acesso de outros computadores](#liberar-o-acesso-de-outros-computadores). |
| O instalador avisou que o serviço não foi configurado | A mensagem mostra o motivo. Corrija e rode o instalador de novo. Os detalhes ficam em `C:\ProgramData\Sonda\instalacao.log`. |
| Pela Cloudflare dá **erro 521** ("servidor fora do ar"), mas pelo IP abre | O modo SSL da Cloudflare está em **Flexible** (ela tenta a porta 80, sem HTTPS). No painel, em **Rules → Configuration Rules**, crie uma regra para o nome da Sonda com **SSL = Full** (não use *Full (strict)* com o certificado próprio: dá erro 526). |
| A porta já está em uso | Em **Endereço e HTTPS → Porta**, escolha outra porta. Se nem a tela abre, mude `"porta"` no `config.json` (Bloco de Notas como administrador) e reinicie a Sonda. |
| A varredura falha com erro de certificado | No cadastro do sistema, marque **Aceitar certificado interno**. |
