# Instalar a Sonda no Linux

Passo a passo para instalar a Sonda num servidor Linux e deixar a equipe acessando pelo navegador.

**Leva uns 10 minutos.** Os comandos abaixo são para copiar e colar no terminal do servidor.

## O que você precisa

- **Um Linux com systemd**: Ubuntu 20.04+, Debian 11+, RHEL/Rocky/AlmaLinux 8+ ou parecido. Pode ser x86_64 ou ARM64.
- **Acesso com `sudo`**.
- **Acesso à internet durante a instalação**, para baixar a Sonda e o Nuclei do GitHub.
- **Acesso do servidor aos sistemas que vão ser testados.** Se o servidor não alcança o endereço, a varredura não
  alcança também.
- **Uma porta livre**, por exemplo `8443`. É por ela que a equipe vai entrar.

## 1. Instalar o que o instalador usa

A Sonda é um programa só: não precisa de Node.js, banco de dados nem outra dependência. O instalador usa `curl`,
`unzip` e `openssl` (o OpenSSL 3 confere a assinatura da Sonda baixada). Na maioria dos servidores já estão lá.

**Ubuntu e Debian:**

```bash
sudo apt-get update
sudo apt-get install -y curl unzip openssl
```

**RHEL, Rocky e AlmaLinux:**

```bash
sudo dnf install -y curl unzip openssl
```

### Opcional: Chrome, para sistemas em React, Angular ou Vue

Esses sistemas montam as telas com JavaScript. Com o Chrome no servidor, a Sonda abre as telas num navegador sem janela e testa as chamadas de API que elas fazem. Sem ele, a Sonda testa só o HTML (e avisa no relatório).

**Ubuntu e Debian:**

```bash
curl -fsSLO https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
sudo apt-get install -y ./google-chrome-stable_current_amd64.deb
```

**RHEL, Rocky e AlmaLinux:**

```bash
sudo dnf install -y https://dl.google.com/linux/direct/google-chrome-stable_current_x86_64.rpm
```

Não precisa reiniciar a Sonda: ela procura o navegador a cada varredura. Em **Sistemas → Editar**, a parte "API e sistemas modernos" mostra se ele foi encontrado.

## 2. Baixar e instalar a Sonda

```bash
curl -fsSL -o instalar-linux.sh https://github.com/icekinggs/sonda/releases/latest/download/instalar-linux.sh
sudo bash instalar-linux.sh
```

O instalador pergunta **em qual porta** a Sonda vai atender. Aperte Enter para ficar com a sugerida (`8443` na
primeira vez; depois, a que já está em uso). Para não perguntar, informe no comando: `sudo bash instalar-linux.sh --porta 9443`.

O instalador:

- baixa a última versão da Sonda e **confere a assinatura** dela (se não conferir, não instala nada);
- cria o usuário de sistema `sonda`, sem login e sem privilégios;
- copia o programa para `/opt/sonda` e cria a pasta de dados `/var/lib/sonda`, que só esse usuário acessa;
- gera um certificado HTTPS próprio;
- baixa o Nuclei (conferindo o SHA-256);
- cria o serviço `sonda`, que sobe junto com o servidor;
- libera a porta no firewall do servidor, se ele estiver ativo: `ufw` (Ubuntu, Debian) ou `firewalld` (Oracle Linux, RHEL, Rocky, AlmaLinux).

No fim aparecem duas informações. Anote as duas:

```
Pronto. Acesse: https://192.168.0.50:8443
Código do primeiro acesso: xxxxxxxxxxxx
```

> **Perdeu o código?** Rode `sudo cat /var/lib/sonda/codigo-instalacao.txt`. Ele só vale até o administrador ser criado.

> **Servidor sem acesso ao GitHub?** Baixe em outra máquina o `sonda-linux-amd64` (ou `-arm64`), o `.sig` dele e o
> `instalar-linux.sh` da [página de versões](https://github.com/icekinggs/sonda/releases/latest), copie os três para o
> servidor e rode `sudo bash instalar-linux.sh --exe ./sonda-linux-amd64`.

## 3. Liberar a porta no firewall

O instalador libera a porta sozinho no `ufw` e no `firewalld`. Se o servidor usa outro firewall, ou se a liberação
falhou (o instalador avisa), libere a porta você mesmo. No `firewalld`:

```bash
sudo firewall-cmd --permanent --add-port=8443/tcp
sudo firewall-cmd --reload
```

Se existe um firewall da empresa entre os computadores e o servidor, peça a liberação da mesma porta em TCP.

## 4. Primeiro acesso

1. No navegador, abra o endereço que o instalador mostrou.
2. O navegador vai avisar que **a conexão não é particular** ou que **o certificado não é confiável**. Isso é esperado:
   a Sonda gera um certificado próprio na instalação. Clique em **Avançado** e depois em **Continuar para o site**.
   Para tirar esse aviso, veja [Usar o certificado da empresa](#usar-o-certificado-da-empresa).
3. Informe o **código do primeiro acesso**, o nome da empresa (opcional), o seu nome, o usuário e uma senha de pelo
   menos 12 caracteres.
4. Clique em **Criar administrador** e entre com o usuário e a senha que você escolheu.

## 5. Deixar pronto para a equipe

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

A Sonda testa a porta antes de trocar. Se ela estiver ocupada por outro programa, a troca é recusada na hora. Se estiver livre, a Sonda reinicia na porta nova e o navegador vai sozinho para o endereço novo. Se mesmo assim a porta nova não abrir, a Sonda volta sozinha para a anterior e avisa na tela.

Depois, libere a porta nova no firewall: `sudo ufw allow 443/tcp`, ou `sudo firewall-cmd --permanent --add-port=443/tcp && sudo firewall-cmd --reload`.

A porta também pode ser trocada rodando o instalador de novo: ele pergunta a porta e mantém todo o resto.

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

## Backup e mudança de servidor

Em **Backup**, ligue o **backup automático**: todo dia, no horário escolhido, a Sonda gera um arquivo cifrado com a senha que você definir e guarda os mais recentes em `dados/backups`. Guarde a senha num cofre de senhas: sem ela, ninguém restaura. De vez em quando, clique em **Baixar** num deles e guarde fora do servidor.

**Restaurar:** na mesma tela, envie o arquivo e a senha. Todos os dados são trocados pelos do backup e a Sonda reinicia. Os dados de antes ficam em `dados/antes-da-restauracao`.

**Servidor novo:** instale a Sonda e, na tela de **Primeiro acesso**, abra **Restaurar um backup**. Informe o código de instalação, o arquivo e a senha, e entre com um usuário do backup. Porta e HTTPS do instalador não vão no backup: configure no servidor novo.

## Usar o certificado da empresa

Para um certificado emitido pela CA da própria empresa (o que a tela Endereço e HTTPS não gera):

1. Peça à equipe de infraestrutura o certificado (`.pem` ou `.crt`) e a chave privada, com o nome ou o IP do servidor.
2. Copie os dois arquivos para o servidor e deixe-os legíveis só para a Sonda:

   ```bash
   sudo cp cert-empresa.pem chave-empresa.pem /var/lib/sonda/tls/
   sudo chown sonda:sonda /var/lib/sonda/tls/*.pem
   sudo chmod 600 /var/lib/sonda/tls/*.pem
   ```
3. Edite a configuração com `sudo nano /var/lib/sonda/config.json`:

   ```json
   { "host": "0.0.0.0", "porta": 8443, "maxSimultaneas": 2,
     "https": { "cert": "/var/lib/sonda/tls/cert-empresa.pem", "key": "/var/lib/sonda/tls/chave-empresa.pem" } }
   ```
4. Reinicie: `sudo systemctl restart sonda`

Se o certificado tem certificados intermediários, coloque o do servidor e os intermediários no mesmo arquivo `cert`,
nessa ordem.

## Ligar, desligar e ver o que está acontecendo

```bash
sudo systemctl status sonda      # está rodando?
sudo systemctl restart sonda     # reiniciar
sudo systemctl stop sonda        # desligar
journalctl -u sonda -f           # acompanhar o registro ao vivo (Ctrl+C para sair)
```

## Onde ficam as coisas

| O quê | Onde |
|---|---|
| Programa | `/opt/sonda` |
| Dados: usuários, sistemas, histórico, tratamento das falhas, auditoria e certificado | `/var/lib/sonda` |
| Configuração (porta e HTTPS) | `/var/lib/sonda/config.json` |
| Serviço | `/etc/systemd/system/sonda.service` |

**Backup:** copie a pasta `/var/lib/sonda` inteira, por exemplo com `sudo tar czf sonda-backup.tar.gz -C /var/lib sonda`.
A pasta precisa ir completa: as senhas dos logins automáticos ficam cifradas com a chave `chave.bin`, que está nela.

## Atualizar

- **Pela tela (o jeito normal):** quando sai versão nova, o administrador vê um aviso no topo de todas as páginas.
  Abra **Atualizações** e clique em **Atualizar agora**. A Sonda confere a assinatura da versão nova, reinicia sozinha
  em poucos segundos e, se a versão nova não subir, volta sozinha para a anterior.
- **Pelo terminal:** baixe o instalador de novo e rode, como no [passo 2](#2-baixar-e-instalar-a-sonda). Usuários,
  sistemas, histórico e certificado ficam.

### Vindo da Sonda 1 (Node.js)

Rode o instalador como no [passo 2](#2-baixar-e-instalar-a-sonda). Ele troca o programa e o serviço e mantém os dados
de `/var/lib/sonda` (o formato é o mesmo). A tela **Atualizações** da Sonda 1.47 ou mais nova mostra o comando certo
para o seu servidor.

Se a Sonda 1 rodava de outro jeito (por exemplo, direto de um clone do git), informe onde estão os dados dela. O
instalador copia tudo para `/var/lib/sonda` e ajusta os caminhos do certificado; a pasta antiga fica intacta.
Antes, pare a Sonda antiga, para liberar a porta:

```bash
sudo bash instalar-linux.sh --dados-de /caminho/da/sonda/app/dados
```

## Desinstalar

```bash
sudo systemctl disable --now sonda
sudo rm /etc/systemd/system/sonda.service
sudo systemctl daemon-reload
sudo rm -rf /opt/sonda
sudo userdel sonda
```

Os dados continuam em `/var/lib/sonda`. Se não for reinstalar, apague a pasta também com `sudo rm -rf /var/lib/sonda`.

## Problemas comuns

| O que acontece | O que fazer |
|---|---|
| `A assinatura ... NÃO confere` | O arquivo baixado não é o publicado pelo projeto (download corrompido ou adulterado). Nada foi instalado. Baixe de novo pela [página de versões](https://github.com/icekinggs/sonda/releases/latest). |
| `Precisa do OpenSSL 3 para conferir a assinatura` | Instale o `openssl` (passo 1). Em sistemas muito antigos, baixe o executável e o `.sig` à mão e use `--exe`. |
| `A porta ... está em uso por` | Outro programa (às vezes a Sonda antiga, rodando fora do serviço) ocupa a porta. Pare esse programa e rode o instalador de novo. |
| Pela Cloudflare dá **erro 521** ("servidor fora do ar"), mas pelo IP abre | O modo SSL da Cloudflare está em **Flexible** (ela tenta a porta 80, sem HTTPS). No painel, em **Rules → Configuration Rules**, crie uma regra para o nome da Sonda com **SSL = Full** (não use *Full (strict)* com o certificado próprio: dá erro 526). |
| Horários 3 horas adiantados (servidor em UTC) | Desde a versão 1.12.1 a Sonda usa o horário de Brasília quando o servidor está em UTC. Para outro fuso, escolha em **Configurações → Fuso horário**. Vale para as telas, os relatórios e a agenda. |
| `Este instalador precisa de systemd` | A Sonda precisa de um Linux com systemd. Contêineres sem systemd não servem. |
| A página não abre | Rode `sudo systemctl status sonda`. Se o serviço tiver parado, veja o motivo com `journalctl -u sonda -n 50`. |
| Abre no servidor, mas não abre nos outros computadores | Veja o [passo 3](#3-liberar-a-porta-no-firewall). |
| `Não consegui ler o certificado HTTPS` no registro | Confira os caminhos em `config.json` e se os arquivos pertencem ao usuário `sonda`. |
| A varredura falha com erro de certificado | No cadastro do sistema, marque **Aceitar certificado interno**. |
