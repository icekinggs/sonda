#!/usr/bin/env bash
# Instala a Sonda como serviço no Linux (systemd).
#   sudo bash instalar-linux.sh                      baixa a última versão do GitHub (assinatura conferida)
#   sudo bash instalar-linux.sh --exe ./sonda-linux-amd64 [--porta 8443]
#   sudo bash instalar-linux.sh --versao 2.0.0                  uma versão específica (inclusive pré-lançamento, para testar)
#   sudo bash instalar-linux.sh --dados-de /root/sonda/app/dados    traz os dados de uma Sonda que rodava de outro jeito
# Sem --porta, pergunta a porta (sugere a atual; Enter mantém). Pode rodar de novo para atualizar: mantém dados, usuários e
# certificado. Uma instalação antiga, em Node, vira a versão em Go: os arquivos do Node saem, os dados ficam.
set -euo pipefail

REPO="${SONDA_REPO:-icekinggs/sonda}"
APP=/opt/sonda
DADOS=/var/lib/sonda
AQUI="$(cd "$(dirname "$0")" && pwd)"
PORTA=""; EXE=""; DE=""; VERSAO=""
while [ $# -gt 0 ]; do
  case "$1" in
    --exe) EXE="${2:-}"; shift 2;;
    --porta) PORTA="${2:-}"; shift 2;;
    --dados-de) DE="${2:-}"; shift 2;;
    --versao) VERSAO="${2#v}"; shift 2;;
    [0-9]*) PORTA="$1"; shift;;   # forma antiga: linux.sh 8443
    *) echo "Opção desconhecida: $1"; exit 1;;
  esac
done

case "$VERSAO" in ''|[0-9]*.[0-9]*.[0-9]*) ;; *) echo "Versão inválida: $VERSAO (use, por exemplo, 2.0.0)"; exit 1;; esac
case "$VERSAO" in *[!0-9.]*) echo "Versão inválida: $VERSAO"; exit 1;; esac
[ "$(id -u)" -eq 0 ] || { echo "Rode com sudo."; exit 1; }
command -v systemctl >/dev/null || { echo "Este instalador precisa de systemd."; exit 1; }
ARQ="$(uname -m)"; case "$ARQ" in x86_64) ARQ=amd64;; aarch64|arm64) ARQ=arm64;; *) echo "Processador $ARQ não suportado (só amd64 e arm64)."; exit 1;; esac
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# Chave pública do projeto (a mesma embutida no executável): confere que o executável é o publicado.
cat > "$TMP/chave.pem" <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAwPqkoLGg0x1HhGpdRLa2tx352BMVVbcBu1xi1nrL1MY=
-----END PUBLIC KEY-----
EOF
conferir() { # conferir ARQUIVO ARQUIVO.sig -> 0 se a assinatura confere
  { printf 'sonda-executavel-v1\n'; cat "$1"; } > "$TMP/msg"
  base64 -d < "$2" > "$TMP/sig.bin" 2>/dev/null || return 1
  openssl pkeyutl -verify -pubin -inkey "$TMP/chave.pem" -rawin -in "$TMP/msg" -sigfile "$TMP/sig.bin" >/dev/null 2>&1
}
podeConferir() { command -v openssl >/dev/null && openssl pkeyutl -help 2>&1 | grep -q rawin; }

if [ -z "$EXE" ]; then
  for c in "$AQUI/sonda-linux-$ARQ" "$AQUI/sonda"; do [ -f "$c" ] && { EXE="$c"; break; }; done
fi
if [ -z "$EXE" ]; then
  command -v curl >/dev/null || { echo "Precisa do curl para baixar a Sonda (ou passe --exe com o executável)."; exit 1; }
  podeConferir || { echo "Precisa do OpenSSL 3 para conferir a assinatura do download (ou passe --exe com um executável já conferido)."; exit 1; }
  if [ -n "$VERSAO" ]; then
    echo "> Baixando a versão $VERSAO de github.com/$REPO"
    URL="https://github.com/$REPO/releases/download/v$VERSAO/sonda-linux-$ARQ"
  else
    echo "> Baixando a última versão de github.com/$REPO"
    URL="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep -o "https://[^\"]*/sonda-linux-${ARQ}\"" | tr -d '"' | head -1 || true)"
    [ -n "$URL" ] || { echo "Não achei sonda-linux-$ARQ na última versão publicada."; exit 1; }
  fi
  curl -fsSL "$URL" -o "$TMP/sonda" && curl -fsSL "$URL.sig" -o "$TMP/sonda.sig" || { echo "Não consegui baixar $URL (a versão existe?)."; exit 1; }
  conferir "$TMP/sonda" "$TMP/sonda.sig" || { echo "A assinatura do executável baixado NÃO confere. Instalação cancelada."; exit 1; }
  echo "  assinatura conferida"
  EXE="$TMP/sonda"
elif [ -f "$EXE.sig" ]; then
  if podeConferir; then
    conferir "$EXE" "$EXE.sig" || { echo "A assinatura de $EXE NÃO confere com $EXE.sig. Instalação cancelada."; exit 1; }
    echo "> Assinatura de $(basename "$EXE") conferida"
  else echo "> Aviso: sem OpenSSL 3 para conferir $EXE.sig"; fi
else
  echo "> Aviso: $EXE sem o arquivo .sig ao lado; a assinatura não foi conferida."
fi
chmod +x "$EXE"
VERSAO="$("$EXE" --versao 2>/dev/null | head -1 || true)"
"$EXE" --versao >/dev/null 2>&1 || { echo "$EXE não é um executável da Sonda para esta máquina."; exit 1; }
echo "> Sonda ${VERSAO:-de desenvolvimento}"

portaValida() { case "$1" in ''|*[!0-9]*) return 1;; esac; [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
if [ -n "$PORTA" ] && ! portaValida "$PORTA"; then echo "Porta inválida: $PORTA (use de 1 a 65535)"; exit 1; fi

echo "> Usuário de sistema 'sonda' (sem login)"
id sonda >/dev/null 2>&1 || useradd --system --home-dir "$DADOS" --shell /usr/sbin/nologin sonda

echo "> Parando a Sonda (se estiver rodando)"
systemctl stop sonda 2>/dev/null || true

# Dados de uma Sonda que rodava de outro jeito (clone do git, outro serviço): o serviço antigo diz onde estavam.
if [ -z "$DE" ] && [ -f /etc/systemd/system/sonda.service ]; then
  ANTIGO="$(grep -o -- '--dados [^ ]*' /etc/systemd/system/sonda.service | head -1 | cut -d' ' -f2 || true)"
  if [ -n "$ANTIGO" ] && [ "$ANTIGO" != "$DADOS" ]; then DE="$ANTIGO"; fi
fi
if [ -n "$DE" ]; then
  DE="$(cd "$DE" 2>/dev/null && pwd)" || { echo "Pasta de dados não encontrada: $DE"; exit 1; }
  [ -f "$DE/usuarios.json" ] || { echo "$DE não parece a pasta de dados da Sonda (falta usuarios.json)."; exit 1; }
  if [ "$DE" != "$DADOS" ]; then
    if [ -f "$DADOS/usuarios.json" ]; then
      echo "Já existem dados da Sonda em $DADOS. Para não misturar, nada foi copiado de $DE."
      echo "Se quiser os de $DE, mova $DADOS para outro lugar e rode de novo."; exit 1
    fi
    echo "> Copiando os dados de $DE para $DADOS"
    install -d -m 700 "$DADOS"
    cp -a "$DE/." "$DADOS/"
    # Caminhos do certificado no config.json apontavam para a pasta antiga.
    if [ -f "$DADOS/config.json" ]; then sed -i "s#\"$DE/#\"$DADOS/#g" "$DADOS/config.json"; fi
    chown -R sonda:sonda "$DADOS"
    echo "  Os dados antigos continuam em $DE: apague depois de conferir que está tudo certo."
  fi
fi

# Assistente: pergunta a porta, sugerindo a atual (ou 8443 na primeira instalação). Lê do terminal mesmo
# quando o script vem por "curl ... | sudo bash"; sem terminal (automação), fica a atual.
ATUAL=""
if [ -f "$DADOS/config.json" ]; then ATUAL="$(grep -o '"porta": *[0-9]*' "$DADOS/config.json" | grep -o '[0-9]*$' || true)"; fi
if [ -z "$PORTA" ] && (exec </dev/tty) 2>/dev/null; then
  while :; do
    read -r -p "Em qual porta a Sonda vai atender? A equipe acessa https://IP-DO-SERVIDOR:PORTA [${ATUAL:-8443}]: " PORTA </dev/tty || PORTA=""
    PORTA="${PORTA:-${ATUAL:-8443}}"
    portaValida "$PORTA" && break
    echo "  Porta inválida: use um número de 1 a 65535."
  done
fi
PORTA="${PORTA:-${ATUAL:-8443}}"

echo "> Copiando o sistema para $APP"
install -d -m 755 "$APP" "$APP/bin"
install -m 755 "$EXE" "$APP/sonda.novo" && mv -f "$APP/sonda.novo" "$APP/sonda"
# Instalação antiga em Node: tira os arquivos dela (os dados ficam).
rm -f "$APP"/{iniciar.js,server.js,scanner.js,banco.js,paginas.js,atualizacao.js,dominio.js,avisos.js,chamados.js,estilo.css,package.json,versao.json}
rm -rf "$APP/fontes"
install -d -m 700 -o sonda -g sonda "$DADOS"
# Versões baixadas pela atualização do Node (pastas com o commit) não servem mais.
find "$DADOS/versoes" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended -regex '.*/[0-9a-f]{40}' -exec rm -rf {} + 2>/dev/null || true
# reinstalar volta para a versão deste pacote (descarta a versão baixada pela atualização)
rm -f "$DADOS/versao-ativa.json"

if [ ! -x "$APP/bin/nuclei" ]; then
  if command -v curl >/dev/null && command -v unzip >/dev/null && command -v sha256sum >/dev/null; then
    echo "> Baixando o Nuclei (última versão oficial, conferindo o SHA-256)"
    REL="$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest || true)"
    URL="$(printf '%s' "$REL" | grep -o "https://[^\"]*nuclei_[0-9.]*_linux_${ARQ}\.zip" | head -1 || true)"
    SOMAS="$(printf '%s' "$REL" | grep -o 'https://[^"]*checksums\.txt' | head -1 || true)"
    if [ -n "$URL" ] && [ -n "$SOMAS" ] && curl -fsSL "$URL" -o "$TMP/n.zip" && curl -fsSL "$SOMAS" -o "$TMP/somas.txt" \
      && [ "$(grep " $(basename "$URL")\$" "$TMP/somas.txt" | cut -d' ' -f1)" = "$(sha256sum "$TMP/n.zip" | cut -d' ' -f1)" ] \
      && unzip -oq "$TMP/n.zip" nuclei -d "$TMP"; then
      install -m 755 "$TMP/nuclei" "$APP/bin/nuclei"
    else echo "  Não consegui baixar (ou conferir) o Nuclei; a Sonda funciona sem ele."; fi
  else
    echo "> Pulando o Nuclei (precisa de curl, unzip e sha256sum). A Sonda funciona sem ele."
  fi
fi

if [ ! -f "$DADOS/config.json" ]; then
  echo "> Gerando certificado HTTPS próprio"
  IP="$(hostname -I 2>/dev/null | awk '{print $1}')"; NOME="$(hostname)"
  install -d -m 700 -o sonda -g sonda "$DADOS/tls"
  openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes -subj "/CN=$NOME" \
    -addext "subjectAltName=DNS:$NOME,DNS:localhost${IP:+,IP:$IP}" \
    -keyout "$DADOS/tls/chave.pem" -out "$DADOS/tls/cert.pem" 2>/dev/null
  cat > "$DADOS/config.json" <<EOF
{ "host": "0.0.0.0", "porta": $PORTA, "maxSimultaneas": 2,
  "https": { "cert": "$DADOS/tls/cert.pem", "key": "$DADOS/tls/chave.pem" } }
EOF
  chown -R sonda:sonda "$DADOS"; chmod 600 "$DADOS/tls/"*.pem "$DADOS/config.json"
fi
if [ -n "$ATUAL" ] && [ "$PORTA" != "$ATUAL" ]; then
  sed -i "s/\"porta\": *[0-9]*/\"porta\": $PORTA/" "$DADOS/config.json"
  echo "> Porta trocada de $ATUAL para $PORTA"
fi
# Certificado fora da pasta de dados (ex.: /etc/letsencrypt): o serviço roda como "sonda" e precisa conseguir ler.
for c in $(grep -o '"\(cert\|key\|pfx\)": *"[^"]*"' "$DADOS/config.json" | sed 's/.*: *"\(.*\)"/\1/'); do
  case "$c" in /*) ;; *) c="$DADOS/$c";; esac
  if ! runuser -u sonda -- test -r "$c" 2>/dev/null; then
    echo "> Aviso: o usuário 'sonda' não consegue ler $c (certificado no config.json). Copie para $DADOS/tls/ e ajuste o caminho."
  fi
done
# Outra Sonda (ou outro programa) ainda na porta: a nova não conseguiria subir.
if ss -ltnp 2>/dev/null | awk '{print $4, $NF}' | grep -q ":$PORTA "; then
  echo "A porta $PORTA está em uso por: $(ss -ltnp 2>/dev/null | grep ":$PORTA " | grep -o 'users:(([^)]*' | head -1 | sed 's/users:((//')"
  echo "Pare esse programa (por exemplo, a Sonda antiga rodando fora do serviço) e rode este instalador de novo."
  exit 1
fi

echo "> Criando o serviço"
cat > /etc/systemd/system/sonda.service <<EOF
[Unit]
Description=Sonda - varredura de aplicacoes web
After=network-online.target
Wants=network-online.target

[Service]
User=sonda
Group=sonda
Environment=HOME=$DADOS
ExecStart=$APP/sonda --dados $DADOS
Restart=on-failure
RestartSec=3
# Endurecimento: o processo só escreve na pasta de dados e não ganha privilégios.
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$DADOS
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
# Unica permissao: abrir portas abaixo de 1024 (como a 443), para a porta poder mudar pela tela.
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable sonda >/dev/null
systemctl restart sonda

# Firewall: ufw (Ubuntu, Debian) ou firewalld (Oracle Linux, Red Hat, Rocky, Alma, Fedora).
if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow "$PORTA/tcp" >/dev/null; echo "> Porta $PORTA liberada no ufw"; fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  if firewall-cmd --permanent --add-port="$PORTA/tcp" >/dev/null && firewall-cmd --reload >/dev/null; then
    echo "> Porta $PORTA liberada no firewalld"
  else
    echo "> Aviso: não consegui liberar a porta $PORTA no firewalld. Rode: firewall-cmd --permanent --add-port=$PORTA/tcp && firewall-cmd --reload"
  fi
fi

ABERTA=""
for _ in $(seq 1 30); do
  if ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$PORTA\$"; then ABERTA=1; break; fi
  sleep 1
done
[ -n "$ABERTA" ] || { echo "A Sonda não abriu a porta $PORTA em 30 segundos. Veja: journalctl -u sonda -n 50"; exit 1; }
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "Pronto. Acesse: https://${IP:-IP-DO-SERVIDOR}:$PORTA"
if [ -f "$DADOS/codigo-instalacao.txt" ]; then
  echo "Código do primeiro acesso: $(cat "$DADOS/codigo-instalacao.txt")"
fi
echo "O navegador vai avisar que o certificado é próprio: é esperado. Para usar o certificado da empresa,"
echo "troque cert/key em $DADOS/config.json e rode: sudo systemctl restart sonda"
echo "Logs: journalctl -u sonda -f"
