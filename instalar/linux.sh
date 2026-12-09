#!/usr/bin/env bash
# Instala a Sonda como serviço no Linux (systemd). Uso: sudo ./instalar/linux.sh [porta]
# Pode rodar de novo para atualizar: mantém dados, usuários e certificado.
set -euo pipefail

PORTA="${1:-8443}"
APP=/opt/sonda
DADOS=/var/lib/sonda
RAIZ="$(cd "$(dirname "$0")/.." && pwd)"   # pasta do repositório
ORIGEM="$RAIZ/app"                         # o sistema fica em app/

[ "$(id -u)" -eq 0 ] || { echo "Rode com sudo."; exit 1; }
command -v systemctl >/dev/null || { echo "Este instalador precisa de systemd."; exit 1; }
NODE="$(command -v node || true)"
if [ -z "$NODE" ] || [ "$("$NODE" -p 'process.versions.node.split(".").map(Number).reduce((a,b,i)=>i<2?a*1000+b:a,0)')" -lt 20011 ]; then
  echo "Precisa do Node.js 20.11 ou mais novo. No Ubuntu/Debian:"
  echo "  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo bash - && sudo apt-get install -y nodejs"
  exit 1
fi

echo "> Usuário de sistema 'sonda' (sem login)"
id sonda >/dev/null 2>&1 || useradd --system --home-dir "$DADOS" --shell /usr/sbin/nologin sonda

echo "> Copiando o sistema para $APP"
install -d -m 755 "$APP" "$APP/bin"
install -m 644 "$ORIGEM"/{iniciar.js,server.js,scanner.js,banco.js,paginas.js,atualizacao.js,dominio.js,avisos.js,chamados.js,estilo.css} "$RAIZ/package.json" "$APP/"
install -d -m 755 "$APP/fontes" && install -m 644 "$ORIGEM"/fontes/*.woff2 "$APP/fontes/"
# versão instalada = commit do git (a tela de Atualizações compara com o GitHub)
COMMIT="$(git -c safe.directory="$RAIZ" -C "$RAIZ" rev-parse HEAD 2>/dev/null || true)"
if [ -n "$COMMIT" ]; then echo "{\"commit\": \"$COMMIT\"}" > "$APP/versao.json"; elif [ -f "$RAIZ/versao.json" ]; then install -m 644 "$RAIZ/versao.json" "$APP/"; fi
install -d -m 700 -o sonda -g sonda "$DADOS"
# reinstalar volta para a versão deste pacote (descarta a versão baixada pela atualização)
rm -f "$DADOS/versao-ativa.json"

ARQ="$(uname -m)"; case "$ARQ" in x86_64) ARQ=amd64;; aarch64|arm64) ARQ=arm64;; *) ARQ="";; esac
if [ -n "$ARQ" ] && command -v curl >/dev/null && command -v unzip >/dev/null; then
  echo "> Baixando o Nuclei (última versão oficial)"
  URL="$(curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep -o "https://[^\"]*nuclei_[0-9.]*_linux_${ARQ}\.zip" | head -1 || true)"
  if [ -n "$URL" ]; then
    TMP="$(mktemp -d)"; curl -fsSL "$URL" -o "$TMP/n.zip" && unzip -oq "$TMP/n.zip" nuclei -d "$TMP" && install -m 755 "$TMP/nuclei" "$APP/bin/nuclei"; rm -rf "$TMP"
  else echo "  Não consegui achar o download; a Sonda funciona sem ele."; fi
else
  echo "> Pulando o Nuclei (precisa de curl e unzip). A Sonda funciona sem ele."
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
PORTA="$(grep -o '"porta": *[0-9]*' "$DADOS/config.json" | grep -o '[0-9]*$')"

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
ExecStart=$NODE $APP/iniciar.js --dados $DADOS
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
systemctl enable --now sonda >/dev/null
systemctl restart sonda

if command -v ufw >/dev/null && ufw status | grep -q active; then ufw allow "$PORTA/tcp" >/dev/null; echo "> Porta $PORTA liberada no ufw"; fi

sleep 2
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "Pronto. Acesse: https://${IP:-IP-DO-SERVIDOR}:$PORTA"
if [ -f "$DADOS/codigo-instalacao.txt" ]; then
  echo "Código do primeiro acesso: $(cat "$DADOS/codigo-instalacao.txt")"
fi
echo "O navegador vai avisar que o certificado é próprio: é esperado. Para usar o certificado da empresa,"
echo "troque cert/key em $DADOS/config.json e rode: sudo systemctl restart sonda"
echo "Logs: journalctl -u sonda -f"
