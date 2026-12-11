# Instala a Sonda como servico no Windows (tarefa de inicializacao, conta LOCAL SERVICE).
# Uso: abra o PowerShell como Administrador e rode:
#   powershell -ExecutionPolicy Bypass -File .\instalar\windows.ps1 -Exe .\sonda-windows-amd64.exe [-Porta 8443]
# Sem -Exe, usa o sonda.exe que estiver ao lado deste script (e o caso do Sonda-Setup.exe).
# Pode rodar de novo para atualizar: mantem dados, usuarios e certificado. Uma instalacao antiga, em Node,
# vira a versao em Go: os arquivos do Node saem e os dados continuam os mesmos (o formato e igual).
param([int]$Porta = 8443, [string]$Exe, [string]$Resultado)
$ErrorActionPreference = 'Stop'
# Qualquer erro vai para o Sonda-Setup.exe mostrar na tela (a 1a linha e descartavel: pode levar o BOM do UTF-8).
trap {
  if ($Resultado) {
    '-', "erro=$($_.Exception.Message) (linha $($_.InvocationInfo.ScriptLineNumber))" | Set-Content -Path $Resultado -Encoding utf8
    try { Stop-Transcript | Out-Null } catch {}
  }
  Write-Host "ERRO: $($_.Exception.Message)"
  exit 1
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host 'Abra o PowerShell como Administrador.'; exit 1 }

$app = Join-Path $env:ProgramFiles 'Sonda'
$dados = Join-Path $env:ProgramData 'Sonda'
$servidor = Join-Path $app 'servidor'   # a copia que abre a porta (caminho fixo para o firewall)
$instalado = Join-Path $app 'sonda.exe'
if (-not $Exe) { $Exe = Join-Path $PSScriptRoot 'sonda.exe' }
if (-not (Test-Path $Exe)) { Write-Host "Nao achei o executavel da Sonda ($Exe). Baixe o sonda-windows-amd64.exe da pagina de versoes do GitHub e passe com -Exe."; exit 1 }
$Exe = (Resolve-Path $Exe).Path
$linhas = @(& $Exe --versao 2>$null)
if ($LASTEXITCODE -ne 0 -or $linhas.Count -lt 2) { Write-Host "O arquivo $Exe nao e um executavel da Sonda."; exit 1 }
$versao = if ($linhas[0]) { $linhas[0] } else { "de desenvolvimento ($($linhas[1]))" }
if ($Resultado) { New-Item -ItemType Directory -Force $dados | Out-Null; Start-Transcript -Path (Join-Path $dados 'instalacao.log') -Force | Out-Null }
Write-Host "> Sonda $versao"

Write-Host '> Parando a Sonda (se estiver rodando)'
Stop-ScheduledTask -TaskName 'Sonda' -ErrorAction SilentlyContinue
# O servidor sai sozinho quando o inicializador para; espera para os arquivos ficarem livres.
for ($i = 0; $i -lt 20 -and (Get-Process -Name 'sonda-servidor', 'sonda' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$app\*" }); $i++) { Start-Sleep -Milliseconds 500 }
Get-Process -Name 'sonda-servidor', 'sonda' -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$app\*" } | Stop-Process -Force -ErrorAction SilentlyContinue

Write-Host "> Copiando o sistema para $app"
New-Item -ItemType Directory -Force -Path $app, (Join-Path $app 'bin'), $servidor, $dados | Out-Null
if ($Exe -ne $instalado) { Copy-Item $Exe $instalado -Force }
# A copia antiga do servidor sai: o inicializador grava a da versao instalada ao subir.
Remove-Item (Join-Path $servidor '*') -Force -ErrorAction SilentlyContinue

# Instalacao antiga em Node: tira os arquivos dela (os dados ficam).
foreach ($f in 'iniciar.js', 'server.js', 'scanner.js', 'banco.js', 'paginas.js', 'atualizacao.js', 'dominio.js', 'avisos.js', 'chamados.js', 'estilo.css', 'package.json', 'versao.json') {
  Remove-Item (Join-Path $app $f) -Force -ErrorAction SilentlyContinue
}
foreach ($d in 'fontes', 'node') { Remove-Item (Join-Path $app $d) -Recurse -Force -ErrorAction SilentlyContinue }
# Versoes baixadas pela atualizacao do Node (pastas com o commit) nao servem mais.
Get-ChildItem (Join-Path $dados 'versoes') -Directory -ErrorAction SilentlyContinue | Where-Object Name -match '^[0-9a-f]{40}$' | Remove-Item -Recurse -Force
# reinstalar volta para a versao deste pacote (descarta a versao baixada pela atualizacao)
Remove-Item (Join-Path $dados 'versao-ativa.json') -Force -ErrorAction SilentlyContinue

Write-Host '> Restringindo as pastas (so SYSTEM, Administradores e o servico)'
icacls $dados /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null
# O servico grava so a copia do servidor; o resto do programa continua so para leitura.
icacls $servidor /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

if (-not (Test-Path (Join-Path $app 'bin\nuclei.exe'))) {
  try {
    Write-Host '> Baixando o Nuclei (ultima versao oficial, conferindo o SHA-256)'
    $rel = Invoke-RestMethod 'https://api.github.com/repos/projectdiscovery/nuclei/releases/latest' -Headers @{ 'User-Agent' = 'sonda-instalador' }
    $zip = $rel.assets | Where-Object name -match '_windows_amd64\.zip$' | Select-Object -First 1
    $soma = $rel.assets | Where-Object name -match 'checksums\.txt$' | Select-Object -First 1
    $tmp = Join-Path $env:TEMP ('nuclei-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    Invoke-WebRequest $zip.browser_download_url -OutFile "$tmp\n.zip" -UseBasicParsing
    $c = (Invoke-WebRequest $soma.browser_download_url -UseBasicParsing).Content
    if ($c -is [byte[]]) { $c = [Text.Encoding]::UTF8.GetString($c) }
    $esperado = (($c -split "\r?\n") | Where-Object { $_ -match ('^[0-9a-f]{64}\s+' + [regex]::Escape($zip.name) + '$') } | Select-Object -First 1) -replace '\s.*$', ''
    if (-not $esperado -or (Get-FileHash "$tmp\n.zip" -Algorithm SHA256).Hash -ne $esperado.ToUpper()) { throw 'hash nao confere' }
    Expand-Archive "$tmp\n.zip" $tmp -Force
    Copy-Item "$tmp\nuclei.exe" (Join-Path $app 'bin') -Force
    Remove-Item $tmp -Recurse -Force
  } catch { Write-Host "  Nao consegui baixar o Nuclei ($($_.Exception.Message)); a Sonda funciona sem ele." }
}

$config = Join-Path $dados 'config.json'
if (-not (Test-Path $config)) {
  Write-Host '> Gerando certificado HTTPS proprio'
  $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
  $nomes = @($env:COMPUTERNAME, 'localhost') + @($ip | Where-Object { $_ })
  $cert = New-SelfSignedCertificate -DnsName $nomes -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddDays(825) -KeyExportPolicy Exportable -FriendlyName 'Sonda'
  $bytes = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
  $senha = [Convert]::ToBase64String($bytes)
  $pfx = Join-Path $dados 'sonda.pfx'
  Export-PfxCertificate -Cert $cert -FilePath $pfx -Password (ConvertTo-SecureString $senha -AsPlainText -Force) | Out-Null
  Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)"
  [ordered]@{ host = '0.0.0.0'; porta = $Porta; maxSimultaneas = 2; https = [ordered]@{ pfx = $pfx; senha = $senha } } |
    ConvertTo-Json | Set-Content -Path $config -Encoding ascii
}
$Porta = (Get-Content $config -Raw | ConvertFrom-Json).porta

Write-Host '> Criando o servico (inicia junto com o Windows)'
$acao = New-ScheduledTaskAction -Execute $instalado -Argument "--dados `"$dados`" --servidor-em `"$servidor`"" -WorkingDirectory $app
$gatilho = New-ScheduledTaskTrigger -AtStartup
# Nome da conta pelo SID: "NT AUTHORITY\LOCAL SERVICE" muda conforme o idioma ("AUTORIDADE NT\SERVICO LOCAL" no pt-BR).
$servicoLocal = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-19').Translate([Security.Principal.NTAccount]).Value
$conta = New-ScheduledTaskPrincipal -UserId $servicoLocal -LogonType ServiceAccount
$ajustes = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'Sonda' -Action $acao -Trigger $gatilho -Principal $conta -Settings $ajustes -Force | Out-Null
Start-ScheduledTask -TaskName 'Sonda'

# A regra vale para o programa que abre a porta (a copia fixa do servidor), nao para a porta:
# assim a porta pode mudar pela tela (Endereco e HTTPS) e a Sonda pode se atualizar sem mexer no firewall.
Remove-NetFirewallRule -DisplayName 'Sonda' -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'Sonda' -Direction Inbound -Protocol TCP -Program (Join-Path $servidor 'sonda-servidor.exe') -Action Allow -Profile Domain, Private | Out-Null
Write-Host '> Sonda liberada no firewall em qualquer porta dela (redes de dominio e privadas)'

$token = Join-Path $dados 'codigo-instalacao.txt'
$aberta = $false
for ($i = 0; $i -lt 30; $i++) {
  if (Get-NetTCPConnection -LocalPort $Porta -State Listen -ErrorAction SilentlyContinue) { $aberta = $true; break }
  Start-Sleep 1
}
if (-not $aberta) { throw "A Sonda nao abriu a porta $Porta em 30 segundos. Veja o Visualizador de Eventos ou rode $instalado --dados `"$dados`" para ver a mensagem." }
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
Write-Host ''
Write-Host "Pronto. Acesse: https://$($ip):$Porta"
if (Test-Path $token) { Write-Host "Codigo do primeiro acesso: $((Get-Content $token).Trim())" }
Write-Host 'O navegador vai avisar que o certificado e proprio: e esperado.'
Write-Host "Para usar o certificado da empresa, troque o .pfx em $config e reinicie a tarefa 'Sonda'."

# Para o Sonda-Setup.exe mostrar na tela final (arquivo temporario do instalador, apagado no fim).
if ($Resultado) {
  "endereco=https://$($ip):$Porta", "token=$(if (Test-Path $token) { (Get-Content $token).Trim() })" | Set-Content -Path $Resultado -Encoding ascii
  Stop-Transcript | Out-Null
}
