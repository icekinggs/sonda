# Instala a Sonda como servico no Windows (tarefa de inicializacao, conta LOCAL SERVICE).
# Uso: abra o PowerShell como Administrador na pasta da Sonda e rode:
#   powershell -ExecutionPolicy Bypass -File .\instalar\windows.ps1 [-Porta 8443]
# Pode rodar de novo para atualizar: mantem dados, usuarios e certificado.
# O Sonda-Setup.exe chama este mesmo script com -Node apontando para o Node embutido.
param([int]$Porta = 8443, [string]$Node, [string]$Resultado)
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

$embutido = Join-Path $PSScriptRoot 'node\node.exe'
$node = if ($Node) { $Node } elseif (Test-Path $embutido) { $embutido } else { (Get-Command node -ErrorAction SilentlyContinue).Source }
if (-not $node) { Write-Host 'Instale o Node.js 20.11+ (https://nodejs.org ou: winget install OpenJS.NodeJS.LTS) e rode de novo.'; exit 1 }
$v = [version](& $node -p 'process.versions.node')
if ($v -lt [version]'20.11') { Write-Host "Node $v e antigo demais. Precisa do 20.11 ou mais novo."; exit 1 }

$app = Join-Path $env:ProgramFiles 'Sonda'
$dados = Join-Path $env:ProgramData 'Sonda'
$origem = $PSScriptRoot
# Rodando do repositorio (instalar\windows.ps1): o sistema fica em ..\app e o package.json em ..
$raiz = Split-Path $origem -Parent
$codigo = Join-Path $raiz 'app'
if ($Resultado) { New-Item -ItemType Directory -Force $dados | Out-Null; Start-Transcript -Path (Join-Path $dados 'instalacao.log') -Force | Out-Null }

Write-Host "> Copiando o sistema para $app"
New-Item -ItemType Directory -Force -Path $app, (Join-Path $app 'bin'), $dados | Out-Null
if ($origem.TrimEnd('\') -ne $app) { foreach ($f in 'iniciar.js', 'server.js', 'scanner.js', 'banco.js', 'paginas.js', 'atualizacao.js', 'dominio.js', 'avisos.js', 'chamados.js', 'estilo.css') { Copy-Item (Join-Path $codigo $f) $app -Force }
  Copy-Item (Join-Path $raiz 'package.json') $app -Force
  New-Item -ItemType Directory -Force -Path (Join-Path $app 'fontes') | Out-Null; Copy-Item (Join-Path $codigo 'fontes\*.woff2') (Join-Path $app 'fontes') -Force
  $commit = if (Get-Command git -ErrorAction SilentlyContinue) { git -C $raiz rev-parse HEAD 2>$null }
  if ($commit) { "{""commit"": ""$commit""}" | Set-Content (Join-Path $app 'versao.json') -Encoding ascii } }
# reinstalar volta para a versao deste pacote (descarta a versao baixada pela atualizacao)
Remove-Item (Join-Path $dados 'versao-ativa.json') -Force -ErrorAction SilentlyContinue

Write-Host '> Restringindo a pasta de dados (so SYSTEM, Administradores e o servico)'
icacls $dados /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)M' | Out-Null

if (-not (Test-Path (Join-Path $app 'bin\nuclei.exe'))) {
  try {
    Write-Host '> Baixando o Nuclei (ultima versao oficial)'
    $rel = Invoke-RestMethod 'https://api.github.com/repos/projectdiscovery/nuclei/releases/latest' -Headers @{ 'User-Agent' = 'sonda-instalador' }
    $zip = $rel.assets | Where-Object name -match '_windows_amd64\.zip$' | Select-Object -First 1
    $tmp = Join-Path $env:TEMP ('nuclei-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    Invoke-WebRequest $zip.browser_download_url -OutFile "$tmp\n.zip" -UseBasicParsing
    Expand-Archive "$tmp\n.zip" $tmp -Force
    Copy-Item "$tmp\nuclei.exe" (Join-Path $app 'bin') -Force
    Remove-Item $tmp -Recurse -Force
  } catch { Write-Host '  Nao consegui baixar o Nuclei; a Sonda funciona sem ele.' }
}

$config = Join-Path $dados 'config.json'
if (-not (Test-Path $config)) {
  Write-Host '> Gerando certificado HTTPS proprio'
  $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1).IPAddress
  $nomes = @($env:COMPUTERNAME, 'localhost') + @($ip | Where-Object { $_ })
  $cert = New-SelfSignedCertificate -DnsName $nomes -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddDays(825) -KeyExportPolicy Exportable -FriendlyName 'Sonda'
  $senha = [Convert]::ToBase64String((1..24 | ForEach-Object { Get-Random -Maximum 256 }) -as [byte[]])
  $pfx = Join-Path $dados 'sonda.pfx'
  Export-PfxCertificate -Cert $cert -FilePath $pfx -Password (ConvertTo-SecureString $senha -AsPlainText -Force) | Out-Null
  Remove-Item "Cert:\LocalMachine\My\$($cert.Thumbprint)"
  [ordered]@{ host = '0.0.0.0'; porta = $Porta; maxSimultaneas = 2; https = [ordered]@{ pfx = $pfx; senha = $senha } } |
    ConvertTo-Json | Set-Content -Path $config -Encoding ascii
}
$Porta = (Get-Content $config -Raw | ConvertFrom-Json).porta

Write-Host '> Criando o servico (inicia junto com o Windows)'
$acao = New-ScheduledTaskAction -Execute $node -Argument "`"$app\iniciar.js`" --dados `"$dados`"" -WorkingDirectory $app
$gatilho = New-ScheduledTaskTrigger -AtStartup
# Nome da conta pelo SID: "NT AUTHORITY\LOCAL SERVICE" muda conforme o idioma ("AUTORIDADE NT\SERVIÇO LOCAL" no pt-BR).
$servicoLocal = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-19').Translate([Security.Principal.NTAccount]).Value
$conta = New-ScheduledTaskPrincipal -UserId $servicoLocal -LogonType ServiceAccount
$ajustes = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Stop-ScheduledTask -TaskName 'Sonda' -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName 'Sonda' -Action $acao -Trigger $gatilho -Principal $conta -Settings $ajustes -Force | Out-Null
Start-ScheduledTask -TaskName 'Sonda'

# Com o Node embutido (so a Sonda usa), a regra vale para o programa e nao para a porta:
# assim a porta pode mudar pela tela (Endereco e HTTPS) sem mexer no firewall.
Remove-NetFirewallRule -DisplayName 'Sonda' -ErrorAction SilentlyContinue
if ($node -like (Join-Path $app '*')) {
  New-NetFirewallRule -DisplayName 'Sonda' -Direction Inbound -Protocol TCP -Program $node -Action Allow -Profile Domain, Private | Out-Null
  Write-Host '> Sonda liberada no firewall em qualquer porta dela (redes de dominio e privadas)'
} else {
  New-NetFirewallRule -DisplayName 'Sonda' -Direction Inbound -Protocol TCP -LocalPort $Porta -Action Allow -Profile Domain, Private | Out-Null
  Write-Host "> Porta $Porta liberada no firewall (redes de dominio e privadas)"
}

$token = Join-Path $dados 'codigo-instalacao.txt'
if (-not (Test-Path (Join-Path $dados 'usuarios.json'))) { for ($i = 0; $i -lt 30 -and -not (Test-Path $token); $i++) { Start-Sleep 1 } }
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
