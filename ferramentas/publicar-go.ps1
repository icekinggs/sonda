# Gera uma versão da Sonda em Go para publicar como release do GitHub. NÃO publica nada: no fim mostra
# o comando "gh release create" para quem publica conferir e rodar.
#
#   .\ferramentas\publicar-go.ps1 -Versao 2.1.0 -Chave C:\Users\voce\.sonda-assinatura\chave-privada.pem [-Notas notas.md] [-Ramo main]
#
# O que sai em dist\go\<versão>\:
#   sonda-windows-amd64.exe, sonda-linux-amd64, sonda-linux-arm64   (executáveis, sem CGO)
#   <cada um>.sig                                                  (assinatura Ed25519, tipo "executavel")
#   Sonda-Setup-<versão>.exe, instalar-linux.sh                    (instaladores; o .exe precisa do Inno Setup 6)
#
# A versão, o commit (HEAD) e a data entram no executável por -ldflags -X (main.versaoNumero, main.versaoCommit,
# main.versaoData); "sonda --versao" mostra os três. A chave privada fica fora do repositório: só o caminho vem
# por parâmetro. Notas: arquivo de texto cuja 1ª linha é o título da release e as linhas "- " são os itens que os
# usuários veem depois de atualizar (comece o título com "Correção:" para aparecer como correção).
param(
  [Parameter(Mandatory = $true)][string]$Versao,
  [Parameter(Mandatory = $true)][string]$Chave,
  [string]$Notas = "",
  [string]$Ramo = "main",
  [string]$Repo = "icekinggs/sonda"
)
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent $PSScriptRoot
Set-Location $raiz

if ($Versao -notmatch '^\d{1,6}\.\d{1,6}\.\d{1,6}$') { throw "Versão inválida: use x.y.z (ex.: 2.1.0)." }
if (-not (Test-Path $Chave)) { throw "Chave privada não encontrada: $Chave" }
if ((Resolve-Path $Chave).Path.StartsWith($raiz, [StringComparison]::OrdinalIgnoreCase)) { throw "A chave privada não pode ficar dentro do repositório." }
if ($Notas -and -not (Test-Path $Notas)) { throw "Arquivo de notas não encontrado: $Notas" }
if (-not (Get-Command go -ErrorAction SilentlyContinue)) { $env:Path = "C:\Program Files\Go\bin;" + $env:Path }

$sujo = git status --porcelain --untracked-files=no
if ($sujo) { Write-Warning "Há mudanças não commitadas: o executável não corresponde exatamente ao commit $(git rev-parse --short HEAD)." }
$commit = (git rev-parse HEAD).Trim()
$data = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$saida = Join-Path $raiz "dist\go\$Versao"
New-Item -ItemType Directory -Force $saida | Out-Null

$alvos = @(
  @{ os = "windows"; arch = "amd64" },
  @{ os = "linux"; arch = "amd64" },
  @{ os = "linux"; arch = "arm64" }
)
$ldflags = "-s -w -X main.versaoNumero=$Versao -X main.versaoCommit=$commit -X main.versaoData=$data"
$arquivos = @()
$antes = @{ GOOS = $env:GOOS; GOARCH = $env:GOARCH; CGO_ENABLED = $env:CGO_ENABLED }
try {
  foreach ($a in $alvos) {
    $nome = "sonda-$($a.os)-$($a.arch)"
    if ($a.os -eq "windows") { $nome += ".exe" }
    $destino = Join-Path $saida $nome
    Write-Host "Compilando $nome..."
    $env:GOOS = $a.os; $env:GOARCH = $a.arch; $env:CGO_ENABLED = "0"
    # Sem -tags testechave: o executável publicado só aceita a chave do projeto.
    go build -trimpath -ldflags $ldflags -o $destino ./cmd/sonda
    if ($LASTEXITCODE -ne 0) { throw "Falhou a compilação de $nome." }
    $arquivos += $destino
  }
} finally {
  $env:GOOS = $antes.GOOS; $env:GOARCH = $antes.GOARCH; $env:CGO_ENABLED = $antes.CGO_ENABLED
}

# Confere que o executável desta máquina diz a versão certa (o atualizador faz o mesmo antes de ativar).
$local = Join-Path $saida "sonda-windows-amd64.exe"
if ($env:PROCESSOR_ARCHITECTURE -eq "AMD64" -and (Test-Path $local)) {
  $v = (& $local --versao | Select-Object -First 1).Trim()
  if ($v -ne $Versao) { throw "O executável diz ser a versão '$v', não a $Versao." }
}

Write-Host "Assinando..."
go run ./cmd/assinar -chave $Chave -tipo executavel @arquivos
if ($LASTEXITCODE -ne 0) { throw "Falhou a assinatura." }

$titulo = "Sonda $Versao"
$notasArg = "--notes `"`""
if ($Notas) {
  $titulo = (Get-Content $Notas -TotalCount 1 -Encoding UTF8).Trim()
  $corpo = Join-Path $saida "notas.md"
  Get-Content $Notas -Encoding UTF8 | Select-Object -Skip 1 | Set-Content $corpo -Encoding utf8
  $notasArg = "--notes-file `"$corpo`""
}
# Instaladores: o Sonda-Setup.exe (Windows, com o executável já dentro) e o script do Linux (baixa o
# executável da release e confere a assinatura). A última versão em Node manda o administrador para cá.
$extras = @()
$linux = Join-Path $saida "instalar-linux.sh"
[IO.File]::WriteAllText($linux, ((Get-Content (Join-Path $raiz "instalar\linux.sh") -Raw -Encoding UTF8) -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding $false))
$extras += $linux
try {
  & (Join-Path $raiz "instalar\exe\gerar-instalador.ps1") -Versao $Versao
  $setup = Join-Path $raiz "dist\Sonda-Setup-$Versao.exe"
  Copy-Item $setup $saida -Force
  $extras += (Join-Path $saida "Sonda-Setup-$Versao.exe")
} catch {
  Write-Warning "Sonda-Setup.exe não gerado ($($_.Exception.Message)). A release sai sem o instalador do Windows."
}
$lista = (($arquivos | ForEach-Object { "`"$_`" `"$_.sig`"" }) + ($extras | ForEach-Object { "`"$_`"" })) -join " "
Write-Host ""
Write-Host "Pronto em $saida. Para publicar (confira antes):"
Write-Host ""
Write-Host "  gh release create v$Versao --repo $Repo --target $Ramo --title `"$titulo`" $notasArg $lista"
Write-Host ""
Write-Host "O --target precisa ser o ramo configurado na tela Atualizações (as releases de outro ramo são ignoradas)."
