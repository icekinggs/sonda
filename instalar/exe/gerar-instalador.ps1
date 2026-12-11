# Gera dist\Sonda-Setup-<versao>.exe. Precisa do Inno Setup 6 (winget install JRSoftware.InnoSetup).
# Usa o executavel da versao gerado por ferramentas\publicar-go.ps1 (dist\go\<versao>\sonda-windows-amd64.exe,
# ja assinado) e baixa o Nuclei oficial conferindo o SHA-256 antes de embutir.
#   .\instalar\exe\gerar-instalador.ps1 -Versao 2.0.0
param([Parameter(Mandatory = $true)][string]$Versao)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$aqui = $PSScriptRoot
$raiz = Resolve-Path (Join-Path $aqui '..\..')
$build = Join-Path $aqui 'build'
New-Item -ItemType Directory -Force -Path "$build\bin", "$build\cache" | Out-Null

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe") |
  Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 não encontrado. Instale com: winget install JRSoftware.InnoSetup' }

function Get-Conferido($url, $destino, $hashEsperado) {
  if (-not (Test-Path $destino) -or (Get-FileHash $destino -Algorithm SHA256).Hash -ne $hashEsperado.ToUpper()) {
    Write-Host "  baixando $url"
    Invoke-WebRequest $url -OutFile $destino -UseBasicParsing
  }
  $h = (Get-FileHash $destino -Algorithm SHA256).Hash
  if ($h -ne $hashEsperado.ToUpper()) { Remove-Item $destino; throw "Hash não confere para $url (download corrompido ou adulterado)." }
}

Write-Host "> Sonda $Versao (Windows x64)"
$exe = Join-Path $raiz "dist\go\$Versao\sonda-windows-amd64.exe"
if (-not (Test-Path $exe) -or -not (Test-Path "$exe.sig")) { throw "Rode antes: .\ferramentas\publicar-go.ps1 -Versao $Versao -Chave <chave> (gera e assina $exe)." }
$v = (& $exe --versao | Select-Object -First 1)
if ($v -ne $Versao) { throw "O executavel diz ser a versao '$v', nao a $Versao." }
Copy-Item $exe "$build\sonda.exe" -Force
Remove-Item "$build\node", "$build\versao.json" -Recurse -Force -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem

Write-Host '> Nuclei (Windows x64)'
try {
  $rel = Invoke-RestMethod 'https://api.github.com/repos/projectdiscovery/nuclei/releases/latest' -Headers @{ 'User-Agent' = 'sonda-build' }
  $ativo = $rel.assets | Where-Object name -match '_windows_amd64\.zip$' | Select-Object -First 1
  $soma = $rel.assets | Where-Object name -match 'checksums\.txt$' | Select-Object -First 1
  $c = (Invoke-WebRequest $soma.browser_download_url -UseBasicParsing).Content
  if ($c -is [byte[]]) { $c = [Text.Encoding]::UTF8.GetString($c) }
  $linhas = $c -split "\r?\n"
  $hash = ($linhas | Where-Object { $_ -match ('^[0-9a-f]{64}\s+' + [regex]::Escape($ativo.name) + '$') } | Select-Object -First 1) -replace '\s.*$', ''
  if (-not $hash) { throw 'hash do Nuclei não encontrado no checksums.txt' }
  Get-Conferido $ativo.browser_download_url "$build\cache\$($ativo.name)" $hash
  $zip = [IO.Compression.ZipFile]::OpenRead("$build\cache\$($ativo.name)")
  try { [IO.Compression.ZipFileExtensions]::ExtractToFile(($zip.Entries | Where-Object Name -eq 'nuclei.exe'), "$build\bin\nuclei.exe", $true) } finally { $zip.Dispose() }
  Write-Host "  Nuclei $($rel.tag_name)"
} catch {
  Write-Host "  Não consegui baixar o Nuclei ($($_.Exception.Message)). O instalador sai sem ele."
  Remove-Item "$build\bin\nuclei.exe" -ErrorAction SilentlyContinue
}

$versao = $Versao
Write-Host "> Compilando instalador $versao"
& $iscc /Q "/DVersao=$versao" (Join-Path $aqui 'sonda.iss')
if ($LASTEXITCODE) { throw "ISCC falhou ($LASTEXITCODE)" }
$saida = Resolve-Path (Join-Path $raiz "dist\Sonda-Setup-$versao.exe")
Write-Host "Pronto: $saida ($([math]::Round((Get-Item $saida).Length / 1MB, 1)) MB)"
