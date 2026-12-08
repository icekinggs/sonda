# Gera dist\Sonda-Setup-<versao>.exe. Precisa do Inno Setup 6 (winget install JRSoftware.InnoSetup).
# Baixa o Node.js LTS e o Nuclei oficiais e confere o SHA-256 de cada um antes de embutir.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$aqui = $PSScriptRoot
$build = Join-Path $aqui 'build'
New-Item -ItemType Directory -Force -Path "$build\node", "$build\bin", "$build\cache" | Out-Null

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

Write-Host '> Node.js LTS (Windows x64)'
$lts = (Invoke-RestMethod 'https://nodejs.org/dist/index.json') | Where-Object { $_.lts -and $_.files -contains 'win-x64-zip' } | Select-Object -First 1
$nome = "node-$($lts.version)-win-x64"
$somas = (Invoke-WebRequest "https://nodejs.org/dist/$($lts.version)/SHASUMS256.txt" -UseBasicParsing).Content
$hash = ($somas -split "`n" | Where-Object { $_ -match "\s$nome\.zip$" }) -replace '\s.*$', ''
Get-Conferido "https://nodejs.org/dist/$($lts.version)/$nome.zip" "$build\cache\$nome.zip" $hash
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead("$build\cache\$nome.zip")
try { [IO.Compression.ZipFileExtensions]::ExtractToFile(($zip.Entries | Where-Object FullName -eq "$nome/node.exe"), "$build\node\node.exe", $true) } finally { $zip.Dispose() }
Write-Host "  Node $($lts.version) ($($lts.lts))"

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

Write-Host '> Versão (commit do git)'
$commit = git -C (Join-Path $aqui '..') rev-parse HEAD
if (-not $commit) { throw 'Gere o instalador a partir do repositório git (precisa do commit para as atualizações).' }
if (git -C (Join-Path $aqui '..') status --porcelain -- . ':!dist' ':!windows/build') { Write-Host '  AVISO: há mudanças sem commit; o instalador vai dizer que é o commit' $commit.Substring(0, 7) }
$data = git -C (Join-Path $aqui '..') log -1 --format=%cI
"{""commit"": ""$commit"", ""data"": ""$data""}" | Set-Content "$build\versao.json" -Encoding ascii
Write-Host "  $($commit.Substring(0, 7))"

$versao = (Get-Content (Join-Path $aqui '..\package.json') -Raw | ConvertFrom-Json).version
Write-Host "> Compilando instalador $versao"
& $iscc /Q "/DVersao=$versao" (Join-Path $aqui 'sonda.iss')
if ($LASTEXITCODE) { throw "ISCC falhou ($LASTEXITCODE)" }
$saida = Resolve-Path (Join-Path $aqui "..\dist\Sonda-Setup-$versao.exe")
Write-Host "Pronto: $saida ($([math]::Round((Get-Item $saida).Length / 1MB, 1)) MB)"
