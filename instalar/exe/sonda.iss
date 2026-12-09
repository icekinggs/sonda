; Instalador Windows da Sonda (Inno Setup 6). Não compile direto: use instalar\exe\gerar-instalador.ps1,
; que baixa o Node e o Nuclei conferindo o hash e passa a versão.
#ifndef Versao
  #define Versao "0.0.0"
#endif

[Setup]
AppId={{8F3C2A51-6B7D-4E2A-9C1F-5A0D3E7B9C21}
AppName=Sonda
AppVersion={#Versao}
AppVerName=Sonda {#Versao}
AppPublisher=Sonda
; O script de configuração assume esta pasta fixa.
DefaultDirName={autopf}\Sonda
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\dist
OutputBaseFilename=Sonda-Setup-{#Versao}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=Sonda
UninstallDisplayIcon={app}\node\node.exe
SetupLogging=yes
CloseApplications=no

[Languages]
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Files]
Source: "..\..\app\iniciar.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\server.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\scanner.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\banco.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\paginas.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\atualizacao.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\dominio.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\avisos.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\chamados.js"; DestDir: "{app}"; Flags: ignoreversion
Source: "build\versao.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\estilo.css"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\app\fontes\*.woff2"; DestDir: "{app}\fontes"; Flags: ignoreversion
Source: "..\..\app\fontes\OFL.txt"; DestDir: "{app}\fontes"; Flags: ignoreversion
Source: "..\..\package.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\windows.ps1"; DestDir: "{app}"; DestName: "instalar-windows.ps1"; Flags: ignoreversion
Source: "build\node\node.exe"; DestDir: "{app}\node"; Flags: ignoreversion
Source: "build\bin\nuclei.exe"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist

[INI]
Filename: "{app}\Sonda.url"; Section: "InternetShortcut"; Key: "URL"; String: "https://localhost:{code:PortaFinal}"

[Icons]
Name: "{autoprograms}\Sonda"; Filename: "{app}\Sonda.url"; IconFilename: "{app}\node\node.exe"

[Run]
Filename: "https://localhost:{code:PortaFinal}"; Description: "Abrir a Sonda no navegador"; Flags: postinstall shellexec nowait skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -Command ""Stop-ScheduledTask -TaskName Sonda -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName Sonda -Confirm:$false -ErrorAction SilentlyContinue; Remove-NetFirewallRule -DisplayName Sonda -ErrorAction SilentlyContinue"""; Flags: runhidden; RunOnceId: "RemoverServico"

[UninstallDelete]
Type: files; Name: "{app}\Sonda.url"
Type: dirifempty; Name: "{app}\bin"
Type: dirifempty; Name: "{app}"

[Code]
var
  PaginaPorta: TInputQueryWizardPage;
  CampoCodigo: TNewEdit;
  Endereco, Codigo: String;
  Falhou: Boolean;

function JaInstalado: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\Sonda\config.json'));
end;

// Lê "porta": N do config.json de uma instalação anterior.
function PortaDoConfig: String;
var json: AnsiString; i: Integer;
begin
  Result := '8443';
  if not LoadStringFromFile(ExpandConstant('{commonappdata}\Sonda\config.json'), json) then Exit;
  i := Pos('"porta"', json);
  if i = 0 then Exit;
  i := i + 7;
  while (i <= Length(json)) and ((json[i] < '0') or (json[i] > '9')) do i := i + 1;
  Result := '';
  while (i <= Length(json)) and (json[i] >= '0') and (json[i] <= '9') do begin Result := Result + json[i]; i := i + 1; end;
  if Result = '' then Result := '8443';
end;

procedure InitializeWizard;
begin
  PaginaPorta := CreateInputQueryPage(wpWelcome, 'Porta de acesso', 'Em qual porta a Sonda vai atender?',
    'A equipe vai acessar https://IP-DO-SERVIDOR:PORTA pelo navegador. Se não souber, deixe 8443.');
  PaginaPorta.Add('Porta:', False);
  PaginaPorta.Values[0] := PortaDoConfig;

  CampoCodigo := TNewEdit.Create(WizardForm);
  CampoCodigo.Parent := WizardForm.FinishedPage;
  CampoCodigo.ReadOnly := True;
  CampoCodigo.Visible := False;
  CampoCodigo.Font.Size := 12;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  // Na atualização a porta já está no config.json e é mantida.
  Result := (PageID = PaginaPorta.ID) and JaInstalado;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var n: Integer;
begin
  Result := True;
  if CurPageID = PaginaPorta.ID then begin
    n := StrToIntDef(Trim(PaginaPorta.Values[0]), 0);
    if (n < 1) or (n > 65535) then begin
      MsgBox('Informe uma porta entre 1 e 65535.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function PortaFinal(Param: String): String;
begin
  Result := Trim(PaginaPorta.Values[0]);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var c: Integer;
begin
  // Para o serviço antes de trocar os arquivos (o node.exe fica em uso).
  Exec('powershell.exe', '-NoProfile -Command "Stop-ScheduledTask -TaskName Sonda -ErrorAction SilentlyContinue"', '', SW_HIDE, ewWaitUntilTerminated, c);
  Sleep(1500);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var c, i: Integer; linhas: TArrayOfString; arq, erro: String; ok: Boolean;
begin
  if CurStep <> ssPostInstall then Exit;
  WizardForm.StatusLabel.Caption := 'Configurando serviço, HTTPS e firewall...';
  arq := ExpandConstant('{tmp}\resultado.txt');
  ok := Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\instalar-windows.ps1') +
      '" -Porta ' + Trim(PaginaPorta.Values[0]) + ' -Node "' + ExpandConstant('{app}\node\node.exe') + '" -Resultado "' + arq + '"',
      '', SW_HIDE, ewWaitUntilTerminated, c) and (c = 0);
  erro := '';
  if LoadStringsFromFile(arq, linhas) then
    for i := 0 to GetArrayLength(linhas) - 1 do begin
      if Pos('endereco=', linhas[i]) = 1 then Endereco := Copy(linhas[i], 10, 200);
      if Pos('token=', linhas[i]) = 1 then Codigo := Copy(linhas[i], 7, 200);
      if Pos('erro=', linhas[i]) = 1 then erro := Copy(linhas[i], 6, 1000);
    end;
  DeleteFile(arq);
  if not ok then begin
    Falhou := True;
    MsgBox('A configuração do serviço falhou:' + #13#10#13#10 + erro + #13#10#13#10 +
      'Os arquivos foram copiados. Log completo (abrir como administrador): ' + ExpandConstant('{commonappdata}\Sonda\instalacao.log'), mbError, MB_OK);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
var texto: String;
begin
  if CurPageID <> wpFinished then Exit;
  if Falhou then begin
    WizardForm.FinishedLabel.Caption := 'Os arquivos foram instalados, mas o serviço não foi configurado. Corrija o problema informado e rode o instalador de novo.';
    WizardForm.RunList.Visible := False;
    Exit;
  end;
  texto := 'A Sonda está rodando como serviço e sobe junto com o Windows.' + #13#10#13#10 +
    'Endereço para a equipe:  ' + Endereco + #13#10#13#10;
  if Codigo <> '' then
    texto := texto + 'Abra o endereço, informe o código abaixo e crie o administrador.' + #13#10 +
      'O navegador vai avisar sobre o certificado próprio: é esperado.'
  else
    texto := texto + 'Usuários, escopo e histórico foram mantidos.';
  WizardForm.FinishedLabel.Caption := texto;
  WizardForm.FinishedLabel.AutoSize := True;
  if Codigo <> '' then begin
    CampoCodigo.Text := Codigo;
    CampoCodigo.Left := WizardForm.FinishedLabel.Left;
    CampoCodigo.Top := WizardForm.FinishedLabel.Top + WizardForm.FinishedLabel.Height + ScaleY(12);
    CampoCodigo.Width := WizardForm.FinishedLabel.Width;
    CampoCodigo.Visible := True;
    WizardForm.RunList.Top := CampoCodigo.Top + CampoCodigo.Height + ScaleY(16);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and DirExists(ExpandConstant('{commonappdata}\Sonda')) then
    if MsgBox('Apagar também os dados da Sonda (usuários, escopo, histórico de varreduras e auditoria)?' + #13#10 +
        'Se for reinstalar depois, escolha Não.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\Sonda'), True, True, True);
end;
