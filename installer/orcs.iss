; Instalador do ORION CYBER SECURITY (ORCS) para Windows (Inno Setup 6). Gerado pelo GitHub Actions.
; Leva o Python junto: quem instala não precisa ter Python.
#define AppVer "0.11.0"

[Setup]
AppId={{6B1D3E52-0C1A-4B7E-9A39-5F0C0A1E5001}
AppName=ORION CYBER SECURITY (ORCS)
AppVersion={#AppVer}
AppPublisher=ORION CYBER SECURITY
DefaultDirName={autopf}\ORCS
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
OutputDir=..\dist
OutputBaseFilename=ORCS-Setup
UninstallDisplayName=ORION CYBER SECURITY (ORCS) - agente de seguranca
InfoAfterFile=pos-instalacao.txt

[Languages]
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Files]
Source: "..\build\ORCS\python\*"; DestDir: "{app}\python"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "LEIA-ME.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build\ORCS\src\*"; DestDir: "{app}\src"; Flags: recursesubdirs createallsubdirs ignoreversion

[Run]
; remove restos do nome antigo (Sentinela), se existirem
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""schtasks /End /TN Sentinela 2>$null; schtasks /Delete /TN Sentinela /F 2>$null; Get-NetFirewallRule -DisplayName 'SENTINELA_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; exit 0"""; Flags: runhidden waituntilterminated; StatusMsg: "Verificando instalacoes antigas..."
; instala o servico protegido em modo observacao (so alerta; nao suspende nem isola)
Filename: "{app}\python\python.exe"; Parameters: "-I ""{app}\src\launcher.py"" service install --install-dir ""{app}\code"" --home ""{commonappdata}\ORCS"" --python ""{app}\python\python.exe"" --net-defense balanced --net-response graduated --fix-permissions --watch ""{userdocs}"" ""{userdesktop}"""; Flags: runhidden waituntilterminated; StatusMsg: "Instalando o servico do ORION CYBER SECURITY (ORCS)..."

[UninstallRun]
Filename: "{app}\python\python.exe"; Parameters: "-I ""{app}\code\launcher.py"" service uninstall --install-dir ""{app}\code"" --home ""{commonappdata}\ORCS"""; Flags: runhidden waituntilterminated; RunOnceId: "ORCSService"
Filename: "icacls.exe"; Parameters: """{app}\code"" /grant *S-1-5-32-544:(OI)(CI)F /T"; Flags: runhidden waituntilterminated; RunOnceId: "ORCSAcl"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\code"
Type: filesandordirs; Name: "{app}\src"
