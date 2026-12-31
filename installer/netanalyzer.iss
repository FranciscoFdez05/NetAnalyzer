; Instalador de NetAnalyzer (Inno Setup 6). Uso:
;   ISCC /DAppVersion=X.Y.Z /DArch=x64 /DExe=ruta\NetAnalyzer.exe /Osalida installer\netanalyzer.iss
#if Arch == "x64"
  #define Allowed "x64compatible"
#elif Arch == "arm64"
  #define Allowed "arm64"
#else
  #define Allowed "x86compatible"
#endif
#ifndef AppId
  #define AppId "{{7D0B9A53-6C1E-4F0B-9B7E-2E5C4A8F1D36}"
#endif
#define Name "NetAnalyzer"
#define Publisher "FranciscoFdez05"
#define Repo "https://github.com/FranciscoFdez05/NetAnalyzer"

[Setup]
; Fijo para siempre: es lo que hace que cada versión actualice la anterior.
AppId={#AppId}
AppName={#Name}
AppVersion={#AppVersion}
AppVerName={#Name} {#AppVersion}
AppPublisher={#Publisher}
AppPublisherURL=https://github.com/FranciscoFdez05
AppSupportURL={#Repo}/issues
AppUpdatesURL={#Repo}/releases
AppCopyright=© 2026 {#Publisher}
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#Publisher}
VersionInfoDescription=Instalador de {#Name}
VersionInfoCopyright=© 2026 {#Publisher}
VersionInfoProductName={#Name}
VersionInfoProductVersion={#AppVersion}
; Por usuario: no pide administrador.
PrivilegesRequired=lowest
DefaultDirName={autopf}\{#Name}
DisableProgramGroupPage=yes
DisableDirPage=auto
ArchitecturesAllowed={#Allowed}
MinVersion=10.0
LicenseFile=..\LICENSE
SetupIconFile=..\resources\netanalyzer.ico
UninstallDisplayIcon={app}\NetAnalyzer.exe
UninstallDisplayName={#Name}
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputBaseFilename={#Name}-{#AppVersion}-win-{#Arch}-setup

[Languages]
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#Exe}"; DestDir: "{app}"; DestName: "NetAnalyzer.exe"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#Name}"; Filename: "{app}\NetAnalyzer.exe"; WorkingDir: "{userdocs}"
Name: "{autodesktop}\{#Name}"; Filename: "{app}\NetAnalyzer.exe"; WorkingDir: "{userdocs}"; Tasks: desktopicon

[Run]
Filename: "{app}\NetAnalyzer.exe"; Description: "{cm:LaunchProgram,{#Name}}"; WorkingDir: "{userdocs}"; Flags: nowait postinstall skipifsilent
; Actualización desde el propio programa (src/platform/updater_win.cpp): al acabar se vuelve a abrir.
Filename: "{app}\NetAnalyzer.exe"; Parameters: "--updated"; WorkingDir: "{userdocs}"; Flags: nowait skipifnotsilent; Check: Relaunch

[Code]
function Relaunch: Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;
