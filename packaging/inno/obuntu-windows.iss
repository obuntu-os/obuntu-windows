; Obuntu for Windows — Inno Setup 6 System-Wide Installer (winget-ready)
; Installs read-only binaries into C:\Program Files\Obuntu\bin\ (Admin-owned ACL)
; so unprivileged processes can NEVER tamper with binaries or DLLs.
; Uninstall automatically restores explorer.exe cleanly.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#define MyAppName "Obuntu for Windows"
#define MyAppPublisher "Obuntu OS"
#define MyAppURL "https://github.com/obuntu-os/obuntu-windows"
#define MyAppExeName "obuntu-win.exe"

[Setup]
AppId={{8F9D4A6B-3E2C-4C81-9E15-0B0A7C1D4E92}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Obuntu
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\..\dist\installer
OutputBaseFilename=ObuntuWindows-Setup-v{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\bin\{#MyAppExeName}
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addpath"; Description: "Add Obuntu for Windows CLI to system PATH"; Flags: checkedonce
Name: "debsupport"; Description: "Optional: Enable native zero-WSL Obuntu .deb & CLI shims (undo anytime via 'obuntu-win linux undo')"; Flags: unchecked
Name: "launchsetup"; Description: "Launch interactive Obuntu Setup wizard after install"; Flags: unchecked

[Files]
; Core Obuntu for Windows native Rust binaries (built in dist\windows\)
Source: "..\..\dist\windows\obuntu-win.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\..\dist\windows\obuntu-win-shell.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\..\dist\windows\obuntu-win-wm.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
Source: "..\..\dist\windows\obuntu-win-files.exe"; DestDir: "{app}\bin"; Flags: ignoreversion
; Optional experimental LogonUI Credential Provider v2 DLL (never registered by default; opt-in via `obuntu-win greeter install-experimental --experimental-credential-provider`)
Source: "..\..\dist\windows\ObuntuCredentialProvider.dll"; DestDir: "{app}\bin"; Flags: ignoreversion skipifsourcedoesntexist
; Optional bundled real Quickshell Qt6/QML + real GPUI Flea (staged under dist\bundle\ when present)
Source: "..\..\dist\bundle\*"; DestDir: "{app}\bin"; Excludes: "vc_redist.x64.exe"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
; Quickshell, Qt and Flea need the Visual C++ runtime, which a clean Windows does not have
Source: "..\..\dist\bundle\vc_redist.x64.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist
; Canonical unmodified Obuntu QML files, menu, wallpapers & Nerd Font
Source: "..\..\upstream\quickshell\*"; DestDir: "{app}\quickshell"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\upstream\menu\*"; DestDir: "{app}\share\menu"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\windows\themes\wallpapers\*"; DestDir: "{app}\wallpapers"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "..\..\windows\fonts\*"; DestDir: "{app}\fonts"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "..\..\windows\fonts\SymbolsNerdFontMono-Regular.ttf"; DestDir: "{autofonts}"; FontInstall: "Symbols Nerd Font Mono"; Flags: onlyifdoesntexist uninsneveruninstall skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\{#MyAppName}\Obuntu Setup"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "setup"
Name: "{autoprograms}\{#MyAppName}\Obuntu Doctor"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "doctor"
Name: "{autoprograms}\{#MyAppName}\Restore Windows Explorer"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "shell restore"

[Run]
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /quiet /norestart"; StatusMsg: "Installing the Visual C++ runtime..."; Flags: waituntilterminated; Check: FileExists(ExpandConstant('{tmp}\vc_redist.x64.exe'))
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "mcp register"; Flags: runhidden waituntilterminated
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "linux enable"; Flags: runhidden waituntilterminated; Tasks: debsupport
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "setup"; Description: "Open Obuntu for Windows Setup"; Flags: nowait postinstall skipifsilent; Tasks: launchsetup

[UninstallRun]
; Always cleanly unregister experimental greeter, undo optional .deb shims & restore default explorer.exe shell before removing binaries!
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "greeter uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "ObuntuUninstallGreeter"
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "linux undo"; Flags: runhidden waituntilterminated; RunOnceId: "ObuntuUndoDeb"
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "shell restore"; Flags: runhidden waituntilterminated; RunOnceId: "ObuntuRestoreExplorer"

[Code]
const
  EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

procedure AddToSystemPath(Dir: string);
var
  PathVal: string;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', PathVal) then
    PathVal := '';
  if Pos(';' + Lowercase(Dir) + ';', ';' + Lowercase(PathVal) + ';') = 0 then
  begin
    if (PathVal <> '') and (PathVal[Length(PathVal)] <> ';') then
      PathVal := PathVal + ';';
    PathVal := PathVal + Dir;
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', PathVal);
  end;
end;

procedure RemoveFromSystemPath(Dir: string);
var
  PathVal, LowerPath, LowerDir: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', PathVal) then
    Exit;
  LowerPath := ';' + Lowercase(PathVal) + ';';
  LowerDir := ';' + Lowercase(Dir) + ';';
  P := Pos(LowerDir, LowerPath);
  if P > 0 then
  begin
    Delete(PathVal, P, Length(Dir) + 1);
    if (Length(PathVal) > 0) and (PathVal[Length(PathVal)] = ';') then
      Delete(PathVal, Length(PathVal), 1);
    RegWriteExpandStringValue(HKEY_LOCAL_MACHINE, EnvKey, 'Path', PathVal);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addpath') then
    AddToSystemPath(ExpandConstant('{app}\bin'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromSystemPath(ExpandConstant('{app}\bin'));
end;
