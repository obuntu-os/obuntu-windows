; Obuntu for Windows — Inno Setup 6 System-Wide Installer (winget-ready)
; Installs read-only binaries into C:\Program Files\Obuntu\bin\ (Admin-owned ACL)
; so unprivileged processes can NEVER tamper with binaries or DLLs.
; Uninstall automatically restores explorer.exe cleanly.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef MyAppName
  #define MyAppName "Obuntu for Windows"
#endif
#ifndef MyShortName
  #define MyShortName "Obuntu"
#endif
#ifndef MyAppPublisher
  #define MyAppPublisher "Obuntu OS"
#endif
#ifndef MyAppURL
  #define MyAppURL "https://github.com/obuntu-os/obuntu-windows"
#endif
#ifndef MyAppSupportURL
  #define MyAppSupportURL "https://github.com/obuntu-os/obuntu-windows/issues"
#endif
#ifndef MyInstallDirName
  #define MyInstallDirName "Obuntu"
#endif
#ifndef MyInstallerPrefix
  #define MyInstallerPrefix "ObuntuWindows-Setup"
#endif
#ifndef MyAppGuid
  #define MyAppGuid "{8F9D4A6B-3E2C-4C81-9E15-0B0A7C1D4E92}"
#endif
#ifndef MyAppExeName
  #define MyAppExeName "obuntu-win.exe"
#endif

[Setup]
AppId={{{#MyAppGuid}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppSupportURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyInstallDirName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\..\dist\installer
OutputBaseFilename={#MyInstallerPrefix}-v{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\bin\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addpath"; Description: "Add {#MyAppName} CLI to system PATH"; Flags: checkedonce
Name: "debsupport"; Description: "Optional: Enable native zero-WSL .deb & CLI shims (undo anytime via '{#MyAppExeName} linux undo')"; Flags: unchecked
Name: "launchsetup"; Description: "Open interactive {#MyShortName} Setup Wizard after install (opt-in desktop, slimming & fast boot)"; Flags: checkedonce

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
Name: "{autoprograms}\{#MyAppName}\{#MyShortName} Setup"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "setup"
Name: "{autoprograms}\{#MyAppName}\{#MyShortName} Doctor"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "doctor"
Name: "{autoprograms}\{#MyAppName}\Restore Windows Explorer"; Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "shell restore"

[Run]
; Microsoft Store Win32 compliance: NEVER silently replace explorer.exe, modify services, or alter boot
; during /VERYSILENT Store installation! Users explicitly opt in via the Setup Wizard or CLI.
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /quiet /norestart"; StatusMsg: "Installing the Visual C++ runtime..."; Flags: waituntilterminated; Check: FileExists(ExpandConstant('{tmp}\vc_redist.x64.exe'))
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "mcp register"; Flags: runhidden waituntilterminated
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "linux enable"; Flags: runhidden waituntilterminated; Tasks: debsupport
Filename: "{app}\bin\{#MyAppExeName}"; Parameters: "setup"; Description: "Open {#MyAppName} Setup"; Flags: nowait postinstall skipifsilent; Tasks: launchsetup

[UninstallRun]
; Microsoft Store Win32 compliance: always cleanly unregister optional greeter, undo .deb shims,
; and restore default explorer.exe shell before removing binaries so the OS is left 100% stock.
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
