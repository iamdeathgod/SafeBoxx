#define MyAppName "SafeBox"
#define MyAppVersion "0.6.0"
#define MyAppPublisher "SafeBox Contributors"
#define MyAppExeName "safebox-gui.exe"

[Setup]
AppId={{8D6E4B12-4F5A-4B2C-9E3A-1D7F8C5A2B90}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=SafeBox-Setup-{#MyAppVersion}
SetupIconFile=..\assets\safebox.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.15063
#ifdef UseSignTool
SignTool=safebox
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "contextmenu"; Description: "Add 'Run in SafeBox' to .exe right-click menu (per-user, ephemeral)"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Registry]
Root: HKCU; Subkey: "Software\Classes\exefile\shell\RunInSafeBox"; ValueType: string; ValueData: "Run in SafeBox (Ephemeral)"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\exefile\shell\RunInSafeBox"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#MyAppExeName},0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\exefile\shell\RunInSafeBox\command"; ValueType: string; ValueData: """{app}\safebox-cli.exe"" run-once ""%1"""; Tasks: contextmenu

[Files]
Source: "..\target\release\safebox-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\safebox-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    DataDir := ExpandConstant('{localappdata}\SafeBox');
    if DirExists(DataDir) then
    begin
      if MsgBox('Do you also want to remove SafeBox container folders and metadata in:' + #13#10 +
                DataDir + #13#10#13#10 +
                'Tip: Delete containers inside SafeBox before uninstalling so their Windows AppContainer profiles are unregistered cleanly.',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;
