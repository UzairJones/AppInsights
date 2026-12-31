; Inno Setup 6 script. Run it through packaging\build.ps1, which passes AppVersion.
; Installs for the current user, without an administrator password, unless someone chooses to install it for everyone.
; That is the safer place for who uses measuring: no other program can change the files that then run as administrator.
#ifndef AppVersion
  #error Run packaging\build.ps1, or pass /DAppVersion=x.y.z
#endif

[Setup]
AppId={{6B0E3C52-6C1B-4E0B-9C55-2D7F1B7E9A41}
AppName=AppInsights
AppVersion={#AppVersion}
AppVerName=AppInsights {#AppVersion}
AppPublisher=Uzair Jones
AppPublisherURL=https://uzairjones.github.io/AppInsights/
AppSupportURL=https://github.com/UzairJones/AppInsights/issues
VersionInfoVersion={#AppVersion}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog commandline
DefaultDirName={autopf}\AppInsights
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\dist
OutputBaseFilename=AppInsights-{#AppVersion}-setup
SetupIconFile=..\appinsights\appinsights.ico
WizardSmallImageFile=installer.png
UninstallDisplayIcon={app}\AppInsights.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[InstallDelete]
; Files of the version being replaced
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\dist\AppInsights\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\AppInsights"; Filename: "{app}\AppInsights.exe"
Name: "{autodesktop}\AppInsights"; Filename: "{app}\AppInsights.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\AppInsights.exe"; Description: "{cm:LaunchProgram,AppInsights}"; Flags: nowait postinstall skipifsilent
