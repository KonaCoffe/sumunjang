; Sumunjang Windows 설치 파일(Inno Setup 6). build-setup.ps1이 아래 값을 /D로 넘긴다.
;   AppVersion  제품 버전(x.y.z)
;   StageDir    mesh-agent.exe, sumunjang-tailscale.exe, wintun.dll, sumunjang-app.exe, term-cli.exe가 있는 폴더
;   OutputDir   결과 폴더
;   Sign        정의되면 Authenticode 서명(ISCC에 /Ssumunjangsign=... 도 함께 넘긴다)
;
; 배치(설계 4.7)
;   서비스: C:\Program Files\Sumunjang\mesh-agent.exe (+ wintun.dll), SCM 서비스 Sumunjang(LocalSystem, 자동 시작)
;   원격:   C:\Program Files\Sumunjang\term-cli.exe, SCM 서비스 SumunjangTermSshd(Sumunjang Remote 호스트: SSH 22 + 화면 에이전트).
;           Sumunjang Term 앱 없이 이 PC를 Sumunjang Remote로 볼 수 있다. 로그인은 설치한 사용자의 Windows 계정 하나만.
;   앱:     %LOCALAPPDATA%\Programs\Sumunjang\sumunjang-app.exe (설치한 사용자 영역)
;   설정:   %ProgramData%\Sumunjang (SYSTEM·Administrators 전체, Users 읽기만)
;
; 왜 Inno Setup인가(docs/installer.md 3.1): MSI는 패키지 하나가 기계 전체(per-machine) 또는 사용자(per-user) 중
; 한쪽 범위만 가지므로 "서비스는 Program Files, 앱은 사용자 영역"을 설치 파일 하나로 만들기 어렵다.

#ifndef AppVersion
  #error "AppVersion을 /DAppVersion=x.y.z로 넘기세요"
#endif
#ifndef StageDir
  #error "StageDir을 /DStageDir=<폴더>로 넘기세요"
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

#define ServiceName "Sumunjang"
#define RemoteService "SumunjangTermSshd"
#define AppExe "sumunjang-app.exe"
#define UserAppDir "{localappdata}\Programs\Sumunjang"

[Setup]
AppId={{052744E9-6555-4648-83ED-A3932053685B}
AppName=Sumunjang
AppVersion={#AppVersion}
AppVerName=Sumunjang {#AppVersion}
AppPublisher=Sumunjang
VersionInfoVersion={#AppVersion}
DefaultDirName={commonpf64}\Sumunjang
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809 이상(WebView2, Wintun)
MinVersion=10.0.17763
OutputDir={#OutputDir}
OutputBaseFilename=sumunjang-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
; 앱을 일부러 사용자 영역에 둔다(설계 4.7).
UsedUserAreasWarning=no
CloseApplications=yes
RestartApplications=no
UninstallDisplayName=Sumunjang
UninstallDisplayIcon={#UserAppDir}\{#AppExe}
#ifdef Sign
SignTool=sumunjangsign
SignedUninstaller=yes
#endif

[Languages]
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "autostart"; Description: "로그인할 때 Sumunjang 실행"; Flags: checkedonce
; 처음 설치할 때만 묻는다. 그 뒤로는 앱 설정 화면이 켜고 끈다(업데이트가 앱에서 끈 것을 되살리지 않게).
Name: "remotehost"; Description: "이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(설치한 계정으로 로그인, 포트 22)"; Check: IsFirstInstall

[Files]
Source: "{#StageDir}\mesh-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\sumunjang-tailscale.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\term-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\{#AppExe}"; DestDir: "{#UserAppDir}"; Flags: ignoreversion
#if FileExists(AddBackslash(StageDir) + "agent.default.json")
; 사내 배포판: 처음 설치할 때만 서버 주소를 채운다. 기존 설정은 덮지 않고, 제거해도 남긴다.
Source: "{#StageDir}\agent.default.json"; DestDir: "{commonappdata}\Sumunjang"; DestName: "agent.json"; Flags: onlyifdoesntexist uninsneveruninstall
#endif
#if FileExists(AddBackslash(StageDir) + "MicrosoftEdgeWebview2Setup.exe")
#define HaveWebView2Bootstrapper
Source: "{#StageDir}\MicrosoftEdgeWebview2Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall; Check: NeedsWebView2
#endif

[Dirs]
Name: "{commonappdata}\Sumunjang"; Flags: uninsneveruninstall

[Icons]
Name: "{userprograms}\Sumunjang"; Filename: "{#UserAppDir}\{#AppExe}"

[Registry]
; 로그인할 때 실행: 처음 설치할 때만 넣는다. 그 뒤로는 앱 설정 화면이 켜고 끈다(업데이트가 사용자가 끈 것을 되살리지 않게).
; --autostart로 띄우면 앱은 창 없이 트레이로 올라온다. 예전 판의 시작프로그램 바로가기는 앱이 처음 뜰 때 이 값으로 옮긴다.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Sumunjang"; ValueData: """{#UserAppDir}\{#AppExe}"" --autostart"; Tasks: autostart; Check: IsFirstInstall

[Run]
; 설정 폴더: 일반 사용자가 agent.json(서버 주소)을 만들거나 바꾸지 못하게 상속을 끊는다.
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\Sumunjang"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX"; Flags: runhidden; StatusMsg: "설정 폴더 권한을 맞추는 중..."
#ifdef HaveWebView2Bootstrapper
Filename: "{tmp}\MicrosoftEdgeWebview2Setup.exe"; Parameters: "/silent /install"; Flags: waituntilterminated; Check: NeedsWebView2; StatusMsg: "WebView2 런타임을 설치하는 중..."
#endif
; 처음 설치면 등록하고, 업데이트면 이미 있으므로 실패해도 그대로 간다(Inno는 [Run]의 종료 코드를 보지 않는다).
Filename: "{app}\mesh-agent.exe"; Parameters: "install"; Flags: runhidden; StatusMsg: "Sumunjang 서비스를 등록하는 중..."
; launchd의 KeepAlive처럼 비정상 종료 때 다시 시작한다.
Filename: "{sys}\sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/5000/restart/5000/restart/60000"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden; StatusMsg: "Sumunjang 서비스를 시작하는 중..."
; Sumunjang Remote 호스트: 설치한 사용자를 주인으로 등록한다(Sumunjang Term이 등록한 같은 서비스가 있으면 이 exe로 바꾼다).
; 이름만 넘기면 로컬 계정으로 보므로 도메인 계정도 로그인할 수 있게 DOMAIN\이름으로 넘긴다.
; 처음 설치면 작업 선택을 따르고, 업데이트면 서비스가 이미 있을 때만 다시 등록한다(PrepareToInstall이 멈춘 것을 새 exe로 띄운다).
Filename: "{app}\term-cli.exe"; Parameters: "service install --owner ""{%USERDOMAIN}\{username}"" --port 22"; Flags: runhidden; Check: RemoteHostWanted; StatusMsg: "Sumunjang Remote 호스트를 등록하는 중..."
Filename: "{#UserAppDir}\{#AppExe}"; Description: "Sumunjang 실행"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#AppExe} /F"; Flags: runhidden; RunOnceId: "KillApp"
; net stop은 서비스가 멈출 때까지 기다린다(종료 때 경로·NRPT를 정리한다). 그 뒤 SCM에서 지운다.
Filename: "{sys}\net.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden; RunOnceId: "StopService"
Filename: "{app}\mesh-agent.exe"; Parameters: "uninstall"; Flags: runhidden; RunOnceId: "DeleteService"
; 원격 호스트 서비스·방화벽 규칙을 지운다(등록하지 않았으면 아무것도 하지 않는다).
Filename: "{app}\term-cli.exe"; Parameters: "service uninstall"; Flags: runhidden; RunOnceId: "DeleteRemoteService"

[UninstallDelete]
Type: dirifempty; Name: "{#UserAppDir}"
; 예전 판이 만든 시작프로그램 바로가기.
Type: files; Name: "{userstartup}\Sumunjang.lnk"

[Code]
const
  WebView2Key = 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

var
  FirstInstall: Boolean;

// 파일을 깔기 전에 정한다: 앱이 아직 없으면 처음 설치다.
function InitializeSetup: Boolean;
begin
  FirstInstall := not FileExists(ExpandConstant('{#UserAppDir}\{#AppExe}'));
  Result := True;
end;

function IsFirstInstall: Boolean;
begin
  Result := FirstInstall;
end;

function RemoteHostWanted: Boolean;
begin
  if FirstInstall then
    Result := WizardIsTaskSelected('remotehost')
  else
    Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\{#RemoteService}');
end;

function NeedsWebView2: Boolean;
var
  V: String;
begin
  Result := not ((RegQueryStringValue(HKLM, WebView2Key, 'pv', V) or RegQueryStringValue(HKCU, WebView2Key, 'pv', V)) and (V <> '') and (V <> '0.0.0.0'));
end;

// 업데이트: 파일을 덮어쓰기 전에 서비스를 멈춘다(실행 중인 exe는 바꿀 수 없다).
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\net.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // 원격 호스트 서비스가 이 폴더의 term-cli.exe를 쓰고 있으면 멈춘다(다시 등록할 때 시작한다).
  Exec(ExpandConstant('{sys}\net.exe'), 'stop {#RemoteService}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe} /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure InitializeWizard;
begin
#ifndef HaveWebView2Bootstrapper
  if NeedsWebView2 then
    MsgBox('WebView2 런타임이 없습니다. 설치 후 Sumunjang 앱을 열기 전에 Microsoft Edge WebView2 런타임을 설치하세요.', mbInformation, MB_OK);
#endif
end;

// 제거 뒤: 설정·상태·기기 키(%ProgramData%\Sumunjang)를 지울지 묻는다. 조용한 제거면 남긴다.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  // 로그인할 때 실행 값은 앱이 켜고 끄므로 설치 기록에 없을 수 있다. 직접 지운다.
  if CurUninstallStep = usUninstall then
    RegDeleteValue(HKCU, RunKey, 'Sumunjang');
  if (CurUninstallStep = usPostUninstall) and not UninstallSilent then
    if MsgBox('설정과 기기 키(' + ExpandConstant('{commonappdata}\Sumunjang') + ')도 지울까요?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\Sumunjang'), True, True, True);
end;
