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
;           C:\Program Files\Sumunjang\app\sumunjang-app.exe: 앱 사본. 중앙 배포 뒤 mesh-agent가 사용자 권한으로 아래에 복사한다.
;   앱:     %LOCALAPPDATA%\Programs\Sumunjang\sumunjang-app.exe (설치한 사용자 영역)
;   설정:   %ProgramData%\Sumunjang (SYSTEM·Administrators 전체, Users 읽기만)
;
; 설치 중에 정하는 것(docs/installer.md 3.3)
;   서버 주소·업데이트 채널: agent.json이 없고 사내 배포판(agent.default.json)이 아니면 마법사 페이지에서 묻는다.
;                            비워 두면 앱을 처음 켤 때 묻는다. mesh-agent.exe configure가 검사하고 쓴다.
;   원격 접속 호스트 포트:    remotehost 작업을 고르면 묻는다(기본 22). 업데이트는 앞서 정한 포트를 그대로 쓴다.
;   로그인할 때 실행:         autostart 작업.
;   조용한 설치:              /SERVER=https://… /CHANNEL=stable /REMOTEPORT=22 (페이지 대신 쓴다)
;   중앙 배포:                /SERVICEUPDATE — mesh-agent(SYSTEM)가 돌린다. Program Files와 서비스만 바꾸고
;                            사용자 영역·HKCU·원격 호스트 주인·설정은 건드리지 않는다(docs/installer.md 4.4).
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
; 예전 제품(KonnaMesh)과 AppId가 같아, 켜 두면 그 폴더(C:\Program Files\Konna)를 물려받는다. 늘 위 폴더에 깐다.
UsePreviousAppDir=no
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
UninstallDisplayIcon={app}\app\{#AppExe}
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
Name: "remotehost"; Description: "이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(설치한 계정으로 로그인)"; Check: IsFirstInstall

[Files]
Source: "{#StageDir}\mesh-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\sumunjang-tailscale.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\term-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
; 보통 설치에서도 사본을 함께 바꾼다. 옛 사본이 남으면 mesh-agent가 앱을 옛 판으로 되돌린다.
Source: "{#StageDir}\{#AppExe}"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "{#StageDir}\{#AppExe}"; DestDir: "{#UserAppDir}"; Flags: ignoreversion; Check: not ServiceUpdate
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
Name: "{userprograms}\Sumunjang"; Filename: "{#UserAppDir}\{#AppExe}"; Check: not ServiceUpdate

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
; 처음 설치면 등록하고, 이미 있으면 이 폴더의 exe를 가리키게 고친다(예전 폴더에서 옮겨 오는 업데이트).
Filename: "{app}\mesh-agent.exe"; Parameters: "install"; Flags: runhidden; StatusMsg: "Sumunjang 서비스를 등록하는 중..."
; 서버 주소·업데이트 채널: 마법사 페이지나 /SERVER= /CHANNEL=로 받은 값. 서비스를 시작하기 전에 쓴다.
; NormalizeServer·ChannelValid가 따옴표·공백 없는 값만 통과시키고, mesh-agent configure가 한 번 더 검사한다.
Filename: "{app}\mesh-agent.exe"; Parameters: "configure --server-url ""{code:GetServerUrl}"" --update-channel ""{code:GetChannel}"""; Flags: runhidden; Check: ConfigureWanted; StatusMsg: "서버 주소를 저장하는 중..."
; launchd의 KeepAlive처럼 비정상 종료 때 다시 시작한다.
Filename: "{sys}\sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/5000/restart/5000/restart/60000"; Flags: runhidden
Filename: "{sys}\sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden; StatusMsg: "Sumunjang 서비스를 시작하는 중..."
; Sumunjang Remote 호스트: 설치한 사용자를 주인으로 등록한다(Sumunjang Term이 등록한 같은 서비스가 있으면 이 exe로 바꾼다).
; 이름만 넘기면 로컬 계정으로 보므로 도메인 계정도 로그인할 수 있게 DOMAIN\이름으로 넘긴다.
; 처음 설치면 작업 선택을 따르고, 업데이트면 서비스가 이미 있을 때만 다시 등록한다(PrepareToInstall이 멈춘 것을 새 exe로 띄운다).
Filename: "{app}\term-cli.exe"; Parameters: "service install --owner ""{code:GetRemoteOwner}"" --port {code:GetRemotePort}"; Flags: runhidden; Check: RemoteHostWanted; StatusMsg: "Sumunjang Remote 호스트를 등록하는 중..."
Filename: "{#UserAppDir}\{#AppExe}"; Description: "Sumunjang 실행"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#AppExe} /F"; Flags: runhidden; RunOnceId: "KillApp"
; net stop은 서비스가 멈출 때까지 기다린다(종료 때 경로·NRPT를 정리한다). 그 뒤 SCM에서 지운다.
Filename: "{sys}\net.exe"; Parameters: "stop {#ServiceName}"; Flags: runhidden; RunOnceId: "StopService"
Filename: "{app}\mesh-agent.exe"; Parameters: "uninstall"; Flags: runhidden; RunOnceId: "DeleteService"
; 원격 호스트 서비스·방화벽 규칙을 지운다(등록하지 않았으면 아무것도 하지 않는다).
Filename: "{app}\term-cli.exe"; Parameters: "service uninstall"; Flags: runhidden; RunOnceId: "DeleteRemoteService"

[UninstallDelete]
; 중앙 배포로 받은 설치 파일.
Type: filesandordirs; Name: "{app}\update"
Type: dirifempty; Name: "{#UserAppDir}"
; 예전 판이 만든 시작프로그램 바로가기.
Type: files; Name: "{userstartup}\Sumunjang.lnk"

[Code]
const
  RemoteKey = 'SOFTWARE\SumunjangTerm\Service';
  WebView2Key = 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{052744E9-6555-4648-83ED-A3932053685B}_is1';

var
  FirstInstall: Boolean;
  ServiceUpdateMode: Boolean;
  RemoteWasRunning: Boolean;
  RemoteReregistered: Boolean;
  PreviousDir: String;
  ServerPage: TWizardPage;
  ServerEdit: TNewEdit;
  ChannelCombo: TNewComboBox;
  PortPage: TInputQueryWizardPage;
  ServerValue: String;
  ChannelValue: String;

// mesh-agent가 SYSTEM으로 돌린 중앙 배포인지. 이때 {localappdata}·HKCU·{username}은 SYSTEM의 것이라 쓰면 안 된다.
function ServiceUpdate: Boolean;
begin
  Result := ServiceUpdateMode;
end;

function ConfigPath: String;
begin
  Result := ExpandConstant('{commonappdata}\Sumunjang\agent.json');
end;

// 서버 주소를 물을지: 사내 배포판(agent.default.json)이 아니고, 이미 정한 설정 파일이 없을 때.
function ServerNeeded: Boolean;
begin
#if FileExists(AddBackslash(StageDir) + "agent.default.json")
  Result := False;
#else
  Result := not FileExists(ConfigPath);
#endif
end;

// http·https 주소를 받는다. 스킴이 없으면 https://를 붙이고 끝의 /를 뗀다.
// 영문·숫자와 . - : / _ ~ 만 허용한다(따옴표·공백·?·#·@가 명령줄이나 주소에 들어가지 않게). 올바르지 않으면 ''.
function NormalizeServer(S: String): String;
var
  I, P: Integer;
  C: Char;
begin
  Result := '';
  S := Trim(S);
  if S = '' then Exit;
  if Pos('://', S) = 0 then S := 'https://' + S;
  if Pos('https://', Lowercase(S)) = 1 then P := Length('https://')
  else if Pos('http://', Lowercase(S)) = 1 then P := Length('http://')
  else Exit;
  for I := 1 to Length(S) do begin
    C := S[I];
    if not (((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9')) or
            (C = '.') or (C = '-') or (C = ':') or (C = '/') or (C = '_') or (C = '~')) then Exit;
  end;
  while (Length(S) > 0) and (S[Length(S)] = '/') do S := Copy(S, 1, Length(S) - 1);
  if Length(S) <= P then Exit;
  Result := S;
end;

// 업데이트 채널: 영문 소문자·숫자·하이픈 1~32자(mesh_proto::update::is_channel_name과 같다).
function ChannelValid(S: String): Boolean;
var
  I: Integer;
begin
  Result := (Length(S) >= 1) and (Length(S) <= 32);
  for I := 1 to Length(S) do
    if not (((S[I] >= 'a') and (S[I] <= 'z')) or ((S[I] >= '0') and (S[I] <= '9')) or (S[I] = '-')) then
      Result := False;
end;

function GetServerUrl(Param: String): String;
begin
  Result := ServerValue;
end;

function GetChannel(Param: String): String;
begin
  Result := ChannelValue;
end;

// 페이지나 명령줄로 서버 주소를 받았을 때만 설정 파일을 쓴다.
function ConfigureWanted: Boolean;
begin
  Result := ServerValue <> '';
end;

function PortValid(S: String): Boolean;
var
  N: Integer;
begin
  N := StrToIntDef(Trim(S), 0);
  Result := (N >= 1) and (N <= 65535);
end;

// 앞서 등록한 원격 호스트 포트. 없으면 22.
function ExistingRemotePort: String;
var
  Port: Cardinal;
begin
  if RegQueryDWordValue(HKLM64, RemoteKey, 'Port', Port) and (Port > 0) and (Port < 65536) then
    Result := IntToStr(Port)
  else
    Result := '22';
end;

// 처음 설치면 페이지(또는 /REMOTEPORT=) 값, 업데이트면 앞서 정한 포트(앱에서 바꾼 포트를 22로 되돌리지 않게).
function GetRemotePort(Param: String): String;
begin
  if FirstInstall and (PortPage <> nil) and PortValid(PortPage.Values[0]) then
    Result := IntToStr(StrToInt(Trim(PortPage.Values[0])))
  else
    Result := ExistingRemotePort;
end;

// 업데이트면 앞서 정한 계정(앱에서 바꾼 계정을 설치한 사용자로 되돌리지 않게), 처음이면 설치한 사용자.
function GetRemoteOwner(Param: String): String;
begin
  if not RegQueryStringValue(HKLM64, RemoteKey, 'Owner', Result) or (Trim(Result) = '') then
    Result := ExpandConstant('{%USERDOMAIN}\{username}');
end;

// 파일을 깔기 전에 정한다: 앱이 아직 없으면 처음 설치다.
// 조용한 설치(일괄 배포)는 명령줄 값(/SERVER= /CHANNEL= /REMOTEPORT=)으로 페이지를 대신한다. 잘못된 값이면 멈춘다.
function InitializeSetup: Boolean;
var
  I: Integer;
  P: String;
begin
  ServiceUpdateMode := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/SERVICEUPDATE') = 0 then ServiceUpdateMode := True;
  FirstInstall := not ServiceUpdateMode and not FileExists(ExpandConstant('{#UserAppDir}\{#AppExe}'));
  // 설치가 끝나면 이 값이 새 폴더로 바뀌므로 먼저 읽어 둔다.
  if not RegQueryStringValue(HKLM64, UninstallKey, 'Inno Setup: App Path', PreviousDir) then PreviousDir := '';
  Result := True;
  ChannelValue := Trim(ExpandConstant('{param:CHANNEL|stable}'));
  if not ChannelValid(ChannelValue) then begin
    SuppressibleMsgBox('/CHANNEL= 값이 올바르지 않습니다(영문 소문자·숫자·하이픈 1~32자): ' + ChannelValue, mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  P := ExpandConstant('{param:SERVER|}');
  if P <> '' then begin
    ServerValue := NormalizeServer(P);
    if ServerValue = '' then begin
      SuppressibleMsgBox('/SERVER= 값은 http:// 또는 https:// 주소여야 합니다: ' + P, mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
  end;
  P := ExpandConstant('{param:REMOTEPORT|}');
  if (P <> '') and not PortValid(P) then begin
    SuppressibleMsgBox('/REMOTEPORT= 값은 1~65535여야 합니다: ' + P, mbError, MB_OK, IDOK);
    Result := False;
  end;
end;

function IsFirstInstall: Boolean;
begin
  Result := FirstInstall;
end;

// 예전 폴더에서 {app}으로 옮겨 오는 업데이트인지.
function MovedFromOldDir: Boolean;
begin
  Result := (PreviousDir <> '') and (CompareText(AddBackslash(PreviousDir), AddBackslash(ExpandConstant('{app}'))) <> 0);
end;

function RemoteHostWanted: Boolean;
var
  Owner: String;
begin
  if ServiceUpdateMode then begin
    // 등록은 그대로 두고 DeinitializeSetup이 다시 시작한다. 폴더를 옮길 때만 새 exe로 다시 등록한다(옛 exe는 지운다).
    // 등록된 주인을 모르면 GetRemoteOwner가 SYSTEM을 주인으로 삼으므로 하지 않는다.
    Result := MovedFromOldDir and RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\{#RemoteService}')
      and RegQueryStringValue(HKLM64, RemoteKey, 'Owner', Owner) and (Trim(Owner) <> '');
    RemoteReregistered := Result;
  end else if FirstInstall then
    Result := WizardIsTaskSelected('remotehost')
  else
    Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\{#RemoteService}');
end;

function NeedsWebView2: Boolean;
var
  V: String;
begin
  Result := not ServiceUpdateMode and not ((RegQueryStringValue(HKLM, WebView2Key, 'pv', V) or RegQueryStringValue(HKCU, WebView2Key, 'pv', V)) and (V <> '') and (V <> '0.0.0.0'));
end;

// 업데이트: 파일을 덮어쓰기 전에 서비스를 멈춘다(실행 중인 exe는 바꿀 수 없다).
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\net.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // 원격 호스트 서비스가 이 폴더의 term-cli.exe를 쓰고 있으면 멈춘다(다시 등록할 때 시작한다).
  Exec(ExpandConstant('{sys}\net.exe'), 'stop {#RemoteService}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  RemoteWasRunning := Code = 0; // 돌고 있지 않았으면 net stop이 실패한다.
  // 중앙 배포는 사용자 영역의 앱을 바꾸지 않으므로 켜 둔 앱을 끄지 않는다.
  if not ServiceUpdateMode then
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe} /F', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

// 중앙 배포는 지켜보는 사람이 없다. 설치가 중간에 실패해도 멈춘 서비스를 다시 띄운다(이미 돌고 있으면 아무 일도 없다).
procedure DeinitializeSetup;
var
  Code: Integer;
begin
  if not ServiceUpdateMode then Exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'start {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // 사용자가 꺼 둔 원격 호스트를 켜지 않는다.
  if RemoteWasRunning then
    Exec(ExpandConstant('{sys}\sc.exe'), 'start {#RemoteService}', '', SW_HIDE, ewWaitUntilTerminated, Code)
  else if RemoteReregistered then
    // 새 폴더로 다시 등록하면서 켜졌을 수 있다. 여기서는 {app}이 아직 없을 수 있어 폴더를 비교하지 않는다.
    Exec(ExpandConstant('{sys}\net.exe'), 'stop {#RemoteService}', '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure InitializeWizard;
var
  Lbl, ChLbl: TNewStaticText;
begin
  // 서버 주소·업데이트 채널 페이지(작업 선택 다음).
  ServerPage := CreateCustomPage(wpSelectTasks, '서버 설정', '이 PC가 연결할 Sumunjang 서버를 정합니다.');
  Lbl := TNewStaticText.Create(ServerPage);
  Lbl.Parent := ServerPage.Surface;
  Lbl.Caption := '서버 주소(회사 관리자에게 받은 주소, 예: https://mesh.example.com 또는 http://192.168.0.10:4000)';
  Lbl.Top := 0;
  ServerEdit := TNewEdit.Create(ServerPage);
  ServerEdit.Parent := ServerPage.Surface;
  ServerEdit.Top := Lbl.Top + Lbl.Height + ScaleY(6);
  ServerEdit.Width := ServerPage.SurfaceWidth;
  ServerEdit.Text := ServerValue;
  ChLbl := TNewStaticText.Create(ServerPage);
  ChLbl.Parent := ServerPage.Surface;
  ChLbl.Caption := '업데이트 채널';
  ChLbl.Top := ServerEdit.Top + ServerEdit.Height + ScaleY(16);
  ChannelCombo := TNewComboBox.Create(ServerPage);
  ChannelCombo.Parent := ServerPage.Surface;
  ChannelCombo.Style := csDropDown;
  ChannelCombo.Top := ChLbl.Top + ChLbl.Height + ScaleY(6);
  ChannelCombo.Width := ScaleX(200);
  ChannelCombo.Items.Add('stable');
  ChannelCombo.Items.Add('beta');
  ChannelCombo.Text := ChannelValue;

  // 원격 접속 호스트 포트 페이지(처음 설치에서 remotehost 작업을 골랐을 때만).
  PortPage := CreateInputQueryPage(ServerPage.ID, 'Sumunjang Remote 호스트', '다른 PC가 이 PC에 접속할 포트를 정합니다.',
    'Windows OpenSSH 서버를 따로 쓰고 있으면 22가 아닌 포트(예: 2222)를 고르세요. 방화벽에 이 포트를 엽니다.');
  PortPage.Add('포트(1~65535):', False);
  PortPage.Values[0] := ExpandConstant('{param:REMOTEPORT|22}');
  if not FirstInstall then PortPage.Values[0] := ExistingRemotePort;

#ifndef HaveWebView2Bootstrapper
  if NeedsWebView2 then
    MsgBox('WebView2 런타임이 없습니다. 설치 후 Sumunjang 앱을 열기 전에 Microsoft Edge WebView2 런타임을 설치하세요.', mbInformation, MB_OK);
#endif
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if PageID = ServerPage.ID then
    // 명령줄로 받았거나 물을 필요가 없으면(사내 배포판, 이미 정한 설정) 건너뛴다.
    Result := (ServerValue <> '') or not ServerNeeded
  else if PageID = PortPage.ID then
    Result := not (FirstInstall and WizardIsTaskSelected('remotehost'));
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  V: String;
begin
  Result := True;
  if CurPageID = ServerPage.ID then begin
    ChannelValue := Trim(ChannelCombo.Text);
    if not ChannelValid(ChannelValue) then begin
      MsgBox('업데이트 채널 이름은 영문 소문자, 숫자, 하이픈 1~32자입니다.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if Trim(ServerEdit.Text) = '' then begin
      // 비워 두면 앱을 처음 켤 때 묻는다(그때 관리자 승인이 필요하다).
      ServerValue := '';
      Result := MsgBox('서버 주소를 비워 두면 앱을 처음 켤 때 묻습니다. 그대로 진행할까요?', mbConfirmation, MB_YESNO) = IDYES;
      Exit;
    end;
    V := NormalizeServer(ServerEdit.Text);
    if V = '' then begin
      MsgBox('서버 주소는 http:// 또는 https:// 주소여야 하고, 영문·숫자와 . - : / _ ~ 만 쓸 수 있습니다.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    ServerValue := V;
    ServerEdit.Text := V;
  end else if CurPageID = PortPage.ID then begin
    if not PortValid(PortPage.Values[0]) then begin
      MsgBox('포트는 1~65535 사이 숫자입니다.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

// 예전 폴더에서 옮겨 왔으면 그곳에 남은 이 제품의 파일만 지운다. 서비스는 [Run]에서 새 폴더의 exe로 바뀌었다.
// KonnaMesh가 아직 그 폴더에 있으면 함께 쓰는 wintun.dll과 제거 프로그램은 남긴다.
procedure CurStepChanged(CurStep: TSetupStep);
var
  Old: String;
begin
  if (CurStep <> ssPostInstall) or not MovedFromOldDir then Exit;
  Old := AddBackslash(PreviousDir);
  DeleteFile(Old + 'mesh-agent.exe');
  DeleteFile(Old + 'sumunjang-tailscale.exe');
  DeleteFile(Old + 'term-cli.exe');
  if not FileExists(Old + 'konna-agent.exe') then begin
    DeleteFile(Old + 'wintun.dll');
    DeleteFile(Old + 'unins000.exe');
    DeleteFile(Old + 'unins000.dat');
  end;
  RemoveDir(PreviousDir);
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
