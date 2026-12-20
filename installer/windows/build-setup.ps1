<#
.SYNOPSIS
  Windows 설치 파일(Inno Setup)을 만든다. 서명 환경 변수가 없으면 서명 없이 만든다.

.DESCRIPTION
  Windows(x64)에서 실행한다. 필요한 것: Rust(x86_64-pc-windows-msvc), Go(Tailscale 보조 프로그램), Node.js, Inno Setup 6.3 이상(Korean.isl 포함),
  서명된 wintun.dll(amd64). 자세한 절차: docs/installer.md 3장.

  결과: target\installer\windows\sumunjang-<버전>-windows-x64-setup.exe

  서명(인증서가 생기면). 비밀은 인증서 저장소·하드웨어 토큰에 두고, 여기에는 지문(thumbprint)만 넘긴다.
    SUMUNJANG_WIN_SIGN_CERT_SHA1   코드 서명 인증서 지문(현재 사용자 또는 로컬 컴퓨터 저장소)
    SUMUNJANG_WIN_TIMESTAMP_URL    타임스탬프 서버(기본 http://timestamp.digicert.com)
    SUMUNJANG_SIGNTOOL             signtool.exe 경로(기본: PATH 또는 Windows SDK에서 찾음)

  SUMUNJANG_ISCC=<ISCC.exe 경로>  Inno Setup을 기본 위치(Program Files) 밖에 설치했을 때

  업데이트 정보(선택): SUMUNJANG_UPDATE_SIGNING_KEY_FILE 또는 SUMUNJANG_UPDATE_SIGNING_KEY, SUMUNJANG_UPDATE_URL_BASE,
  SUMUNJANG_UPDATE_CHANNEL(기본 stable)이 있으면 <setup>.update.json을 만든다.

.EXAMPLE
  .\installer\windows\build-setup.ps1 -WintunDll C:\wintun\bin\amd64\wintun.dll
.EXAMPLE
  .\installer\windows\build-setup.ps1 -WintunDll .\wintun.dll -ServerUrl https://mesh.example.com -WebView2Bootstrapper .\MicrosoftEdgeWebview2Setup.exe
#>
[CmdletBinding()]
param(
    [ValidateSet('release', 'debug')][string]$BuildProfile = 'release',
    [string]$Version,
    [string]$WintunDll = $env:SUMUNJANG_WINTUN_DLL,
    [string]$ServerUrl,
    [string]$WebView2Bootstrapper,
    [string]$AgentExe,
    [string]$AppExe,
    [string]$TermExe,
    [string]$TsExe,
    [string]$OutDir
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Target = 'x86_64-pc-windows-msvc'
if (-not $OutDir) { $OutDir = Join-Path $Root 'target\installer\windows' }
$Stage = Join-Path $OutDir 'stage'

function Log($m) { Write-Host "==> $m" }
function Run($exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$exe 실패(종료 코드 $LASTEXITCODE)" }
}

if (-not $Version) {
    $m = Select-String -Path (Join-Path $Root 'Cargo.toml') -Pattern '^version\s*=\s*"([0-9.]+)"' | Select-Object -First 1
    $Version = $m.Matches[0].Groups[1].Value
}
if ($Version -notmatch '^[0-9]+(\.[0-9]+)*$') { throw "버전 형식이 올바르지 않습니다: $Version" }
if (-not $WintunDll -or -not (Test-Path $WintunDll)) { throw '서명된 wintun.dll(amd64) 경로를 -WintunDll 또는 SUMUNJANG_WINTUN_DLL로 주세요' }

$Iscc = @($env:SUMUNJANG_ISCC, "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $Iscc) { throw 'Inno Setup 6(ISCC.exe)이 없습니다. https://jrsoftware.org/isdl.php' }

# 1. 빌드 -----------------------------------------------------------------------
$cargoProfile = @(); if ($BuildProfile -eq 'release') { $cargoProfile = @('--release') }
if (-not $AgentExe) {
    Log "mesh-agent 빌드($BuildProfile)"
    Run cargo (@('build', '--manifest-path', "$Root\Cargo.toml", '-p', 'mesh-agent', '--target', $Target) + $cargoProfile)
    $AgentExe = Join-Path $Root "target\$Target\$BuildProfile\mesh-agent.exe"
}
if (-not $TermExe) {
    # Sumunjang Remote 호스트(term-cli, 화면 없음). crates/term는 따로 된 워크스페이스다(설계 5.1).
    Log "term-cli 빌드($BuildProfile)"
    Run cargo (@('build', '--manifest-path', "$Root\crates\term\Cargo.toml", '-p', 'term-cli', '--target', $Target) + $cargoProfile)
    $termTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $Root 'crates\term\target' }
    $TermExe = Join-Path $termTarget "$Target\$BuildProfile\term-cli.exe"
}
if (-not $AppExe) {
    Log "sumunjang-app 빌드($BuildProfile)"
    $tauri = Join-Path $Root 'web\node_modules\.bin\tauri.cmd'
    if (-not (Test-Path $tauri)) { throw '먼저 web 폴더에서 npm ci 를 실행하세요' }
    $tauriProfile = @(); if ($BuildProfile -eq 'debug') { $tauriProfile = @('--debug') }
    # 앱의 게이트웨이 주소는 빌드 때 넣는다(앱에서 입력하지 않는다, 설계 4.6). 기본값은 없다.
    if ($ServerUrl) {
        if ($ServerUrl -notmatch '^https?://[A-Za-z0-9.:-]+(/.*)?$') { throw 'ServerUrl은 http:// 또는 https:// 주소여야 합니다' }
        $env:SUMUNJANG_PRESET_SERVER = $ServerUrl
    } else {
        Log '-ServerUrl이 없어 공개 배포판으로 만듭니다(설치 마법사의 서버 설정 페이지나 앱을 처음 켤 때 주소를 묻습니다)'
    }
    Push-Location (Join-Path $Root 'apps\sumunjang-app')
    try { Run $tauri (@('build', '--no-bundle', '--target', $Target) + $tauriProfile) } finally { Pop-Location; Remove-Item Env:SUMUNJANG_PRESET_SERVER -ErrorAction SilentlyContinue }
    $AppExe = Join-Path $Root "target\$Target\$BuildProfile\sumunjang-app.exe"
}

if (-not $TsExe) {
    # Tailscale 보조 프로그램(Go, mesh-agent가 띄운다). Go 툴체인이 필요하다.
    Log 'sumunjang-tailscale 빌드'
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'Go 툴체인이 없습니다. https://go.dev/dl' }
    $TsExe = Join-Path $Root "target\$Target\$BuildProfile\sumunjang-tailscale.exe"
    $goArch = if ($Target -like 'aarch64*') { 'arm64' } else { 'amd64' }
    Push-Location (Join-Path $Root 'crates\client\engine-tailscale\helper')
    try {
        $env:CGO_ENABLED = '0'; $env:GOOS = 'windows'; $env:GOARCH = $goArch
        Run go @('build', '-trimpath', '-ldflags=-s -w', '-o', $TsExe, '.')
    } finally { Pop-Location; Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue }
}

# 2. 배치 -----------------------------------------------------------------------
Log '내용 배치'
Remove-Item -Recurse -Force $Stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Stage | Out-Null
Copy-Item $AgentExe (Join-Path $Stage 'mesh-agent.exe')
Copy-Item $TsExe (Join-Path $Stage 'sumunjang-tailscale.exe')
Copy-Item $AppExe (Join-Path $Stage 'sumunjang-app.exe')
Copy-Item $TermExe (Join-Path $Stage 'term-cli.exe')
Copy-Item $WintunDll (Join-Path $Stage 'wintun.dll')
if ($ServerUrl) {
    if ($ServerUrl -notmatch '^https?://[A-Za-z0-9.:-]+(/.*)?$') { throw 'ServerUrl은 http:// 또는 https:// 주소여야 합니다' }
    @{ server_url = $ServerUrl } | ConvertTo-Json -Compress | Set-Content -Encoding ascii (Join-Path $Stage 'agent.default.json')
}
if ($WebView2Bootstrapper) { Copy-Item $WebView2Bootstrapper (Join-Path $Stage 'MicrosoftEdgeWebview2Setup.exe') }

# wintun.dll은 WireGuard LLC 서명이 있어야 한다(다시 서명하지 않는다).
$wt = Get-AuthenticodeSignature (Join-Path $Stage 'wintun.dll')
if ($wt.Status -ne 'Valid') { throw "wintun.dll 서명이 올바르지 않습니다: $($wt.Status)" }

# 3. Authenticode 서명(인증서가 있을 때만) ---------------------------------------
$isccArgs = @("/DAppVersion=$Version", "/DStageDir=$Stage", "/DOutputDir=$OutDir")
$thumb = $env:SUMUNJANG_WIN_SIGN_CERT_SHA1
if ($thumb) {
    $signtool = $env:SUMUNJANG_SIGNTOOL
    if (-not $signtool) {
        $signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
        if (-not $signtool) {
            $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
                Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
        }
    }
    if (-not $signtool) { throw 'signtool.exe를 찾을 수 없습니다(SUMUNJANG_SIGNTOOL)' }
    $ts = if ($env:SUMUNJANG_WIN_TIMESTAMP_URL) { $env:SUMUNJANG_WIN_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }
    $signArgs = @('sign', '/sha1', $thumb, '/fd', 'sha256', '/tr', $ts, '/td', 'sha256')
    Log "Authenticode 서명: $thumb"
    foreach ($f in 'mesh-agent.exe', 'sumunjang-tailscale.exe', 'sumunjang-app.exe', 'term-cli.exe') { Run $signtool ($signArgs + @((Join-Path $Stage $f))) }
    # 설치 파일과 제거 프로그램은 ISCC가 이 명령으로 서명한다($f = 서명할 파일).
    $isccArgs += @('/DSign', "/Ssumunjangsign=`"$signtool`" $($signArgs -join ' ') `$f")
} else {
    Log 'Authenticode 서명 건너뜀(SUMUNJANG_WIN_SIGN_CERT_SHA1 없음)'
}

# 4. 설치 파일 ---------------------------------------------------------------------
Log 'Inno Setup 컴파일'
Run $Iscc ($isccArgs + @((Join-Path $PSScriptRoot 'sumunjang.iss')))
$setup = Join-Path $OutDir "sumunjang-$Version-windows-x64-setup.exe"
if (-not (Test-Path $setup)) { throw "결과가 없습니다: $setup" }

# 5. 업데이트 정보(서명 키가 있을 때만) ---------------------------------------------
if ($env:SUMUNJANG_UPDATE_SIGNING_KEY_FILE -or $env:SUMUNJANG_UPDATE_SIGNING_KEY) {
    if (-not $env:SUMUNJANG_UPDATE_URL_BASE) { throw '업데이트 정보를 만들려면 SUMUNJANG_UPDATE_URL_BASE가 필요합니다' }
    $channel = if ($env:SUMUNJANG_UPDATE_CHANNEL) { $env:SUMUNJANG_UPDATE_CHANNEL } else { 'stable' }
    Log '업데이트 정보 서명'
    Run cargo @('run', '--quiet', '--manifest-path', "$Root\Cargo.toml", '-p', 'mesh-update', '--bin', 'mesh-update-sign', '--',
        'manifest', '--os', 'windows', '--channel', $channel, '--version', $Version, '--artifact', $setup, '--kind', 'setup-exe',
        '--url', ($env:SUMUNJANG_UPDATE_URL_BASE.TrimEnd('/') + '/' + (Split-Path $setup -Leaf)), '-o', "$setup.update.json")
} else {
    Log '업데이트 정보 건너뜀(서명 키 없음)'
}

Log "완료: $setup"
Get-FileHash -Algorithm SHA256 $setup | Format-List
