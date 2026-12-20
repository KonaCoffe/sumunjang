<#
.SYNOPSIS
  sumunjang-server를 Windows 서비스(SumunjangServer)로 설치·업데이트·제거한다. 절차: docs/server-install.md

.DESCRIPTION
  관리자 PowerShell에서 실행한다. 클라이언트 agent 서비스(Sumunjang, C:\Program Files\Sumunjang)와 이름·경로가 겹치지 않는다.

    바이너리  C:\Program Files\SumunjangServer\sumunjang-server.exe
    설정      C:\ProgramData\SumunjangServer\mesh-server.json   (SYSTEM·Administrators만 접근)
    데이터    C:\ProgramData\SumunjangServer\data
    로그      C:\ProgramData\SumunjangServer\logs\sumunjang-server.log
    서비스    SumunjangServer (LocalSystem, 자동 시작, 실패하면 다시 시작)

  설치할 때 설정이 없으면 도메인·이메일을 묻고, 첫 설치면 관리자 아이디·비밀번호를 묻는다.
  비밀번호는 화면에 보이지 않게 받아 sumunjang-server --init-admin의 표준 입력으로만 넘긴다(파일·명령줄에 남지 않는다).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 install -Domain mesh.example.com -Email ops@example.com
.EXAMPLE
  .\install.ps1 update -Binary .\sumunjang-server.exe
.EXAMPLE
  .\install.ps1 uninstall -Purge
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('install', 'update', 'uninstall', 'status')][string]$Action = 'status',
    # 설치할 바이너리(기본: 이 스크립트 옆 sumunjang-server.exe)
    [string]$Binary,
    # 바이너리를 내려받을 주소(https). -Sha256으로 확인한다.
    [string]$Url,
    [string]$Sha256,
    [string]$Domain,
    # 사용자·클라이언트가 접속할 주소(기본 https://<도메인>). IP·http로 둘 때 준다. 예: -Cert none -Listen 0.0.0.0:4000 -PublicUrl http://192.168.0.10:4000
    # http는 토큰·기기 키가 평문으로 오가므로 신뢰하는 사내망에서만 쓴다.
    [string]$PublicUrl,
    [string]$Email,
    # acme: 443·80 직접(Let's Encrypt) / self-signed: -HttpsBind에 자체 서명 / none: 평문 -Listen만(앞단 프록시 뒤)
    [ValidateSet('acme', 'self-signed', 'none')][string]$Cert = 'acme',
    [string]$HttpsBind = '0.0.0.0:443',
    [string]$Listen = '127.0.0.1:4000',
    # STUN(UDP) 리스너. 'none'이면 열지 않는다.
    [string]$Stun = '0.0.0.0:3478',
    # 기기에 줄 메시 IPv4 대역(CIDR) 또는 random. 없으면 묻는다(추천값은 Tailscale 특수 대역을 피한 임의 /16).
    [string]$MeshPool = $env:SUMUNJANG_MESH_POOL,
    [switch]$AcmeStaging,
    # 첫 관리자 아이디(없으면 묻는다, 기본 admin). 자동화: 환경 변수 SUMUNJANG_ADMIN_USER, SUMUNJANG_ADMIN_PASSWORD
    [string]$Admin = $env:SUMUNJANG_ADMIN_USER,
    [switch]$NoStart,
    [switch]$Purge
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ServiceName = 'SumunjangServer'
$DisplayName = 'Sumunjang Server'
$InstallDir = Join-Path $env:ProgramFiles 'SumunjangServer'
$Exe = Join-Path $InstallDir 'sumunjang-server.exe'
$StateDir = Join-Path $env:ProgramData 'SumunjangServer'
$Conf = Join-Path $StateDir 'mesh-server.json'
$DataDir = Join-Path $StateDir 'data'
$LogDir = Join-Path $StateDir 'logs'
$LogFile = Join-Path $LogDir 'sumunjang-server.log'
$FirewallGroup = 'Sumunjang Server'

function Log($m) { Write-Host "==> $m" }
function Need-Admin {
    $id = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 권한 PowerShell에서 실행하세요' }
}
function Run($exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') 실패(종료 코드 $LASTEXITCODE)" }
}
function Get-Svc { Get-Service -Name $ServiceName -ErrorAction SilentlyContinue }

# 설치할 바이너리를 정하고 검사한다. 임시 파일이면 두 번째 값이 $true.
function Get-Binary {
    if ($Url) {
        if (-not $Url.StartsWith('https://')) { throw '-Url은 https:// 주소여야 합니다' }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ("sumunjang-server-" + [guid]::NewGuid().ToString('N') + '.exe')
        Log "내려받는 중: $Url"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $tmp
        $src = $tmp; $temp = $true
    } else {
        $src = if ($Binary) { $Binary } else { Join-Path $PSScriptRoot 'sumunjang-server.exe' }
        if (-not (Test-Path $src)) { throw "바이너리가 없습니다: $src (-Binary 또는 -Url로 주세요)" }
        $src = (Resolve-Path $src).Path; $temp = $false
        if (-not $Sha256 -and (Test-Path "$src.sha256")) { $script:Sha256 = ((Get-Content "$src.sha256" -Raw).Trim() -split '\s+')[0] }
    }
    if ($Sha256) {
        $h = (Get-FileHash $src -Algorithm SHA256).Hash
        if ($h -ne $Sha256.ToUpperInvariant()) { if ($temp) { Remove-Item $src -Force }; throw "SHA-256이 맞지 않습니다: $src" }
    }
    Unblock-File $src -ErrorAction SilentlyContinue
    $v = & $src --version
    if ($LASTEXITCODE -ne 0) { if ($temp) { Remove-Item $src -Force }; throw "$src --version 실행 실패" }
    Log "바이너리: $v"
    return @($src, $temp)
}

# 폴더를 SYSTEM·Administrators만 쓰게 한다(설정·데이터에 비밀 값이 있다).
function Lock-Dir($dir) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Run icacls.exe @($dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/q')
}

function Read-Plain([string]$prompt) {
    $s = Read-Host -Prompt $prompt -AsSecureString
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

# 메시 IPv4 대역. random이면 100.65~100.127 중 /16 하나를 고른다. Tailscale의 특수 대역
# (100.100.100.0/24 MagicDNS, 100.115.92.0/23 ChromeOS)과 Headscale·sumunjang 기본 시작점(100.64.0.0/16)은 피한다.
function Get-RandomPool {
    $o = 65..127 | Where-Object { $_ -ne 100 -and $_ -ne 115 } | Get-Random
    return "100.$o.0.0/16"
}

function ConvertTo-Ip4([uint32]$v) { return '{0}.{1}.{2}.{3}' -f (($v -shr 24) -band 255), (($v -shr 16) -band 255), (($v -shr 8) -band 255), ($v -band 255) }

# CIDR을 검사해 @(대역, 서버 메시 주소)를 돌려준다.
function Resolve-Pool([string]$c) {
    if ($c -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$') { throw "메시 대역 형식이 올바르지 않습니다: $c (예: 100.87.0.0/16 또는 random)" }
    $o = 1..4 | ForEach-Object { [int]$Matches[$_] }
    $n = [int]$Matches[5]
    if (($o | Where-Object { $_ -gt 255 })) { throw "메시 대역 주소가 올바르지 않습니다: $c" }
    if ($n -lt 10 -or $n -gt 24) { throw "메시 대역 길이는 /10 ~ /24로 주세요: $c" }
    [uint64]$ip = ([uint64]$o[0] -shl 24) + ([uint64]$o[1] -shl 16) + ([uint64]$o[2] -shl 8) + [uint64]$o[3]
    [uint64]$size = [uint64]1 -shl (32 - $n)
    [uint64]$net = $ip - ($ip % $size)
    if ($net -ne $ip) { throw "메시 대역은 네트워크 주소로 주세요: $c (예: $(ConvertTo-Ip4 $net)/$n)" }
    $end = $net + $size - 1
    foreach ($r in @(@(0x64646400, 256), @(0x64735C00, 512))) {
        if ($net -le ($r[0] + $r[1] - 1) -and $end -ge $r[0]) {
            Write-Warning "$c 는 Tailscale 특수 대역(100.100.100.0/24, 100.115.92.0/23)과 겹칩니다. 같은 기기에 Tailscale이 있으면 다른 대역을 쓰세요"
        }
    }
    return @("$(ConvertTo-Ip4 $net)/$n", (ConvertTo-Ip4 ($net + 1)))
}

function Write-Config {
    if ($PublicUrl) {
        $script:PublicUrl = $PublicUrl.TrimEnd('/')
        if ($PublicUrl -notmatch '^https?://([A-Za-z0-9.-]+)(:[0-9]+)?$') { throw "-PublicUrl은 http(s)://호스트[:포트] 형식이어야 합니다: $PublicUrl" }
        if (-not $Domain) { $script:Domain = $Matches[1] }
    }
    if (-not $Domain) { $script:Domain = Read-Host '게이트웨이 도메인(예: mesh.example.com)' }
    if ($Domain -notmatch '^[A-Za-z0-9.-]+$') { throw "도메인 형식이 올바르지 않습니다: $Domain" }
    if (-not $MeshPool -and [Console]::IsInputRedirected) { $script:MeshPool = 'random' }
    if (-not $MeshPool) {
        $rec = Get-RandomPool
        Write-Host '메시 대역: 기기에 줄 IPv4 대역입니다. 추천값은 Tailscale 특수 대역과 겹치지 않게 임의로 고른 /16입니다.'
        $script:MeshPool = Read-Host "메시 대역 [$rec]"
        if (-not $MeshPool) { $script:MeshPool = $rec }
    }
    if ($MeshPool -eq 'random') { $script:MeshPool = Get-RandomPool }
    $pool, $poolHost = Resolve-Pool $MeshPool
    $cfg = [ordered]@{
        listen     = $Listen
        public_url = $(if ($PublicUrl) { $PublicUrl } else { "https://$Domain" })
        data_dir   = $DataDir
    }
    if ($Stun -ne 'none') { $cfg.stun_listen = $Stun }
    $cfg.control = [ordered]@{ ipv4_pool = $pool; ipv6_prefix = 'fd7a:115c:a1e1::/48'; reserved_ipv4 = @($poolHost) }
    switch ($Cert) {
        'acme' {
            if (-not $Email) { $script:Email = Read-Host '인증서 연락 이메일' }
            if ($Email -notmatch '^[^@\s"]+@[^@\s"]+$') { throw "이메일 형식이 올바르지 않습니다: $Email" }
            $dir = if ($AcmeStaging) { 'lets_encrypt_staging' } else { 'lets_encrypt' }
            $cfg.edge = [ordered]@{
                public_bind        = '0.0.0.0:443'
                tailnet_bind       = "${poolHost}:443"
                http_redirect_bind = '0.0.0.0:80'
                cert               = [ordered]@{ mode = 'acme'; acme = [ordered]@{ domains = @($Domain); contact = @("mailto:$Email"); directory = $dir; accept_tos = $true } }
                hsts               = @{ enabled = $false }
            }
        }
        'self-signed' {
            $cfg.edge = [ordered]@{
                public_bind = $HttpsBind
                cert        = [ordered]@{ mode = 'self_signed'; self_signed = @{ names = @($Domain, 'localhost', '127.0.0.1') } }
                hsts        = @{ enabled = $false }
            }
        }
    }
    # BOM 없는 UTF-8(서버의 JSON 읽기가 BOM을 받지 않는다).
    [IO.File]::WriteAllText($Conf, ($cfg | ConvertTo-Json -Depth 8), (New-Object Text.UTF8Encoding $false))
    Log "설정을 만들었습니다: $Conf (메시 대역 $pool, 서버 메시 주소 $poolHost)"
}

function Init-Admin {
    # 관리자가 이미 있으면(업데이트·재설치) 묻지 않는다.
    & $Exe --config $Conf --has-admin | Out-Null
    if ($LASTEXITCODE -eq 0) { return }
    $pw = $env:SUMUNJANG_ADMIN_PASSWORD
    $auto = [bool]$pw
    if (-not $auto) {
        Write-Host '첫 관리자 계정을 만듭니다(콘솔 로그인용). 비밀번호: 10자 이상, 영문 대/소문자·숫자·특수문자 중 2가지 이상.'
        if (-not $Admin) { $script:Admin = Read-Host '관리자 아이디 [admin]' }
        while ($true) {
            $pw = Read-Plain '관리자 비밀번호'
            $pw2 = Read-Plain '비밀번호 확인'
            if ($pw -and $pw -ceq $pw2) { break }
            Write-Host '비밀번호가 비었거나 서로 다릅니다. 다시 입력하세요.'
        }
    }
    if (-not $Admin) { $script:Admin = 'admin' }
    try {
        for ($i = 0; ; $i++) {
            if ((Invoke-WithStdin $Exe @('--config', $Conf, '--init-admin', $Admin) $pw) -eq 0) { break }
            if ($auto -or $i -ge 2) { throw '관리자를 만들지 못했습니다' }
            $pw = Read-Plain '다른 비밀번호'
        }
    } finally { $pw = $null; $pw2 = $null }
}

# 표준 입력 첫 줄로 글을 UTF-8(BOM 없음)로 넘기고 종료 코드를 돌려준다. 콘솔 코드 페이지가 UTF-8이면 .NET이 BOM을 먼저 써
# 넣을 수 있는데, 서버(--init-admin)가 그 BOM을 뗀다.
# 파이프(`$pw | & $Exe`)는 Windows PowerShell 5.1에서 $OutputEncoding·줄바꿈 처리에 따라 바이트가 달라질 수 있어 쓰지 않는다.
function Invoke-WithStdin([string]$File, [string[]]$Arguments, [string]$Text) {
    $psi = New-Object Diagnostics.ProcessStartInfo $File
    $psi.Arguments = ($Arguments | ForEach-Object { '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $bytes = (New-Object Text.UTF8Encoding $false).GetBytes($Text + "`n")
        $p.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        $p.StandardInput.BaseStream.Flush()
        $p.StandardInput.Close()
        $p.WaitForExit()
        return $p.ExitCode
    } finally { $p.Dispose(); $bytes = $null }
}

function Set-Firewall {
    Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $tcp = @()
    if ($Cert -eq 'acme') { $tcp = @(443, 80) } elseif ($Cert -eq 'self-signed') { $tcp = @([int]($HttpsBind -split ':')[-1]) }
    if ($tcp) {
        New-NetFirewallRule -DisplayName 'Sumunjang Server (HTTPS)' -Group $FirewallGroup -Direction Inbound -Action Allow -Protocol TCP -LocalPort $tcp -Program $Exe | Out-Null
    }
    if ($Stun -ne 'none') {
        New-NetFirewallRule -DisplayName 'Sumunjang Server (STUN)' -Group $FirewallGroup -Direction Inbound -Action Allow -Protocol UDP -LocalPort ([int]($Stun -split ':')[-1]) -Program $Exe | Out-Null
    }
}

function Register-Svc {
    $bin = "`"$Exe`" --service --config `"$Conf`" --log-file `"$LogFile`""
    if (Get-Svc) {
        # sc.exe config binPath=는 PowerShell 5.1에서 안쪽 따옴표가 깨져 레지스트리 값을 바로 바꾼다.
        Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -Value $bin
    } else {
        New-Service -Name $ServiceName -DisplayName $DisplayName -BinaryPathName $bin -StartupType Automatic `
            -Description 'sumunjang 통합 서버(SSO, 제어, 중계, 콘솔, HTTPS)' | Out-Null
    }
    # sc.exe는 "이름=" 다음 값을 따로 받는다.
    Run sc.exe @('config', $ServiceName, 'start=', 'delayed-auto')
    # 실패하면 5초, 5초, 30초 뒤 다시 시작한다. 0이 아닌 종료 코드로 멈춰도 복구 동작을 건다.
    Run sc.exe @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/30000')
    Run sc.exe @('failureflag', $ServiceName, '1')
}

function Start-Svc {
    Start-Service -Name $ServiceName
    $svc = Get-Svc
    for ($i = 0; $i -lt 15 -and $svc.Status -ne 'Running'; $i++) { Start-Sleep 1; $svc.Refresh() }
    Start-Sleep 2; $svc.Refresh()
    if ($svc.Status -ne 'Running') {
        if (Test-Path $LogFile) { Get-Content $LogFile -Tail 30 | Write-Host }
        throw "$ServiceName가 시작하지 않았습니다(로그: $LogFile)"
    }
    Log "$ServiceName 실행 중. 로그: $LogFile"
}

# 실행 중인 exe는 바꿀 수 없어 멈춘 뒤 바꾼다. 옛 바이너리는 남기지 않는다.
function Put-Binary($src) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $svc = Get-Svc
    if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }
    Copy-Item -Force $src $Exe
    if ($PSCommandPath -and ((Resolve-Path $PSCommandPath).Path -ne (Join-Path $InstallDir 'install.ps1'))) {
        Copy-Item -Force $PSCommandPath (Join-Path $InstallDir 'install.ps1')
    }
}

function Install-All {
    Need-Admin
    $src, $temp = Get-Binary
    try {
        $fresh = -not (Test-Path $Exe)
        Lock-Dir $StateDir
        New-Item -ItemType Directory -Force -Path $DataDir, $LogDir | Out-Null
        if (-not (Test-Path $Conf)) { Write-Config }
        Run $src @('--config', $Conf, '--check-config')
        Put-Binary $src
    } finally { if ($temp) { Remove-Item $src -Force -ErrorAction SilentlyContinue } }
    Register-Svc
    Set-Firewall
    Init-Admin
    if ($NoStart) { Log "설치했습니다. 시작: Start-Service $ServiceName"; return }
    Start-Svc
    if ($fresh) {
        $url = (Get-Content $Conf -Raw | ConvertFrom-Json).public_url
        Log "설치 끝. 콘솔: $url/  (제거: & '$InstallDir\install.ps1' uninstall)"
    }
}

function Update-All {
    Need-Admin
    if (-not (Test-Path $Exe) -or -not (Test-Path $Conf)) { throw '설치돼 있지 않습니다. install을 쓰세요' }
    $src, $temp = Get-Binary
    try {
        & $src --config $Conf --check-config
        if ($LASTEXITCODE -ne 0) { throw '새 바이너리가 지금 설정을 받아들이지 않습니다. 바꾸지 않았습니다' }
        Put-Binary $src
    } finally { if ($temp) { Remove-Item $src -Force -ErrorAction SilentlyContinue } }
    Start-Svc
}

function Uninstall-All {
    Need-Admin
    $svc = Get-Svc
    if ($svc) {
        if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }
        Run sc.exe @('delete', $ServiceName)
    }
    Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    # 이 스크립트가 설치 폴더 안에 있어도 지울 수 있다(PowerShell이 스크립트를 이미 읽었다).
    Remove-Item -Recurse -Force $InstallDir -ErrorAction SilentlyContinue
    if ($Purge) {
        Remove-Item -Recurse -Force $StateDir -ErrorAction SilentlyContinue
        Log '서비스, 바이너리, 데이터, 설정, 로그를 모두 지웠습니다.'
    } else {
        Log "서비스와 바이너리를 지웠습니다. 데이터·설정·로그($StateDir)는 남겼습니다(모두 지우기: -Purge)."
    }
}

switch ($Action) {
    'install' { Install-All }
    'update' { Update-All }
    'uninstall' { Uninstall-All }
    'status' {
        $svc = Get-Svc
        if ($svc) { $svc | Format-List Name, DisplayName, Status, StartType } else { Write-Host "$ServiceName 없음" }
        if (Test-Path $LogFile) { Get-Content $LogFile -Tail 10 }
    }
}
