<#
Builds the virtual display driver from its MS-PL source and signs it with our own certificate.

  - Source: rustdesk-org/RustDeskIddDriver, pinned to one commit (the Microsoft IddSample plus a control interface).
  - Signer: "CN=Sumunjang Remote Driver Signing", created once in the current user's certificate store. The private key
    never leaves that store and is not in the repo. Only the public SumunjangRemoteDriver.cer is shipped.
  - Needs: Visual Studio with the C++ desktop workload, the Windows SDK, and the WDK (no Visual Studio extension needed).

Output: installer\vdisplay\out\{RustDeskIddDriver.dll, RustDeskIddDriver.inf, RustDeskIddDriver.cat, SumunjangRemoteDriver.cer}
#>
[CmdletBinding()]
param(
    [string]$Commit = 'f779474',
    [string]$Work = (Join-Path $env:LOCALAPPDATA 'SumunjangTerm\vdisplay-build'),
    [string]$Subject = 'CN=Sumunjang Remote Driver Signing'
)
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'out'
$kits = 'C:\Program Files (x86)\Windows Kits\10'
$sdk = (Get-ChildItem "$kits\bin" -Directory | Where-Object Name -match '^10\.' | Sort-Object Name | Select-Object -Last 1).Name
$umdf = '2.25'

function Find-Tool($name) {
    $hit = Get-ChildItem "$kits\bin\$sdk" -Recurse -Filter $name -ErrorAction SilentlyContinue | Where-Object FullName -match '\\x64\\|\\x86\\' | Select-Object -First 1
    if (-not $hit) { throw "$name not found under $kits\bin\$sdk. Install the Windows Driver Kit." }
    $hit.FullName
}
$signtool = Find-Tool 'signtool.exe'
$inf2cat = Find-Tool 'Inf2Cat.exe'
$tracewpp = Find-Tool 'tracewpp.exe'
$stampinf = Find-Tool 'stampinf.exe'
$vcvars = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -find 'VC\Auxiliary\Build\vcvars64.bat' | Select-Object -First 1
if (-not $vcvars) { throw 'Visual Studio C++ tools (vcvars64.bat) not found.' }

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey } | Select-Object -First 1
if (-not $cert) { throw "No signing certificate '$Subject' with a private key in Cert:\CurrentUser\My." }

$src = Join-Path $Work 'src'
if (-not (Test-Path $src)) {
    New-Item -ItemType Directory -Force $Work | Out-Null
    git clone https://github.com/rustdesk-org/RustDeskIddDriver $src
}
git -C $src checkout --quiet $Commit
if ($LASTEXITCODE -ne 0) { throw "Cannot check out $Commit." }

# The WDK's Visual Studio extension does not support the newest Visual Studio, so the driver is built with cl and
# link directly: WPP trace preprocessing, a static-CRT DLL, and the UMDF 2.25 and IddCx 1.6 stubs the sample uses.
$obj = Join-Path $Work 'obj'
$pkgDir = Join-Path $Work 'pkg'
Remove-Item $obj, $pkgDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $obj, $pkgDir | Out-Null
$drv = Join-Path $src 'RustDeskIddDriver'
$bat = Join-Path $Work 'build.bat'
$defs = '/DUMDF_DRIVER /DUMDF_USING_NTSTATUS /DWPP_MACRO_USE_KM_VERSION_FOR_UM /DWIN32_LEAN_AND_MEAN /D_WIN64 /D_AMD64_ /DAMD64 /DUMDF_VERSION_MAJOR=2 /DUMDF_VERSION_MINOR=25 /DIDDCX_VERSION_MAJOR=1 /DIDDCX_VERSION_MINOR=6 /DIDDCX_MINIMUM_VERSION_REQUIRED=4'
$incs = "/I`"$obj`" /I`"$kits\Include\wdf\umdf\$umdf`" /I`"$kits\Include\$sdk\um\iddcx\1.6`" /I`"$kits\Include\$sdk\km`" /I`"$kits\Include\$sdk\um`" /I`"$kits\Include\$sdk\shared`""
$libpaths = "/LIBPATH:`"$kits\Lib\wdf\umdf\x64\$umdf`" /LIBPATH:`"$kits\Lib\$sdk\um\x64\iddcx\1.6`" /LIBPATH:`"$kits\Lib\$sdk\um\x64`" /LIBPATH:`"$kits\Lib\$sdk\ucrt\x64`""
$libs = 'WdfDriverStubUm.lib iddcxstub.lib OneCoreUAP.lib avrt.lib ntdll.lib d3d11.lib dxgi.lib libcmt.lib libvcruntime.lib libucrt.lib libcpmt.lib kernel32.lib user32.lib advapi32.lib'
@(
    '@echo off',
    "call `"$vcvars`" >nul",
    "cd /d `"$drv`"",
    "`"$tracewpp`" -cfgdir:`"$kits\bin\$sdk\WppConfig\Rev1`" -odir:`"$obj`" -ext:.h.cpp -scan:Trace.h Driver.cpp || exit /b 1",
    "cl /nologo /c /EHa /O2 /MT /W3 $defs $incs /Fo`"$obj\Driver.obj`" Driver.cpp || exit /b 1",
    "link /nologo /DLL /OUT:`"$pkgDir\RustDeskIddDriver.dll`" /MACHINE:X64 /SUBSYSTEM:WINDOWS $libpaths `"$obj\Driver.obj`" $libs || exit /b 1"
) | Set-Content $bat -Encoding ascii
cmd /c $bat
if ($LASTEXITCODE -ne 0) { throw 'Driver build failed.' }

Copy-Item (Join-Path $drv 'RustDeskIddDriver.inf') $pkgDir
& $stampinf -f (Join-Path $pkgDir 'RustDeskIddDriver.inf') -d '*' -a amd64 -u "$umdf.0" -v '1.0.0.0'
if ($LASTEXITCODE -ne 0) { throw 'stampinf failed.' }

& $inf2cat /driver:$pkgDir /os:10_x64 /uselocaltime
if ($LASTEXITCODE -ne 0) { throw 'Inf2Cat failed.' }

foreach ($f in 'RustDeskIddDriver.cat', 'RustDeskIddDriver.dll') {
    & $signtool sign /sha1 $cert.Thumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 (Join-Path $pkgDir $f)
    if ($LASTEXITCODE -ne 0) { throw "Signing $f failed." }
}

New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item (Join-Path $pkgDir 'RustDeskIddDriver.*') $out -Force
Export-Certificate -Cert $cert -FilePath (Join-Path $out 'SumunjangRemoteDriver.cer') | Out-Null
Get-ChildItem $out | Select-Object Name, Length
