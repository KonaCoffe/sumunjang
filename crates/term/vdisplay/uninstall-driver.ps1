<#
Removes what install-driver.ps1 added: the device, the driver package and the trust in Sumunjang's signing certificate.
Run as administrator. Missing pieces are skipped, so it is safe to run twice.
#>
param([string]$Dir = $PSScriptRoot)
# The installer is a 32-bit program, so the PowerShell it starts is the 32-bit one, which cannot see pnputil or create a
# device on a 64-bit Windows. Run again in the 64-bit host.
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    & "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Dir $Dir
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:TEMP 'sumunjang-vdisplay-uninstall.log'
Start-Transcript $log -Force | Out-Null

pnputil /remove-device /deviceid 'Root\RustDeskIddDriver' | Out-Host

# The package is known by the name Windows gave it (oemNN.inf), found here by its original file name.
$text = (pnputil /enum-drivers) -join "`n"
foreach ($block in $text -split "(?:\r?\n){2,}") {
    if ($block -match 'rustdeskidddriver\.inf' -and $block -match '(oem\d+\.inf)') {
        pnputil /delete-driver $Matches[1] /uninstall /force | Out-Host
    }
}

$cer = Join-Path $Dir 'SumunjangRemoteDriver.cer'
if (Test-Path $cer) {
    $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cer).Thumbprint
    foreach ($store in 'Root', 'TrustedPublisher') {
        Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $thumb | Remove-Item
    }
}
Stop-Transcript | Out-Null
exit 0
