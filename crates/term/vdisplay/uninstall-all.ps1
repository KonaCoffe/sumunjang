<#
What an uninstall needs administrator rights for, run once so Windows asks only once: the Sumunjang service, then the
virtual display driver when Sumunjang installed it. Run as administrator.
#>
param(
    [Parameter(Mandatory)] [string]$Service,
    [Parameter(Mandatory)] [string]$Exe,
    [int]$Driver = 0,
    [string]$Dir = $PSScriptRoot
)
# The installer is a 32-bit program, so the PowerShell it starts may be the 32-bit one. Run again in the 64-bit host.
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    & "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Service $Service -Exe $Exe -Driver $Driver -Dir $Dir
    exit $LASTEXITCODE
}
$ErrorActionPreference = 'Continue'

& sc.exe query $Service *> $null
if ($LASTEXITCODE -eq 0) {
    & $Exe service uninstall
    if ($LASTEXITCODE -ne 0) { & sc.exe delete $Service | Out-Null }
}
if ($Driver -eq 1) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Dir 'uninstall-driver.ps1') -Dir $Dir
}
exit 0
