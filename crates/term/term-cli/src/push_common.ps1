$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function Say($c,$m){[Console]::Out.WriteLine("SMJ $c "+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$m")))}
$dir=Join-Path $env:ProgramFiles 'Sumunjang'
$log=Join-Path $env:ProgramData 'Sumunjang\update.log'
$key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{052744E9-6555-4648-83ED-A3932053685B}_is1'
$cur=(Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).DisplayVersion
