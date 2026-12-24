$up=Join-Path $env:USERPROFILE '@FILE@'
try{
$me=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if(-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){Say notadmin '';exit}
if(-not $cur){Say notinstalled '';exit}
if([version]$cur -ge [version]'@VERSION@'){Say current $cur;exit}
$d=Join-Path $dir 'update'
if(Test-Path -LiteralPath $d){Remove-Item -LiteralPath $d -Recurse -Force}
[void](New-Item -ItemType Directory $d)
$exe=Join-Path $d 'sumunjang-@VERSION@.exe'
Copy-Item -LiteralPath $up $exe
Remove-Item -LiteralPath $up -Force
if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne '@SHA@'){Remove-Item -LiteralPath $exe -Force;Say badhash '';exit}
$a=New-ScheduledTaskAction -Execute $exe -Argument "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVICEUPDATE /LOG=`"$log`""
$t=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(-5)
$t.EndBoundary=(Get-Date).AddDays(1).ToString('s')
$s=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1) -DeleteExpiredTaskAfter (New-TimeSpan -Days 1)
$p=New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest
[void](Register-ScheduledTask -TaskName 'SumunjangPushSetup' -Action $a -Trigger $t -Settings $s -Principal $p -Force)
Say started $cur
Start-ScheduledTask -TaskName 'SumunjangPushSetup'
}catch{Say error $_.Exception.Message}finally{Remove-Item -LiteralPath $up -Force -ErrorAction SilentlyContinue}
