try{
$s=(Get-Service Sumunjang -ErrorAction SilentlyContinue).Status
$t=(Get-ScheduledTask SumunjangPushSetup -ErrorAction SilentlyContinue).State
Say status "$cur|$s|$t"
}catch{Say error $_.Exception.Message}
