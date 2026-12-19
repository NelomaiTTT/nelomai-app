# The collector runs with synthetic channels, without changing guest settings.
$ErrorActionPreference = 'Stop'
$script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\acceptance\windows.ps1'))
function Get-Process {}
function Get-CimInstance {}
function Get-WinEvent($FilterHashtable, $LogName, $MaxEvents, [switch]$Oldest, $FilterXPath) {
    if ($FilterHashtable) { return @{RecordId=1;TimeCreated=[datetime]::UtcNow} }
    if ($Oldest) { return @{RecordId=1} }
    if ($MaxEvents) { return @{RecordId=20} }
    if ($LogName -ne 'Application') { return }
    if ($FilterXPath -notlike '*EventID=3001*') { throw 'No ProcessExitMonitor query' }
    foreach ($data in @(
        @{id=3001;fields=@('C:\Private\nelomai-runtime.exe','C:\Private\nelomai-app.exe','1','01dd8f1fdc1aaa86','200','2692')},
        @{id=3000;fields=@('nelomai-runtime.exe','0','01dd8f1fdc1bdfed','4152')},
        @{id=3001;fields=@('other.exe','nelomai-app.exe','1','01dd8f1fdc1aaa86','200','2692')}
    )) {
        @{Id=$data.id;ProviderName='Microsoft-Windows-ProcessExitMonitor';RecordId=15;
          TimeCreated=[datetime]::UtcNow; Properties=@($data.fields|ForEach-Object { @{Value=$_} })}
    }
    @{Id=1000;ProviderName='Application Error';TimeCreated=[datetime]::UtcNow;Properties=@(@{Value='nelomai-runtime.exe'})}
}
$json = & ([scriptblock]::Create($script.Replace('APP_RECORD','10').Replace('SYS_RECORD','10')))
$observed = $json | ConvertFrom-Json
if ($observed.exits.Count -ne 2 -or $observed.exits[0].values[5] -ne '2692' -or
    $observed.exits[1].kind -ne 3000 -or $json -like '*Private*' -or
    $observed.events.Count -ne 1 -or $observed.events[0].id -ne 1000) { throw 'Invalid exit or fault evidence' }
