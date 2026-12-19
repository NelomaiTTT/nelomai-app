# Run in Windows PowerShell. Use a synthetic profile, never the console user's data.
$ErrorActionPreference = 'Stop'
$fixture = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$script = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\acceptance\windows-stops.ps1'))
$script = $script.Replace('PROFILE_SID','S-1-5-21-1-2-3-4').Replace('CANDIDATE_VERSION','0.5.3')
$script = $script.Replace('BEGIN_SECOND', [string]($now-5)).Replace('END_SECOND', [string]($now+60))
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -ne 'Win32_UserProfile' -or $Filter -ne "SID='S-1-5-21-1-2-3-4'") { throw 'Unexpected profile' }
    return @{LocalPath=$fixture}
}
function Assert-Rejected($message) {
    try { & ([scriptblock]::Create($script)) | Out-Null }
    catch { if ($_.Exception.Message -like $message) { return }; throw }
    throw "Accepted invalid journal: $message"
}
try {
    $expected = @()
    foreach ($slot in 'latest\state\0.5.3','stable\state\0.5.2') {
        $dir = Join-Path $fixture "AppData\Roaming\ru.nelomai.client\runtime\$slot\diagnostics"
        foreach ($sub in 'pending','sent') {
            [void][IO.Directory]::CreateDirectory((Join-Path $dir "automatic\$sub"))
        }
        $log = Join-Path $dir 'application.jsonl'
        $first = @{timestamp_unix=$now+2;kind='application.started'}
        $first | ConvertTo-Json -Compress | Set-Content $log
        if ($slot -like 'latest*') {
            Assert-Rejected 'Missing start*'
            $first.code = 'initial_journal'
            $first | ConvertTo-Json -Compress | Set-Content $log
        }
        $id = [guid]::NewGuid().ToString()
        $expected += $id
        @{timestamp_unix=$now+3;kind='diagnostics.automatic_report_queued';code='tunnel_stopped';request_id=$id} |
            ConvertTo-Json -Compress | Add-Content $log
        $result = & ([scriptblock]::Create($script)) | ConvertFrom-Json
        if (($result.ids -join ',') -ne ($expected -join ',')) { throw 'Wrong Stop IDs' }
    }
    Set-Content (Join-Path $dir 'application.write-gap') ([string]$now)
    Assert-Rejected '*journal write failure*'
} finally {
    if (Test-Path -LiteralPath $fixture) { Remove-Item -Recurse -Force -LiteralPath $fixture }
}
