# The QA console user can change during a clean installation. Read its
# application journal, never the SSH operator's profile or other users' logs.
$ErrorActionPreference = 'Stop'
function Read-SharedText([string]$Path) {
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        $reader = [IO.StreamReader]::new($stream)
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}
$sid = 'PROFILE_SID'
if (!$sid) {
    $user = (Get-CimInstance Win32_ComputerSystem).UserName
    if (!$user) { throw 'No interactive test user' }
    $sid = ([System.Security.Principal.NTAccount]::new($user)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
$profilePath = (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").LocalPath
$base = Join-Path $profilePath 'AppData\Roaming\ru.nelomai.client\runtime'
function Read-StopIds([string]$logs, [switch]$LegacyStable) {
$ids = @()
if (!(Test-Path -LiteralPath (Join-Path $logs 'application.jsonl'))) { throw 'No candidate journal' }
$stateFile = Join-Path $logs 'automatic\state.json'
if (Test-Path -LiteralPath $stateFile) {
    $state = Read-SharedText $stateFile | ConvertFrom-Json
    foreach ($seal in (@($state.pending_seal) + @($state.waiting_stops))) {
        if ($null -ne $seal -and $seal.trigger -eq 'tunnel_stopped' -and $seal.ended_at -ge BEGIN_SECOND -and $seal.ended_at -le END_SECOND) {
            $ids += [guid]::ParseExact($seal.report_id,'D').ToString('D')
        }
    }
}
# Rotation can evict an older queued event. Pending files remain until the
# panel acknowledges that exact report. Never print their contents.
$pending = Join-Path $logs 'automatic\pending'
# A Stop sealed just before END_SECOND may already have reached sent by
# the first read, while its queued line is timestamped after the boundary.
$files = @(Get-ChildItem -LiteralPath $pending -File -Filter '*.json')
$sent = Join-Path $logs 'automatic\sent'
$files += @(Get-ChildItem -LiteralPath $sent -File -Filter '*.json')
foreach ($file in $files) {
    if (!($file.Name -match '^(\d{20})\.[^.]+\.([a-f0-9-]{36})\.json$')) { throw 'Unexpected report name' }
    $when = [long]$Matches[1]
    $id = $Matches[2]
    if ($when -lt BEGIN_SECOND -or $when -gt END_SECOND) { continue }
    try {
        $report = Read-SharedText $file.FullName | ConvertFrom-Json
    } catch [IO.FileNotFoundException] {
        # The uploader atomically moves acknowledged reports to sent.
        if (!(Test-Path -LiteralPath (Join-Path $logs ('automatic\sent\' + $file.Name)))) { throw }
        $report = Read-SharedText (Join-Path $logs ('automatic\sent\' + $file.Name)) | ConvertFrom-Json
    }
    if ($report.report_id -ne $id -or !$report.trigger) { throw 'Invalid automatic report' }
    if ($report.trigger -eq 'tunnel_stopped') { $ids += [guid]::ParseExact($id,'D').ToString('D') }
}
function Read-PreviousJournal {
    $previousPath = Join-Path $logs 'application.previous.jsonl'
    if (Test-Path -LiteralPath $previousPath) { return Read-SharedText $previousPath }
    return $null
}
# Rotation replaces previous with current. Bracket the current read without
# blocking the writer, and reject a partial or changing snapshot.
$gap = Join-Path $logs 'application.write-gap'
if (Test-Path -LiteralPath $gap) {
    $since = Read-SharedText $gap
    if ($since -notmatch '^\d+$' -or [long]$since -le END_SECOND) { throw 'Unresolved journal write failure' }
}
$covered = $false
$previous = Read-PreviousJournal
$current = Read-SharedText (Join-Path $logs 'application.jsonl')
if ($previous -cne (Read-PreviousJournal)) { throw 'Journal rotated during capture' }
$first = ($current -split "`n", 2)[0] | ConvertFrom-Json
# Stable 0.5.2 predates initial_journal. Accept its first startup only
# in a diagnostics directory created during this run, before any rotation.
if ($LegacyStable -and $null -eq $previous -and $first.kind -eq 'application.started' -and !$first.code) {
    $created = ([DateTimeOffset](Get-Item -LiteralPath $logs).CreationTimeUtc).ToUnixTimeSeconds()
    $covered = $created -ge BEGIN_SECOND -and $created -le $first.timestamp_unix -and $first.timestamp_unix -le END_SECOND
}
if (!$covered -and $first.timestamp_unix -ge BEGIN_SECOND -and
    !($first.kind -eq 'application.started' -and $first.code -eq 'initial_journal') -and
    !($first.kind -eq 'diagnostics.journal_rotated' -and $null -ne $previous -and
      $first.previous_bytes -eq [Text.Encoding]::UTF8.GetByteCount($previous))) {
    throw 'Missing start or rotation link in journal'
}
$journals = @($current)
if ($null -ne $previous) { $journals += $previous }
foreach ($text in $journals) {
    if ([string]::IsNullOrWhiteSpace($text) -or !$text.EndsWith("`n")) { throw 'Incomplete journal' }
    foreach ($line in ($text -split "`n")) {
        if (!$line) { continue }
        $event = $line | ConvertFrom-Json
        if ($null -eq $event.timestamp_unix) { throw 'Journal timestamp unavailable' }
        if ($event.kind -eq 'diagnostics.journal_write_failed' -and
            $event.timestamp_unix -ge BEGIN_SECOND -and $event.since_unix -le END_SECOND) {
            throw 'Journal write failure overlaps the scenario'
        }
        if ($event.timestamp_unix -lt BEGIN_SECOND -or
            ($event.kind -eq 'application.started' -and $event.code -eq 'initial_journal' -and
             $event.timestamp_unix -le END_SECOND)) { $covered = $true }
        $sealed = $event.sealed_at_unix
        if ($null -eq $sealed) { $sealed = $event.timestamp_unix }
        if ($event.kind -eq 'diagnostics.automatic_report_queue_failed' -and
            $sealed -ge BEGIN_SECOND -and $sealed -le END_SECOND) {
            throw 'Journal or report write failed during the scenario'
        }
        if ($event.kind -eq 'diagnostics.automatic_report_queued' -and
            $event.code -eq 'tunnel_stopped' -and
            $sealed -ge BEGIN_SECOND -and $sealed -le END_SECOND) {
            $ids += [guid]::ParseExact($event.request_id,'D').ToString('D')
        }
    }
}
if (!$covered) { throw 'Journal does not cover start of interval' }
return $ids
}
$ids = @(Read-StopIds (Join-Path $base 'latest\state\CANDIDATE_VERSION\diagnostics'))
$stable = Join-Path $base 'stable\state'
if (Test-Path -LiteralPath $stable) {
    foreach ($version in (Get-ChildItem -LiteralPath $stable -Directory)) {
        if ($version.Name -notmatch '^\d+\.\d+\.\d+$') { continue }
        $logs = Join-Path $version.FullName 'diagnostics'
        if (Test-Path -LiteralPath $logs) { $ids += @(Read-StopIds $logs -LegacyStable:($version.Name -eq '0.5.2')) }
    }
}
ConvertTo-Json -Compress -InputObject @{sid=$sid;ids=$ids}
