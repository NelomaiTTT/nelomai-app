$ErrorActionPreference = 'Stop'
$result = [ordered]@{
    node = $env:COMPUTERNAME
    boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
    at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    events = @()
    processes = @{}
}
foreach ($process in (Get-Process | Where-Object { $_.ProcessName -like 'nelomai*' })) {
    $result.processes[[string]$process.Id] = $process.ProcessName
}
foreach ($process in (Get-Process | Where-Object { $_.ProcessName -eq 'uninstall' })) {
    if ($process.Path -match '\\(AppData\\Local|Program Files( \(x86\))?)\\Nelomai\\uninstall\.exe$') {
        $result.processes[[string]$process.Id] = 'nelomai-uninstaller'
    }
}
# Attribute the WebView2 process tree without collecting command lines.
$tree = @{}
foreach ($entry in (Get-CimInstance Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate -Filter "Name LIKE 'nelomai%' OR Name='msedgewebview2.exe'")) {
    $tree[[string]$entry.ProcessId] = $entry
}
foreach ($entry in $tree.Values) {
    if ($entry.Name -ne 'msedgewebview2.exe') { continue }
    $child = $entry
    for ($depth=0; $depth -lt 16; $depth++) {
        $parent = $tree[[string]$child.ParentProcessId]
        if (!$parent -or $parent.CreationDate -gt $child.CreationDate) { break }
        if ($parent.Name -like 'nelomai*') {
            $result.processes[[string]$entry.ProcessId] = 'msedgewebview2.exe'
            break
        }
        $child = $parent
    }
}
foreach ($channel in @('Application','System')) {
    $lower = if ($channel -eq 'Application') { [long]APP_RECORD } else { [long]SYS_RECORD }
    try {
        $upper = (Get-WinEvent -LogName $channel -MaxEvents 1).RecordId
        $first = (Get-WinEvent -LogName $channel -Oldest -MaxEvents 1).RecordId
        $result[$channel.ToLowerInvariant()] = $upper
        $result["first$channel"] = $first
        if ($lower -eq 0 -or $upper -eq $lower) { continue }
        $ids = if ($channel -eq 'Application') { 1000,1001,1002,1026 } else { 7023,7024,7031,7034 }
        $terms = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
        $filter = "*[System[EventRecordID > $lower and EventRecordID <= $upper and ($terms)]]"
        try {
            $items = Get-WinEvent -LogName $channel -FilterXPath $filter -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $items = @()
        }
        foreach ($item in $items) {
            # The provider's insertion strings are independent of the display language.
            $data = ($item.Properties | ForEach-Object { [string]$_.Value }) -join ' '
            if ($data -notmatch 'nelomai|msedgewebview2\.exe') { continue }
            $faultPid = $null
            if ($item.Id -eq 1001 -and $item.ProviderName -eq 'Windows Error Reporting') {
                # P1 is the faulting application for the supported crash signatures.
                # Other fields can mention a second executable or an install path.
                $fields = @{}
                foreach ($value in ([xml]$item.ToXml()).Event.EventData.Data) {
                    if ($value.Name) { $fields[$value.Name] = $value.InnerText }
                }
                if ($fields['P1'] -match '(?i)\.exe$') {
                    $data = "$($fields['P1']) $data"
                }
            }
            if ($data -match '(?i)([\w.-]+\.exe)\b' -and $Matches[1] -eq 'msedgewebview2.exe') {
                if ($item.Id -eq 1001 -and $data -notmatch 'APPCRASH|APPHANG|BEX|CLR20r3|MoAppCrash|StackHash') { continue }
                foreach ($value in ([xml]$item.ToXml()).Event.EventData.Data) {
                    if ($value.Name -eq 'ProcessId' -and $value.InnerText -match '^(0x[0-9A-Fa-f]+|[0-9]+)$') {
                        $faultPid = [long]$value.InnerText
                    }
                }
                $data = if ($data -match 'APPHANG') { 'APPHANG msedgewebview2.exe' } else { 'msedgewebview2.exe' }
            }
            $result.events += [ordered]@{
                pid = $faultPid
                at = ([DateTimeOffset]$item.TimeCreated).ToUnixTimeMilliseconds() / 1000
                source = $item.ProviderName
                id = $item.Id
                text = $data
            }
        }
    } catch {
        # Keep events from the other channel. A missing baseline still
        # prevents the driver from starting.
        $result[$channel.ToLowerInvariant()] = 0
        $result["first$channel"] = 0
    }
}
if ([long]APP_RECORD -ne 0) {
    $result.at = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000
}
$result | ConvertTo-Json -Compress -Depth 4
