$ErrorActionPreference = 'Stop'
# LastBootUpTime moves when Hyper-V synchronizes the guest clock.
$startup = Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12} -MaxEvents 1 -ErrorAction Stop
if (!$startup.RecordId -or !$startup.TimeCreated) { throw 'No Windows boot record' }
$result = [ordered]@{
    node = $env:COMPUTERNAME
    boot = ('kernel:{0}:{1}' -f $startup.RecordId,$startup.TimeCreated.ToUniversalTime().Ticks)
    at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    events = @()
    exits = @()
    processes = @{}
    service_created = @{}
}
# Read only. The disposable VM driver configures this before launching the
# baseline runtime and restores the VM after the final audit.
if (APP_RECORD -eq 0) {
    $root = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $image = Get-ItemProperty "$root\Image File Execution Options\nelomai-runtime.exe" -ErrorAction SilentlyContinue
    $monitor = Get-ItemProperty "$root\SilentProcessExit\nelomai-runtime.exe" -ErrorAction SilentlyContinue
    $provider = Get-WinEvent -ListProvider Microsoft-Windows-ProcessExitMonitor -ErrorAction SilentlyContinue
    $result.runtime_monitor = [bool](
        ($image.GlobalFlag -band 512) -eq 512 -and $monitor.ReportingMode -eq 0 -and
        $provider.LogLinks.LogName -contains 'Application' -and
        $provider.Events.Id -contains 3000 -and $provider.Events.Id -contains 3001
    )
}
foreach ($process in (Get-Process | Where-Object { $_.ProcessName -like 'nelomai*' })) {
    $result.processes[[string]$process.Id] = $process.ProcessName
    if (APP_RECORD -eq 0 -and $process.ProcessName -eq 'nelomai-windows-service') {
        # An exiting process may no longer expose StartTime.
        try {
            $result.service_created[[string]$process.Id] = [string]$process.StartTime.ToFileTimeUtc()
        } catch { }
    }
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
        $ids = if ($channel -eq 'Application') { 1000,1001,1002,1026,3000,3001 } else { 7023,7024,7031,7034 }
        $terms = ($ids | ForEach-Object { "EventID=$_" }) -join ' or '
        $filter = "*[System[EventRecordID > $lower and EventRecordID <= $upper and ($terms)]]"
        try {
            $items = Get-WinEvent -LogName $channel -FilterXPath $filter -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $items = @()
        }
        foreach ($item in $items) {
            if ($item.Id -in 3000,3001) {
                if ($item.ProviderName -ne 'Microsoft-Windows-ProcessExitMonitor') { continue }
                $values = @($item.Properties | ForEach-Object { [string]$_.Value })
                if ($values.Count -lt 1 -or $values[0] -notmatch '(^|[\\/])nelomai-runtime\.exe$') { continue }
                # Never export local paths or localized descriptions.
                $values[0] = 'nelomai-runtime.exe'
                if ($item.Id -eq 3001 -and $values.Count -gt 1) {
                    $values[1] = if ($values[1] -match '(^|[\\/])nelomai-app\.exe$') { 'nelomai-app.exe' } else { 'other' }
                }
                $expected = if ($item.Id -eq 3001) { 6 } else { 4 }
                $firstNumber = if ($item.Id -eq 3001) { 2 } else { 1 }
                if ($values.Count -ne $expected -or ($values[$firstNumber..($expected-1)] -join '') -notmatch '^[a-fA-F0-9]+$') {
                    $values = @()
                }
                $result.exits += [ordered]@{
                    record = $item.RecordId
                    at = ([DateTimeOffset]$item.TimeCreated).ToUnixTimeMilliseconds() / 1000
                    kind = $item.Id
                    values = $values
                }
                continue
            }
            # The provider's insertion strings are independent of the display language.
            $data = ($item.Properties | ForEach-Object { [string]$_.Value }) -join ' '
            if ($data -notmatch 'nelomai|msedgewebview2\.exe') { continue }
            $faultPid = $null
            $creation = $exception = $null
            if ($item.Id -eq 1000 -and $item.ProviderName -eq 'Application Error' -and
                $data -match '^nelomai-windows-service\.exe\b') {
                foreach ($value in ([xml]$item.ToXml()).Event.EventData.Data) {
                    if ($value.Name -eq 'ProcessId' -and $value.InnerText -match '^(0x[0-9a-f]{1,8}|[0-9]{1,10})$') {
                        $faultPid = [long]$value.InnerText
                    }
                    if ($value.Name -eq 'ProcessCreationTime') { $creation = $value.InnerText }
                    if ($value.Name -eq 'ExceptionCode') { $exception = $value.InnerText }
                }
            }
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
                creation = $creation
                exception = $exception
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
