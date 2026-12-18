# Dot-source inside the existing interactive QA UIA task and pass its validated Nelomai window.
function Get-NelomaiStartButton {
    param([Parameter(Mandatory)]$Window)
    if ($Window.Current.Name -cne 'Nelomai') { throw 'Wrong QA window' }
    $condition = [System.Windows.Automation.PropertyCondition]::new(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Button)
    # ASCII source also works when Windows PowerShell 5.1 reads the script without a BOM.
    $start = '\u0421\u0442\u0430\u0440\u0442'
    $stop = '\u0421\u0442\u043e\u043f'
    $controls = @($Window.FindAll([System.Windows.Automation.TreeScope]::Descendants, $condition) |
        Where-Object { $_.Current.Name -match "^($start|$stop)(\s|$)" })
    $sample = @{action='other'; visible=$false; enabled=$false}
    if ($controls.Count -eq 1) {
        $sample.action = if ($controls[0].Current.Name -match "^$start") { 'start' } else { 'stop' }
        $button = $controls[0]
        $sample.enabled = $button.Current.IsEnabled -and $Window.Current.IsEnabled
        if ($sample.enabled -and !$Window.Current.IsOffscreen -and !$button.Current.IsOffscreen) {
            $point = [System.Windows.Point]::new(0, 0)
            if ($button.TryGetClickablePoint([ref]$point)) {
                $hit = [System.Windows.Automation.AutomationElement]::FromPoint($point)
                $walker = [System.Windows.Automation.TreeWalker]::RawViewWalker
                while ($null -ne $hit) {
                    if ([System.Windows.Automation.Automation]::Compare($button, $hit)) {
                        $sample.visible = $true
                        break
                    }
                    $hit = $walker.GetParent($hit)
                }
            }
        }
    }
    $sample.at_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    return $sample
}
