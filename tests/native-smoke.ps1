# Loopback SSH and UI Automation exercise the production EXE through WebView2.
param([string]$Python = 'python')
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$project = Split-Path $PSScriptRoot
$bin = Join-Path $project 'build/bin'
$sshStart = [Diagnostics.ProcessStartInfo]::new()
$sshStart.FileName = $Python
$sshStart.ArgumentList.Add((Join-Path $PSScriptRoot 'ssh_fixture.py'))
$sshStart.UseShellExecute = $false
$sshStart.CreateNoWindow = $true
$sshStart.RedirectStandardOutput = $true
$server = [Diagnostics.Process]::Start($sshStart)
$app = $null
$profile = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "unblock-smoke-$([guid]::NewGuid())")

function Find-Control([string]$Name, $Type) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $app.Refresh()
        if ($app.HasExited) { throw 'UNBLOCK closed before the test completed' }
        if ($app.MainWindowHandle -ne 0) {
            $root = [Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
            $nameMatch = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty, $Name)
            $typeMatch = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ControlTypeProperty, $Type)
            $condition = [Windows.Automation.AndCondition]::new($nameMatch, $typeMatch)
            $control = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $condition)
            if ($control) { return $control }
        }
        Start-Sleep -Milliseconds 100
    } while ($clock.Elapsed.TotalSeconds -lt 8)
    throw "Control missing $Name"
}

function Set-Field([string]$Name,[string]$Value,$Type = [Windows.Automation.ControlType]::Edit) {
    $element = Find-Control $Name $Type
    $pattern = $element.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
    $pattern.SetValue($Value)
}

function Press([string]$Name) {
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $element = Find-Control $Name ([Windows.Automation.ControlType]::Button)
        if ($element.Current.IsEnabled) {
            try {
                $element.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
                return
            } catch {
                if ([DateTime]::UtcNow -ge $until) { throw }
            }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $until)
    throw "Button did not become enabled: $Name"
}

try {
    $ready = $server.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult() | ConvertFrom-Json
    $report = 'fixture-only' | & (Join-Path $bin 'unblock-cli.exe') probe --stdin --host 127.0.0.1 --port $ready.port --user tester --fingerprint $ready.fingerprint | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $report.model -ne 'RA72') { throw 'CLI probe failed' }
    $rollback = 'fixture-only' | & (Join-Path $bin 'unblock-cli.exe') rollback --stdin --host 127.0.0.1 --port $ready.port --user tester --fingerprint $ready.fingerprint | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$rollback.clean) { throw 'CLI rollback check failed' }

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $bin 'UNBLOCK.exe'
    $start.UseShellExecute = $false
    $start.Environment['AppData'] = $profile.FullName
    $app = [Diagnostics.Process]::Start($start)

    $settings = Find-Control 'Расширенные настройки' ([Windows.Automation.ControlType]::Button)
    $expand = $null
    if ($settings.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expand)) {
        $expand.Expand()
    } else {
        Press 'Расширенные настройки'
    }
    Set-Field 'IPv4 роутера' '127.0.0.1'
    Set-Field 'Порт' ([string]$ready.port) ([Windows.Automation.ControlType]::Spinner)
    Set-Field 'Логин SSH' 'tester'
    Set-Field 'Пароль роутера (SSH)' 'fixture-only'
    Set-Field 'Отпечаток ключа SSH (необязательно)' $ready.fingerprint
    Press 'Проверить условия'
    $null = Find-Control 'RA72 · miwifi_stock' ([Windows.Automation.ControlType]::Text)
    $null = Find-Control 'Роутер не проходит обязательные условия для автоматического обхода' ([Windows.Automation.ControlType]::Text)
    Write-Output 'CLI и Wails: проверенный SSH на loopback, паспорт, блокирующий результат диагностики и чистое состояние после отката в CLI.'
} finally {
    if ($app -and !$app.HasExited) { $app.Kill($true); $app.WaitForExit() }
    if (!$server.HasExited) { $server.Kill($true); $server.WaitForExit() }
    $scratch = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $target = [IO.Path]::GetFullPath($profile.FullName)
    if ($target.StartsWith($scratch, [StringComparison]::OrdinalIgnoreCase) -and $profile.Name.StartsWith('unblock-smoke-')) {
        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
    }
}
