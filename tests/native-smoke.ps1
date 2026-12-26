# Loopback SSH and UI Automation exercise the production EXE through WebView2.
param([string]$Python = 'python', [string]$OtaFixture)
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
$other = [Diagnostics.Process]::Start($sshStart)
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
    } while ($clock.Elapsed.TotalSeconds -lt 14)
    throw "Control missing $Name"
}

function Set-Field([string]$Name,[string]$Value,$Type = [Windows.Automation.ControlType]::Edit) {
    $element = Find-Control $Name $Type
    $pattern = $element.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern)
    $pattern.SetValue($Value)
    Start-Sleep -Milliseconds 140
}

function Press([string]$Name) {
    $until = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $element = Find-Control $Name ([Windows.Automation.ControlType]::Button)
        if ($element.Current.IsEnabled) {
            try {
                $element.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
                Start-Sleep -Milliseconds 180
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
    $second = $other.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult() | ConvertFrom-Json
    $report = 'fixture-only'  | & (Join-Path $bin 'unblock-cli.exe') probe --stdin --host 127.0.0.1 --port $ready.port --user tester --fingerprint $ready.fingerprint | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $report.model -ne 'RA72') { throw 'CLI probe failed' }
    $rollback = 'fixture-only' | & (Join-Path $bin 'unblock-cli.exe') rollback --stdin --host 127.0.0.1 --port $ready.port --user tester --fingerprint $ready.fingerprint | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$rollback.clean) { throw 'CLI rollback check failed' }

    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $bin 'UNBLOCK.exe'
    if ($OtaFixture) {
        $OtaFixture = (Resolve-Path -LiteralPath $OtaFixture).Path
        $start.FileName = Join-Path $OtaFixture '0.0.1/UNBLOCK.exe'
    }
    $start.UseShellExecute = $false
    $start.Environment['AppData'] = Join-Path $profile.FullName 'roaming'
    $start.Environment['LocalAppData'] = Join-Path $profile.FullName 'local'
    $start.Environment['UNBLOCK_DISABLE_DISCOVERY'] = '1'
    $start.Environment['UNBLOCK_DISABLE_UPDATES'] = '1'
    $app = [Diagnostics.Process]::Start($start)

    Press 'Серверы'
    Set-Field 'Ссылки или конфигурация' "trojan://synthetic-one@192.0.2.1:443#First`ntrojan://synthetic-two@192.0.2.2:443#Second`nhy2://synthetic-three@192.0.2.3:443#Third`nbad-input"
    Press 'Импортировать'
    $null = Find-Control 'Third' ([Windows.Automation.ControlType]::Text)
    Press 'Выбрать'
    $null = Find-Control 'Сменить сервер' ([Windows.Automation.ControlType]::Button)
    Set-Field 'Адрес роутера' '127.0.0.1'
    $settings = Find-Control 'Подключение и ключ SSH' ([Windows.Automation.ControlType]::Button)
    $expand = $null
    if ($settings.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expand)) {
        $expand.Expand()
    } else {
        Press 'Подключение и ключ SSH'
    }
    Set-Field 'Порт' ([string]$second.port) ([Windows.Automation.ControlType]::Spinner)
    Set-Field 'Название роутера' 'Fixture B'
    Set-Field 'Логин SSH' 'tester'
    Set-Field 'Пароль администратора роутера' 'fixture-only'
    Press 'Настроить'
    $null = Find-Control $second.fingerprint ([Windows.Automation.ControlType]::Text)
    Press 'Доверять новому и продолжить'
    $null = Find-Control 'Fixture B' ([Windows.Automation.ControlType]::Text)
    Press 'Другой роутер'
    Set-Field 'Адрес роутера' '127.0.0.1'
    Set-Field 'Порт' ([string]$ready.port) ([Windows.Automation.ControlType]::Spinner)
    Set-Field 'Название роутера' 'Fixture A'
    Set-Field 'Логин SSH' 'tester'
    Set-Field 'Пароль администратора роутера' 'fixture-only'
    $box = Find-Control 'Запомнить пароль на этом компьютере' ([Windows.Automation.ControlType]::CheckBox)
    $box.GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle()
    Press 'Настроить'
    $null = Find-Control $ready.fingerprint ([Windows.Automation.ControlType]::Text)
    Press 'Доверять новому и продолжить'
    $null = Find-Control 'Fixture A' ([Windows.Automation.ControlType]::Text)
    $null = Find-Control 'Роутер не проходит обязательные условия для автоматического обхода' ([Windows.Automation.ControlType]::Text)
    $domains = Find-Control 'Мой список на ПК' ([Windows.Automation.ControlType]::Button)
    if ($domains.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expand)) { $expand.Expand() } else { Press 'Мой список на ПК' }
    Set-Field 'Добавить домен или URL' 'medal.tv api.medal.tv cdn.medal.tv'
    Press 'Добавить'
    $null = Find-Control 'cdn.medal.tv' ([Windows.Automation.ControlType]::Text)
    $raw = Get-Content -Raw -LiteralPath (Join-Path $profile.FullName 'local/UNBLOCK/catalog.json')
    if ($raw -match 'synthetic-|fixture-only|trojan://') { throw 'plaintext in catalog' }
    $catalog = ($raw | ConvertFrom-Json -AsHashtable).Data
    if ($catalog.Routers.Count -ne 2 -or $catalog.Profiles.Count -ne 3 -or $catalog.Passwords.Count -ne 1 -or $catalog.Active -ne $catalog.Routers[1].ID -or !$catalog.Selected) { throw 'Saved state mismatch' }
    Write-Output 'Two loopback routers, host fingerprints, compatibility, domains, mixed import and vault OK'
    $null=$app.CloseMainWindow()
    if (!$app.WaitForExit(10000)) { throw 'First app did not close' }
    $app = [Diagnostics.Process]::Start($start)
    $null = Find-Control 'Fixture A' ([Windows.Automation.ControlType]::Text)
    $null = Find-Control 'Не проверено' ([Windows.Automation.ControlType]::Text)
    $null = Find-Control 'Сменить сервер' ([Windows.Automation.ControlType]::Button)
    Start-Sleep -Milliseconds 1800
    Press 'Проверить'
    $null = Find-Control 'Роутер не проходит обязательные условия для автоматического обхода' ([Windows.Automation.ControlType]::Text)
    Press 'Серверы'
    foreach ($item in @('First','Second','Third')) {
        $null = Find-Control $item ([Windows.Automation.ControlType]::Text)
    }
    Press 'Изменить'
    Set-Field 'Название (по умолчанию из ссылки)' 'Renamed'
    Press 'Сохранить'
    $null = Find-Control 'Renamed' ([Windows.Automation.ControlType]::Text)
    Press 'К роутеру'
    $domains = Find-Control 'Мой список на ПК' ([Windows.Automation.ControlType]::Button)
    if ($domains.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expand)) { $expand.Expand() } else { Press 'Мой список на ПК' }
    $null = Find-Control 'api.medal.tv' ([Windows.Automation.ControlType]::Text)
    Write-Output 'Restart OK, profiles, rename, domains, selected server, password and SSH check without prompt'
    if ($OtaFixture) {
        . (Join-Path $PSScriptRoot 'ota/verify.ps1')
    }
} finally {
    if ($app -and !$app.HasExited) { $app.Kill($true); $app.WaitForExit() }
    if (!$other.HasExited) { $other.Kill($true); $other.WaitForExit() }
    if (!$server.HasExited) { $server.Kill($true); $server.WaitForExit() }
    $scratch = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $target = [IO.Path]::GetFullPath($profile.FullName)
    if ($target.StartsWith($scratch, [StringComparison]::OrdinalIgnoreCase) -and $profile.Name.StartsWith('unblock-smoke-')) {
        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
    }
}
