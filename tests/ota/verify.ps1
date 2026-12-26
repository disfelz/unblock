# Dot-sourced by native-smoke.ps1 after isolated profile setup.
function Wait-OtaMessage([string]$Text) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $wanted=$Text -replace '\s',''
    while ($clock.Elapsed.TotalSeconds -lt 16) {
        $app.Refresh()
        if ($app.HasExited) {throw 'App unexpectedly closed'}
        if ($app.MainWindowHandle -ne 0) {
            $root=[Windows.Automation.AutomationElement]::FromHandle($app.MainWindowHandle)
            $elements=$root.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)
            $names=@($elements | ForEach-Object {$_.Current.Name})
            if ((($names -join '') -replace '\s','').Contains($wanted)) {return}
        }
        Start-Sleep -Milliseconds 250
    }
    $messages=$names | Where-Object {$_ -match '0\.0\.[12]|обновлен|проверк|подпис|доступн|GitHub'}
    throw "Missing $Text in test UI. Observed: $($messages -join ' | ')"
}
$null=$app.CloseMainWindow()
if (!$app.WaitForExit(10000)) { throw 'Fixture did not close' }
$null=$start.Environment.Remove('UNBLOCK_DISABLE_UPDATES')
$previous = Join-Path $OtaFixture '0.0.1/UNBLOCK.exe'
$upgrade = Join-Path $OtaFixture '0.0.2/UNBLOCK.exe'
$oldHash = (Get-FileHash -LiteralPath $previous).Hash
$newHash = (Get-FileHash -LiteralPath $upgrade).Hash
if ($oldHash -eq $newHash) {throw 'Expected two distinct app builds'}
$files = @('local/UNBLOCK/catalog.json','local/UNBLOCK/catalog.json.bak','roaming/UNBLOCK/domains.txt')
$initial = @{}
foreach ($name in $files) { $initial[$name]=(Get-FileHash -LiteralPath (Join-Path $profile.FullName $name)).Hash }

foreach ($scenario in @('damaged','crash','normal','manual')) {
    $location=New-Item -ItemType Directory -Path (Join-Path $profile.FullName $scenario)
    $fixture=New-Item -ItemType Directory -Path (Join-Path $location.FullName 'fixture')
    foreach ($asset in 'UNBLOCK-update.json','UNBLOCK-update-windows-amd64.zip') {
        Copy-Item -LiteralPath (Join-Path $OtaFixture $asset) -Destination $fixture.FullName
    }
    $start.FileName=Join-Path $location.FullName 'UNBLOCK.exe'
    Copy-Item -LiteralPath $previous -Destination $start.FileName
    $crash=($scenario -eq 'crash')
    $start.Environment['UNBLOCK_FIXTURE_CRASH'] = if ($crash) {'1'} else {'0'}
    if ($scenario -eq 'damaged') {
        $package=Join-Path $fixture.FullName 'UNBLOCK-update-windows-amd64.zip'
        $bytes=[IO.File]::ReadAllBytes($package)
        $bytes[30]=$bytes[30] -bxor 1
        [IO.File]::WriteAllBytes($package,$bytes)
    }
    if ($scenario -eq 'manual') {
        $prefs=Join-Path $profile.FullName 'roaming/UNBLOCK/updates-v1.json'
        $settings=Get-Content -Raw -LiteralPath $prefs | ConvertFrom-Json
        $settings.Auto=$false
        $settings | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $prefs -Encoding utf8NoBOM
    }
    $app=[Diagnostics.Process]::Start($start)
    if ($scenario -eq 'damaged') {
        Wait-OtaMessage 'Подпись, версия или содержимое обновления не прошли проверку.'
        if ((Get-FileHash -LiteralPath $start.FileName).Hash -ne $oldHash) {throw 'Replaced on a bad download'}
        $null=$app.CloseMainWindow()
        if (!$app.WaitForExit(10000)) {throw 'App did not close after a rejected download'}
        Write-Output 'PASS damaged package rejected before handoff'
        continue
    }
    if ($scenario -eq 'manual') {
        Wait-OtaMessage 'Обновление доступно.'
        Start-Sleep -Seconds 4
        if ($app.HasExited -or (Get-FileHash -LiteralPath $start.FileName).Hash -ne $oldHash) {throw 'Auto setting ignored'}
        $group=Find-Control 'UNBLOCK 0.0.1 · Обновления · 0.0.2' ([Windows.Automation.ControlType]::Button)
        $pattern=$null
        if ($group.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$pattern)) { $pattern.Expand() } else { Press 'UNBLOCK 0.0.1 · Обновления · 0.0.2' }
        Press 'Установить 0.0.2 и перезапустить'
    }
    if (!$app.WaitForExit(40000)) { throw "Original GUI did not hand off to helper in $scenario" }
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $replacement=$null
    while (!$replacement -and $timer.Elapsed.TotalSeconds -lt 70) {
        Start-Sleep -Milliseconds 250
        $candidate = Get-Process -Name UNBLOCK -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $start.FileName -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
        if ($candidate) { $replacement=$candidate }
    }
    if (!$replacement) { throw "No GUI after $scenario" }
    $app=$replacement
    $null=Find-Control 'Fixture A' ([Windows.Automation.ControlType]::Text)
    $null=Find-Control 'Сменить сервер' ([Windows.Automation.ControlType]::Button)
    $expected=if ($crash) {'Не удалось запустить обновление. Работает предыдущая версия. Проверьте права, свободное место и антивирус.'} else {'Обновление установлено.'}
    $null=Find-Control $expected ([Windows.Automation.ControlType]::Text)
    Start-Sleep -Milliseconds 550
    $installed=(Get-FileHash -LiteralPath $start.FileName).Hash
    $correct=if ($crash) {$oldHash} else {$newHash}
    if ($installed -ne $correct) {throw "Wrong EXE after $scenario"}
    $marker=Join-Path $location.FullName '.unblock-update-pending'
    if ((Test-Path -LiteralPath $marker) -ne $crash) {throw "Incorrect retry state for $scenario"}
    $backup=@(Get-ChildItem -LiteralPath $location.FullName -Recurse -Filter 'previous.exe' -File -Force)
    if ($backup.Count -ne 1 -or (Get-FileHash -LiteralPath $backup[0].FullName).Hash -ne $oldHash) {throw 'Missing previous EXE'}
    foreach ($name in $files) {
        $current=(Get-FileHash -LiteralPath (Join-Path $profile.FullName $name)).Hash
        if ($current -ne $initial[$name]) {throw "Unexpected data change in $name"}
    }
    Press 'Серверы'
    foreach ($item in @('Renamed','Second','Third')) {
        $null=Find-Control $item ([Windows.Automation.ControlType]::Text)
    }
    $null=$app.CloseMainWindow()
    if (!$app.WaitForExit(10000)) { throw 'Updated app did not close' }
    Write-Output "PASS $scenario signed Wails OTA, restart, backup and unchanged profiles/passwords/domains"
}
