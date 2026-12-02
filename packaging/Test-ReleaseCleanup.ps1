[CmdletBinding()]
param(
    [string]$HarnessPath = (Join-Path $PSScriptRoot 'Test-Release.ps1'),
    [string]$Executable,
    [switch]$CleanupOnly
)
$ErrorActionPreference = 'Stop'
$script:checks = 0
function Assert-Cleanup([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw ('FAIL: ' + $Message) }
    $script:checks++
    Write-Output ('PASS: ' + $Message)
}
$tokens = $null; $parseErrors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($HarnessPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($definition in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
$RepoRoot = Split-Path -Parent (Split-Path -Parent $HarnessPath)
# Exercise baseline behavior too, so the same test proves the old exception masking.
if (-not (Get-Command Invoke-ReleaseCleanup -ErrorAction SilentlyContinue)) {
    function Invoke-ReleaseCleanup([scriptblock]$Cleanup, $PrimaryFailure) { & $Cleanup }
}
$observed = $null; $primary = $null; $warnings = @()
try {
    try { throw 'CG13 original test failure' }
    catch { $primary = $_; throw }
    finally { $warnings = @(Invoke-ReleaseCleanup { throw 'CG13 injected cleanup failure' } $primary 3>&1) }
}
catch { $observed = $_ }
$primaryPreserved = ($observed.Exception.Message -eq 'CG13 original test failure')
Write-Output ('Observed final failure: ' + $observed.Exception.Message)
$cleanupFailure = $null
try { Invoke-ReleaseCleanup { throw 'CG13 cleanup-only failure' } $null } catch { $cleanupFailure = $_ }
$cleanupOnlyReported = ($cleanupFailure.Exception.Message -eq 'CG13 cleanup-only failure')
if ($CleanupOnly) {
    Assert-Cleanup $primaryPreserved 'cleanup failure preserves the original test exception'
    Assert-Cleanup (@($warnings | Where-Object { [string]$_ -match 'CG13 injected cleanup failure' }).Count -gt 0) 'secondary cleanup failure remains visible'
    Assert-Cleanup $cleanupOnlyReported 'cleanup failure without a primary failure still fails'
    Write-Output ('Release cleanup tests passed: ' + $script:checks)
    return
}
if (-not $Executable) { throw 'Pass -Executable for the Windows owned-process failure-path regression.' }
$script:owned = @()
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('CG13 cleanup regression ' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot | Out-Null
$unrelated = $null
$failure = $null
$modulesBefore = $env:PSModulePath
function Find-OwnedWindowProcess([int]$RootPid) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $all = @(Get-CimInstance Win32_Process)
        $ids = New-Object 'Collections.Generic.HashSet[int]'
        [void]$ids.Add($RootPid)
        for ($pass = 0; $pass -lt 8; $pass++) {
            foreach ($entry in $all) {
                if ($ids.Contains([int]$entry.ParentProcessId)) { [void]$ids.Add([int]$entry.ProcessId) }
            }
        }
        $children = @($all | Where-Object { $ids.Contains([int]$_.ProcessId) -and $_.ProcessId -ne $RootPid })
        $uiPath = Join-Path $script:fixtureDestination '.state\setup-ui-state.json'
        $ready = $false
        if (Test-Path -LiteralPath $uiPath) {
            try { $state = Get-Content -LiteralPath $uiPath -Raw | ConvertFrom-Json; $ready = -not $state.Busy } catch { }
        }
        if ($children.Count -ge 2 -and $ready) {
            $script:owned = @(foreach ($entry in $children) {
                $child = Get-Process -Id $entry.ProcessId -ErrorAction Stop
                $null = $child.Handle
                Write-Host ('Observed owned child PID=' + $child.Id + ' parent=' + $entry.ParentProcessId)
                $child
            })
            throw 'CG13 injected fresh-window failure after two owned descendants'
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'CG13 fixture failed to observe two owned descendants'
}
try {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $psi.Arguments = '-NoProfile -Command "Start-Sleep -Seconds 120"'
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $unrelated = [Diagnostics.Process]::Start($psi)
    $null = $unrelated.Handle
    $script:fixtureDestination = Join-Path $testRoot 'fresh payload'
    try { Invoke-FreshLauncherSmoke $Executable $script:fixtureDestination }
    catch { $failure = $_ }
    Write-Output ('Observed fresh failure: ' + $failure.Exception.Message)
    $alive = @()
    foreach ($child in $script:owned) {
        if (-not $child.WaitForExit(5000)) { $alive += $child.Id }
    }
    Write-Output ('Surviving owned descendants: ' + ($alive -join ','))
    Assert-Cleanup ($script:owned.Count -ge 2) 'failure path exercised a real launcher with two owned descendants'
    Assert-Cleanup (-not $unrelated.HasExited) 'unrelated same-name PowerShell process survives cleanup'
    Assert-Cleanup ($modulesBefore -eq $env:PSModulePath) 'foreign module environment is restored in the test host'
    Assert-Cleanup ($failure.Exception.Message -eq 'CG13 injected fresh-window failure after two owned descendants') 'fresh-launch cleanup preserves the primary failure'
    Assert-Cleanup ($alive.Count -eq 0) 'failed fresh launch terminates every observed owned descendant'
    Assert-Cleanup $primaryPreserved 'cleanup failure preserves the original test exception'
    Assert-Cleanup (@($warnings | Where-Object { [string]$_ -match 'CG13 injected cleanup failure' }).Count -gt 0) 'secondary cleanup failure remains visible'
    Assert-Cleanup $cleanupOnlyReported 'cleanup failure without a primary failure still fails'
}
finally {
    # These retained handles identify only processes created by this regression.
    foreach ($child in @($script:owned | Sort-Object StartTime -Descending)) {
        try { if (-not $child.HasExited) { $child.Kill(); [void]$child.WaitForExit(5000) } } finally { $child.Dispose() }
    }
    if ($unrelated) {
        try { if (-not $unrelated.HasExited) { $unrelated.Kill(); [void]$unrelated.WaitForExit(5000) } } finally { $unrelated.Dispose() }
    }
    try {
        for ($attempt = 0; ; $attempt++) {
            try { Remove-Item -LiteralPath $testRoot -Recurse -Force; break }
            catch { if ($attempt -ge 19) { throw }; Start-Sleep -Milliseconds 100 }
        }
    } catch { Write-Warning ('Regression cleanup also failed: ' + $_.Exception.Message) -WarningAction Continue }
}
Write-Output ('Release cleanup tests passed: ' + $script:checks)