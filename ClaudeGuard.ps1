[CmdletBinding()]
param(
    [ValidateSet('Check','Launch','Install','Remove')][string]$Mode='Check',
    [ValidateSet('Code','Desktop','CodexCode','CodexDesktop')][string]$Client='Code',
    [string]$ConfigFile,
    [string]$ReviewHash,
    [string]$StatusFile,
    [string]$StopFile,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$ClaudeArguments=@()
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'GuardCore.ps1')
. (Join-Path $PSScriptRoot 'GuardInventory.ps1')
. (Join-Path $PSScriptRoot 'GuardRouting.ps1')
$state=Join-Path $PSScriptRoot '.state'
New-Item -ItemType Directory -Path $state -Force | Out-Null
if($ConfigFile){$script:GuardConfigPath=Get-GuardStatePath $ConfigFile}
$config=Get-GuardConfig
$script:GuardStatusPath=Get-GuardStatePath $StatusFile
$script:GuardStopPath=Get-GuardStatePath $StopFile
$probe=Get-GuardProbePath
$programs=@($config.ProtectedPrograms)+@($probe)
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin=([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$job=$null; $mutex=$null; $ownsMutex=$false; $createdRules=@()
try {
    if($Mode -eq 'Install' -or $Mode -eq 'Remove') {
        if(!$isAdmin) {
            $powershell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $arguments='-NoProfile -File "'+$PSCommandPath+'" -Mode '+$Mode
            if($ConfigFile){$arguments+=' -ConfigFile "'+$ConfigFile+'" -ReviewHash '+$ReviewHash}
            if($script:GuardStatusPath){$arguments+=' -StatusFile '+[char]34+$script:GuardStatusPath+[char]34}
            Write-GuardStatus 'setup-awaiting-admin' ''
            $child=Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -PassThru -Wait
            if($child.ExitCode -ne 0){throw ('Administrator operation failed, exit '+$child.ExitCode+'. Check .state/install-result.json.')}
            if($Mode -eq 'Install'){if($ConfigFile){$script:GuardConfigPath=Get-GuardStatePath $ConfigFile}
$config=Get-GuardConfig; $programs=@($config.ProtectedPrograms)+@($probe); Assert-GuardInventory $config (Get-GuardInventory $config); Assert-GuardFirewall $programs; Write-Host 'Firewall protection installed and verified.' -ForegroundColor Green}
            else {Write-Host 'Only ClaudeGuard firewall rules were removed.'}
            exit 0
        }
        if($Mode -eq 'Remove') {
            Get-NetFirewallRule -Group $script:GuardGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Write-GuardLog 'rules-removed' 'User invoked Remove; existing proxy and IPv6 settings were not changed.'
            exit 0
        }
        if($ConfigFile -and $config.SchemaVersion -ge 3){
            . (Join-Path $PSScriptRoot 'GuardSetupCore.ps1')
            $review=[pscustomobject]@{Config=$config;ReviewHash=$config.Approval.ReviewHash;Time=$config.Approval.ReviewedAt;OwnerSID=$config.Approval.OwnerSID}
            Assert-SetupReview $review ([bool]$config.Approval.Confirmed) $ReviewHash
        }
        Write-GuardStatus 'checking-components' ''
        $inventory=Get-GuardInventory $config
        if($ConfigFile){Assert-GuardInventory $config $inventory}
        $programs=@($inventory.Programs)+@($probe)
        $source=Join-Path $env:SystemRoot 'System32\curl.exe'
        if(!(Test-Path -LiteralPath $probe)){Copy-Item -LiteralPath $source -Destination $probe}
        if((Get-FileHash -LiteralPath $probe).Hash -ne (Get-FileHash -LiteralPath $source).Hash){throw 'Network probe differs from the Windows curl executable; refusing installation.'}
        $ruleIndex=0
        foreach($path in $programs) {
            $ruleIndex++;Write-GuardStatus 'setup-installing' ($ruleIndex.ToString()+'/'+$programs.Count)
            if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Protected program not found: '+$path)}
            $name=Get-GuardRuleName $path
            $existing=Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
            if(!$existing){New-NetFirewallRule -Name $name -DisplayName ('ClaudeGuard: block direct - '+[IO.Path]::GetFileName($path)) -Group $script:GuardGroup -Description 'Block non-loopback IPv4/IPv6 for this executable. An explicitly configured loopback HTTP proxy remains available.' -Direction Outbound -Action Block -Enabled True -Profile Any -Program $path -Protocol Any -RemoteAddress $script:GuardRemote -PolicyStore PersistentStore | Out-Null; $createdRules+=$name}
        }
        if($config.RequireBrowserUDP){
            Write-GuardStatus 'setup-udp' ''
            & (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -NoProfile -File (Join-Path $PSScriptRoot 'BrowserUDPGuard.ps1') -Mode Install
            if($LASTEXITCODE -ne 0){throw 'Browser UDP rule installation failed.'}
        }
        Write-GuardStatus 'checking-firewall' ''
        Assert-GuardFirewall $programs
        Save-GuardInventory $config $inventory
        $receipt=[pscustomobject]@{Success=$true;Time=(Get-Date).ToString('o');Rules=@($programs | ForEach-Object {Get-GuardRuleName $_});Programs=$programs}
        [IO.File]::WriteAllText((Join-Path $state 'install-result.json'),($receipt|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
        Write-GuardLog 'installed' 'Per-program direct-connection blocks verified in ActiveStore.'
        exit 0
    }
    Write-GuardStatus 'checking-components' 'Checking installed Claude components and update coverage.'
    Assert-GuardInventory $config (Get-GuardInventory $config)
    Write-GuardStatus 'checking-firewall' 'Checking active per-program outbound blocks.'
    Assert-GuardFirewall $programs
    Assert-GuardIPv6
    Write-GuardStatus 'checking-routing' 'Checking saved routing, selected node and proxy graph.'
    Assert-GuardRouting $config
    Assert-GuardProxyPort $config
    Write-GuardStatus 'checking-egress' 'Checking both AI-domain egress addresses through the proxy.'
    Assert-GuardEgress $config
    Assert-GuardRoutingUnchanged $config
    Write-GuardStatus 'ready' 'All startup checks passed; no claim about account risk or untested clients.'
    Write-Host ('PASS: proxy '+$config.Proxy+'; egress '+$config.ExpectedIPv4+' / '+$config.ExpectedCountry+'; firewall and IPv6 checked.') -ForegroundColor Green
    Write-GuardLog 'preflight-pass' ($Client+'; expected egress '+$config.ExpectedIPv4+'/'+$config.ExpectedCountry)
    if($Mode -eq 'Check'){exit 0}
    if($isAdmin){throw 'Run Launch in a normal, non-administrator terminal. Only installation needs elevation.'}
    if(@(Get-Process -ErrorAction SilentlyContinue|Where-Object {$_.Path -and $_.Path -in $config.ProtectedPrograms}).Count){throw 'A selected client is already running outside this launch. Close it yourself, then launch through this guard.'}
    $mutex=New-Object Threading.Mutex($false,'Local\ClaudeGuard-01a1169a')
    $ownsMutex=$mutex.WaitOne(0)
    if(!$ownsMutex){throw 'Another guarded Claude session is already running.'}
    $app=if($config.SchemaVersion -ge 3){[string](@($config.Clients|Where-Object Kind -eq $Client)|Select-Object -First 1).Path}elseif($Client -eq 'Code'){$config.CodePath}else{$config.DesktopPath}
    if($app -notin $config.ProtectedPrograms){throw 'Launcher executable is not included in the protected program list.'}
    if($Client -eq 'Desktop') {
        $package=Get-AppxPackage -Name Claude
        if(!$package -or (Join-Path $package.InstallLocation 'app\claude.exe') -ine $app){throw 'Claude Desktop was updated or moved. Refresh protected paths and run Install before launching.'}
    }
    Set-GuardEnvironment $config
    Import-GuardJob
    if($Client -eq 'Code') {
        if(@($ClaudeArguments | Where-Object {$_ -match '^--(settings|setting-sources)(=|$)'}).Count){throw 'Network settings are managed by the guard; --settings overrides are not accepted.'}
        $settingsPath=Join-Path $state 'session-settings.json'
        $settings=@{env=@{HTTP_PROXY=$config.Proxy;HTTPS_PROXY=$config.Proxy;ALL_PROXY=$config.Proxy;NO_PROXY='localhost,127.0.0.1,::1'}}
        [IO.File]::WriteAllText($settingsPath,($settings|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
        $launchArguments=@($ClaudeArguments)+@('--settings',$settingsPath)
    } elseif($Client -eq 'CodexCode'){$launchArguments=@($ClaudeArguments)} else {$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS='--proxy-server='+$config.Proxy+' --disable-quic';$launchArguments=@(('--proxy-server='+$config.Proxy),'--disable-quic')+@($ClaudeArguments)}
    Write-Host 'Starting Claude in a supervised window. Closing this guard also closes its Claude process tree.' -ForegroundColor Yellow
    $job=[ClaudeGuardJob]::new([string]$app,[string[]]$launchArguments,(Get-Location).Path,($Client -in @('Code','CodexCode')))
    Write-GuardStatus 'running' 'Claude started in the supervised process job.'
    Write-GuardLog 'launched' ($Client+'; PID '+$job.ProcessId)
    $fast={if($script:GuardStopPath -and (Test-Path -LiteralPath $script:GuardStopPath)){throw 'Stop requested by the local guard UI.'}; Assert-GuardProxyPort $config; Assert-GuardRoutingUnchanged $config}
    $full={
        Assert-GuardInventory $config (Get-GuardInventory $config)
        Assert-GuardFirewall $programs; Assert-GuardIPv6; Assert-GuardRouting $config
        $egress=Assert-GuardEgress $config -SessionRetry -FastCheck $fast
        if($egress.Verified -eq $true -and $egress.State -eq 'VERIFIED'){
            Write-GuardStatus 'running' 'Latest full network and protection check passed.'
        }else{
            $failures=@($egress.UnverifiedHosts | ForEach-Object {$_.Host+' (curl exit '+$_.CurlExit+')'})
            $detail='Proxy egress is UNVERIFIED. '+$(if($failures.Count){$failures -join '; '}else{'No probe host was verified.'})+' No direct fallback is allowed.'
            Write-GuardStatus 'unverified' $detail
            Write-GuardLog 'egress-unverified' $detail
        }
    }
    $childExit = Invoke-GuardWatch $job $fast $full $config.CheckIntervalSeconds
    $job=$null
    if($childExit -ne 0){throw ('Claude exited with code '+$childExit)}
    Write-GuardLog 'session-ended' 'Supervised root exited; remaining job members were closed.'
    Write-GuardStatus 'stopped' 'Claude session ended.'
    Write-Host 'Claude session ended.'
} catch {
    if($job){$job.Dispose();$job=$null}
    foreach($ruleName in $createdRules){Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction SilentlyContinue}
    $message=$_.Exception.Message
    if($message -eq 'Stop requested by the local guard UI.'){Write-GuardStatus 'stopped' $message}else{Write-GuardStatus 'blocked' $message}
    Write-GuardLog 'blocked-or-stopped' $message
    if($Mode -eq 'Install') {[IO.File]::WriteAllText((Join-Path $state 'install-result.json'),([pscustomobject]@{Success=$false;Error=$message;Time=(Get-Date).ToString('o')}|ConvertTo-Json),[Text.UTF8Encoding]::new($false))}
    Write-Host ('BLOCKED / STOPPED: '+$message) -ForegroundColor Red
    Write-Host 'No direct retry, automatic restart, or new IP enrollment was attempted.'
    exit 1
} finally {
    if($job){$job.Dispose()}
    if($ownsMutex){$mutex.ReleaseMutex()}
    if($mutex){$mutex.Dispose()}
}
