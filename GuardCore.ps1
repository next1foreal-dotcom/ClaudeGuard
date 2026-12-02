# Keep Windows PowerShell child processes independent of an inherited PowerShell 7 host.
if($PSVersionTable.PSVersion.Major -le 5){
 $systemModules=Join-Path $PSHOME 'Modules'
 $userModules=Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'
 $sharedModules=Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'
 $env:PSModulePath=@($systemModules,$userModules,$sharedModules)-join [IO.Path]::PathSeparator
 Import-Module (Join-Path $systemModules 'Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop
}
$script:GuardRoot = $PSScriptRoot
. (Join-Path $PSScriptRoot 'GuardBrowserUDP.ps1')
$script:GuardGroup = 'ClaudeGuard-01a1169a'
$script:GuardRemote = @('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
# Bounded protected trace policy. Explicit existing total budgets remain authoritative.
function Get-GuardTraceTimeout($config) {
 $total=if($config -and $null -ne $config.ProbeTimeoutSeconds){[double]$config.ProbeTimeoutSeconds}else{15}
 if($total -lt 1 -or $total -gt 15 -or $total -ne [math]::Floor($total)){throw 'Trace timeout must be an integer from 1 to 15 seconds.'}
 return [pscustomobject]@{Connect=[math]::Min(12,$total);Total=[int]$total}
}
function Get-GuardConfig {
    $config = Get-Content -LiteralPath $(if($script:GuardConfigPath){$script:GuardConfigPath}else{Join-Path $script:GuardRoot 'guard-config.json'}) -Raw -Encoding UTF8 | ConvertFrom-Json
    $uri = [uri]$config.Proxy
    if($uri.Scheme -ne 'http' -or $uri.Host -ne '127.0.0.1' -or ($uri.Port -lt 1 -or $uri.Port -gt 65535) -or $uri.UserInfo) { throw 'Only an explicit loopback HTTP proxy is accepted.' }
    $ip=[ipaddress]$config.ExpectedIPv4
    if($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or [ipaddress]::IsLoopback($ip)) { throw 'ExpectedIPv4 must be an explicitly approved external IPv4 address.' }
    if($config.ExpectedCountry -notmatch '^[A-Z]{2}$') { throw 'ExpectedCountry must contain two uppercase letters.' }
    if($config.PSObject.Properties.Name -contains 'RequireBrowserUDP' -and $config.RequireBrowserUDP -isnot [bool]) { throw 'RequireBrowserUDP must be a boolean.' }
    $null=Get-GuardTraceTimeout $config
    if($config.CheckIntervalSeconds -lt 2 -or $config.CheckIntervalSeconds -gt 30) { throw 'Invalid timeout or check interval.' }
    $approved=@('https://api.anthropic.com/cdn-cgi/trace','https://claude.ai/cdn-cgi/trace')
    if($config.SchemaVersion -ge 3){
        $approved+=@('https://chatgpt.com/cdn-cgi/trace')
        if(!$config.Approval -or !$config.Approval.Confirmed -or !@($config.Clients).Count){throw 'First-run configuration has not been explicitly confirmed.'}
        $count=@($config.ProbeUrls).Count
        if($count -lt 1 -or $count -gt 3 -or @($config.ProbeUrls|Where-Object{$_ -notin $approved}).Count){throw 'Unexpected trace URL.'}
    }elseif(@($config.ProbeUrls).Count -ne 2 -or @($config.ProbeUrls | Where-Object {$_ -notin $approved}).Count){throw 'Unexpected trace URL.'}
    if($config.RoutingProvider -and $config.RoutingProvider -notin @('FlClash','v2rayN')){throw 'Unsupported routing provider.'}
    if($config.RoutingProvider -eq 'v2rayN' -and !$config.V2rayNConfigPath){throw 'No approved v2rayN generated config is recorded.'}
    return $config
}
function Write-GuardLog([string]$event, [string]$detail) {
    $state=Join-Path $script:GuardRoot '.state'
    if(!(Test-Path -LiteralPath $state)){New-Item -ItemType Directory -Path $state -Force | Out-Null}
    $entry=[pscustomobject]@{Time=(Get-Date).ToString('o');Event=$event;Detail=$detail}
    [IO.File]::AppendAllText((Join-Path $state 'events.jsonl'),(($entry|ConvertTo-Json -Compress)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
}
function Get-GuardRuleName([string]$path) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$digest=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($path.ToLowerInvariant())); return $script:GuardGroup+'-'+([BitConverter]::ToString($digest).Replace('-','').Substring(0,16))} finally {$sha.Dispose()}
}
function Get-GuardProbePath { return Join-Path $script:GuardRoot '.state\network-probe.exe' }
function Assert-GuardFirewall([string[]]$programs) {
    if((Get-GuardConfig).RequireBrowserUDP){Assert-BrowserUDPProtection}
    if((Get-Service MpsSvc -ErrorAction Stop).Status -ne 'Running') {throw 'Windows Firewall service is not running.'}
    if(@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Where-Object {$_.Enabled -ne 'True'}).Count) {throw 'A Windows Firewall profile is disabled.'}
    foreach($path in $programs) {
        if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw ('Protected executable is missing: '+$path)}
        $rule=Get-NetFirewallRule -PolicyStore ActiveStore -Name (Get-GuardRuleName $path) -ErrorAction Stop
        if($rule.Group -ne $script:GuardGroup -or $rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or $rule.Profile -ne 'Any'){throw 'Firewall rule properties do not match the required policy.'}
        $app=$rule | Get-NetFirewallApplicationFilter
        if($app.Program -ine $path){throw 'Firewall executable path does not match.'}
        $address=$rule | Get-NetFirewallAddressFilter
        if(@(Compare-Object @($script:GuardRemote | Sort-Object) @($address.RemoteAddress | Sort-Object)).Count){throw 'Firewall remote ranges have changed.'}
        $port=$rule | Get-NetFirewallPortFilter
        if($port.Protocol -ne 'Any' -or $port.LocalPort -ne 'Any' -or $port.RemotePort -ne 'Any'){throw 'Firewall protocol/port filter is incomplete.'}
    }
}
function Assert-GuardIPv6 {
    if((Get-GuardConfig).IPv6Policy -eq 'PerProgram'){return} # Firewall assertions above verify IPv4 and IPv6 ranges.
    if(@(Get-NetAdapter -Physical | ForEach-Object {Get-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction Stop} | Where-Object Enabled).Count){throw 'IPv6 is enabled on a physical adapter.'}
    if(@(Get-NetRoute -AddressFamily IPv6 -ErrorAction Stop | Where-Object DestinationPrefix -eq '::/0').Count){throw 'An IPv6 default route is present.'}
}
function Assert-GuardTrace([string]$text, $config) {
    $fields=@{}
    foreach($line in ($text -split '\r?\n')) {if($line -match '^([a-z_]+)=(.*)$') {$fields[$matches[1]]=$matches[2].Trim()}}
    if(!$fields.ContainsKey('ip') -or !$fields.ContainsKey('loc')) {throw 'Proxy probe did not return a valid trace.'}
    if($fields.ip -ne $config.ExpectedIPv4 -or $fields.loc -ne $config.ExpectedCountry){throw ('Proxy egress mismatch. Expected '+$config.ExpectedIPv4+'/'+$config.ExpectedCountry+', received '+$fields.ip+'/'+$fields.loc)}
}
function Assert-GuardProxyPort($config) {
    $uri=[uri]$config.Proxy
    $client=New-Object Net.Sockets.TcpClient
    try {
        $pending=$client.BeginConnect($uri.Host,$uri.Port,$null,$null)
        if(!$pending.AsyncWaitHandle.WaitOne(700)){throw 'Local proxy listener is unavailable.'}
        $client.EndConnect($pending)
    } finally {$client.Close()}
}
function Assert-GuardEgress($config,[switch]$SessionRetry,[scriptblock]$FastCheck) {
    if($SessionRetry -and !$FastCheck){throw 'Session retry requires a fast safety check.'}
    $probe=Get-GuardProbePath
    $timeout=Get-GuardTraceTimeout $config
    $unverified=@();$checked=0
    foreach($url in $config.ProbeUrls) {
        $checked++;$verified=$false
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $maximum=$timeout.Total
        for($attempt=1;$attempt -le 3;$attempt++){
            $args=@('--silent','--show-error','--fail','--ipv4','--noproxy','localhost,127.0.0.1,::1','--proxy',[string]$config.Proxy,'--connect-timeout',[string][math]::Min($timeout.Connect,$maximum),'--max-time',[string]$maximum,[string]$url)
            $previous=$ErrorActionPreference
            try {$ErrorActionPreference='Continue'; $raw=& $probe @args 2>&1; $code=$LASTEXITCODE; $text=$raw -join "`n"} finally {$ErrorActionPreference=$previous}
            if($code -eq 0){Assert-GuardTrace $text $config;$verified=$true;break}
            $failure='Proxy trace failed for '+([uri]$url).Host+' (curl exit '+$code+'). No direct fallback is allowed.'
            $transient=$code -in @(28,52,55,56) -or ($code -eq 35 -and $text -notmatch '(?i)certificate|untrusted|revocation|revoked|expired|principal|AcquireCredentialsHandle|CERT_TRUST|SEC_E_UNTRUSTED|SEC_E_CERT|SEC_E_WRONG_PRINCIPAL')
            if(!$SessionRetry -or !$transient){throw $failure}
            # The retry wait and safety audit consume the same per-host budget as curl.
            if($attempt -eq 3 -or ($timeout.Total-$clock.Elapsed.TotalSeconds) -lt 1.8){break}
            Start-Sleep -Milliseconds 800
            & $FastCheck
            $maximum=[int][math]::Floor($timeout.Total-$clock.Elapsed.TotalSeconds)
            if($maximum -lt 1){break}
        }
        if($SessionRetry -and !$verified){
            $unverified+=[pscustomobject]@{Host=([uri]$url).Host;CurlExit=$code;Attempts=$attempt;Detail=$failure}
            # Even a full-budget timeout must recheck safety before another host.
            & $FastCheck
        }
    }
    if($SessionRetry){
        $verified=$checked -gt 0 -and $unverified.Count -eq 0
        return [pscustomobject]@{Verified=[bool]$verified;State=$(if($verified){'VERIFIED'}else{'UNVERIFIED'});UnverifiedHosts=@($unverified)}
    }
}
function Set-GuardEnvironment($config) {
    $env:HTTP_PROXY=$config.Proxy; $env:HTTPS_PROXY=$config.Proxy; $env:ALL_PROXY=$config.Proxy
    $env:NO_PROXY='localhost,127.0.0.1,::1'
}
function Import-GuardJob {if(!('ClaudeGuardJob' -as [type])) {$savedLib=$env:LIB; try {$env:LIB=$null; Add-Type -Path (Join-Path $script:GuardRoot 'ClaudeGuardJob.cs') -ErrorAction Stop} finally {$env:LIB=$savedLib}}}
function Invoke-GuardWatch($job,[scriptblock]$fastCheck,[scriptblock]$fullCheck,[int]$interval) {
    $next=[DateTime]::UtcNow.AddSeconds($interval)
    try {
        while($job.IsRunning) {
            & $fastCheck
            if([DateTime]::UtcNow -ge $next){& $fullCheck; $next=[DateTime]::UtcNow.AddSeconds($interval)}
            Start-Sleep -Milliseconds 800
        }
        return [int]$job.ExitCode
    } finally {$job.Dispose()}
}
function Test-GuardTraceObservations($observations,[int]$expectedCount){
 $good=@($observations|Where-Object ok)
 return ($expectedCount -gt 0 -and $good.Count -eq $expectedCount -and @($good|ForEach-Object ip|Sort-Object -Unique).Count -eq 1 -and @($good|ForEach-Object country|Sort-Object -Unique).Count -eq 1)
}
