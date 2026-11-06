$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'GuardSetupCore.ps1')
$checks=[Collections.Generic.List[string]]::new()
function Check($name,[scriptblock]$body){& $body;$checks.Add($name)}
function MustReject([scriptblock]$body){$failed=$false;try{& $body}catch{$failed=$true};if(!$failed){throw 'Expected rejection'}}
$client=[pscustomobject]@{Id='claude-code';Name='Claude Code';Kind='Code';Path='C:\fixture\claude.exe';Programs=@('C:\fixture\claude.exe');Version='1';ProgramStamps=@()}
$rootSaved=$script:GuardRoot;$testRoot=Join-Path $PSScriptRoot ('.state\v2ray-setup-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path (Join-Path $testRoot '.state') -Force|Out-Null
$script:GuardRoot=$testRoot;$script:FakeRuntimeAvailable=$true;$script:AuditCalls=0;$script:TraceCalls=0
function Get-V2rayNRuntime($proxy){if($script:FakeRuntimeAvailable){[pscustomobject]@{Provider='v2rayN';Proxy=$proxy;ConfigPath='C:\fixture\v2rayN\binConfigs\config.json';Pid=42;Mode='Rule';OwnerVerified=$true}}}
function Ensure-GuardPython {return 'C:\fixture\python.exe'}
function Invoke-V2rayNAudit($config){
 if($config.RoutingProvider -ne 'v2rayN' -or $config.FlClashDirectory -or !$config.V2rayNConfigPath){throw 'Wrong routing source'}
 $script:AuditCalls++;return [pscustomobject]@{ok=$true;group='proxy';profileId='sing-box';selectedNode='Fixed proxy';selectedNodeSHA256=('a'*64);configSHA256=('b'*64);runtimePid=42}
}
function Invoke-SetupTrace($proxy,$url){$script:TraceCalls++;[pscustomobject]@{IP='8.8.8.8';Country='US'}}
$selection=[pscustomobject]@{ClientIds=@('claude-code');Proxy='http://127.0.0.1:10808';RoutingProvider='v2rayN';AllowRuntimeDownload=$false;RequireBrowserUDP=$false}
$discovery=[pscustomobject]@{Clients=@($client);PythonPath='C:\fixture\python.exe';FlClashDirectory=''}
try{
 Check 'v2rayN setup works without any FlClash folder' {$script:candidate=New-SetupCandidate $selection $discovery;if($script:AuditCalls -ne 2 -or $script:TraceCalls -ne 2 -or $candidate.Config.RoutingProvider -ne 'v2rayN'){throw 'Actual setup caller did not audit v2rayN twice'}}
 Check 'Candidate contains Claude only and does not approve observed exit' {if(@($candidate.Config.Clients).Count -ne 1 -or $candidate.Confirmed -or $candidate.Config.Approval){throw 'Selection or approval changed'}}
 Check 'Provider path is bound into explicit review' {$path=$candidate.Config.V2rayNConfigPath;$candidate.Config.V2rayNConfigPath='C:\other\config.json';MustReject {Assert-SetupReview $candidate $true $candidate.ReviewHash};$candidate.Config.V2rayNConfigPath=$path}
 Check 'Observed v2rayN exit requires explicit confirmation' {MustReject {Assert-SetupReview $candidate $false $candidate.ReviewHash}}
 Check 'Missing port binding does not silently use old FlClash data' {$script:FakeRuntimeAvailable=$false;MustReject {New-SetupCandidate $selection $discovery};$script:FakeRuntimeAvailable=$true}
 Check 'Old FlClash approval cannot audit a live v2rayN port' {$legacy=$candidate.Config|ConvertTo-Json -Depth 12|ConvertFrom-Json;$legacy.RoutingProvider='FlClash';MustReject {Assert-GuardRouting $legacy}}
 Check 'Startup cannot use an unapproved v2rayN node' {$copy=$candidate.Config|ConvertTo-Json -Depth 12|ConvertFrom-Json;$copy.RoutingPin=$null;MustReject {Assert-GuardRouting $copy}}
 Check 'Monitoring accepts unchanged fixed config and core' {$script:GuardRoutingBaseline=$null;Assert-GuardRouting $candidate.Config;Assert-GuardRoutingUnchanged $candidate.Config}
 Check 'A changed running core blocks monitoring even with the same config' {$script:GuardV2rayPid=999;MustReject {Assert-GuardRoutingUnchanged $candidate.Config};$script:GuardV2rayPid=42}
 Check 'Changed generated config blocks monitoring' {$script:GuardRoutingBaseline='c'*64;MustReject {Assert-GuardRouting $candidate.Config}}
}finally{$script:GuardRoot=$rootSaved}
[pscustomobject]@{Passed=$checks.Count;Failed=0;Tests=$checks;NetworkRequests=$false;FirewallMutations=$false}|ConvertTo-Json -Depth 4