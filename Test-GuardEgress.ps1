[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'GuardCore.ps1')
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$name,[scriptblock]$body){
 try{& $body;$checks.Add([pscustomobject]@{Name=$name;Passed=$true})}
 catch{$checks.Add([pscustomobject]@{Name=$name;Passed=$false;Error=$_.Exception.Message})}
}
function Demand([bool]$condition,[string]$detail){if(!$condition){throw $detail}}
function Reject([scriptblock]$body,[string]$message=''){
 $caught=$null;try{& $body|Out-Null}catch{$caught=$_}
 if(!$caught){throw 'Expected rejection'}
 if($message -and $caught.Exception.Message -notlike ('*'+$message+'*')){throw ('Wrong rejection: '+$caught.Exception.Message)}
}
$fixtureRoot=Join-Path ([IO.Path]::GetTempPath()) ('guard-egress-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixtureRoot|Out-Null
$fixture=Join-Path $fixtureRoot 'offline probe.ps1'
$script:ProbeLog=Join-Path $fixtureRoot 'calls.jsonl'
function Invoke-OfflineProbe {
 $ErrorActionPreference='Stop'
 $callArgs=@($args)
 $log=$env:GUARD_EGRESS_TEST_LOG
 $hostName=([uri]$callArgs[-1]).Host
 $previous=@();if(Test-Path -LiteralPath $log){$previous=@(Get-Content -LiteralPath $log|ForEach-Object{$_|ConvertFrom-Json})}
 $attempt=@($previous|Where-Object Host -eq $hostName).Count+1
 $connect=[double]::Parse([string]$callArgs[[array]::IndexOf($callArgs,'--connect-timeout')+1],[cultureinfo]::InvariantCulture)
 $total=[double]::Parse([string]$callArgs[[array]::IndexOf($callArgs,'--max-time')+1],[cultureinfo]::InvariantCulture)
 $record=[pscustomobject]@{Host=$hostName;Attempt=$attempt;Connect=$connect;Total=$total;Utc=[datetime]::UtcNow.ToString('o');Arguments=$callArgs}
 [IO.File]::AppendAllText($log,(($record|ConvertTo-Json -Compress)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
 $proxyAt=[array]::IndexOf($callArgs,'--proxy');$noProxyAt=[array]::IndexOf($callArgs,'--noproxy')
 if($proxyAt -lt 0 -or $callArgs[$proxyAt+1] -ne 'http://127.0.0.1:17890' -or $noProxyAt -lt 0 -or $callArgs[$noProxyAt+1] -ne 'localhost,127.0.0.1,::1' -or $callArgs -contains '--retry' -or $callArgs -contains '--insecure' -or $callArgs -contains '-k' -or $callArgs -contains '--location' -or $connect -gt $total -or $total -lt 1){throw 'Unsafe or unbounded probe arguments'}
 $mode=$env:GUARD_EGRESS_TEST_MODE
 if($mode -eq 'budget'){Start-Sleep -Milliseconds ([int]($total*1000));exit 28}
 if($mode -eq 'always' -or ($mode -eq 'recover' -and $attempt -eq 1) -or ($mode -eq 'mixed' -and $hostName -eq 'claude.ai')){
  if($env:GUARD_EGRESS_TEST_ERROR){Write-Output $env:GUARD_EGRESS_TEST_ERROR}
  exit ([int]$env:GUARD_EGRESS_TEST_CODE)
 }
 if($mode -eq 'wrong-ip'){Write-Output 'ip=192.0.2.11';Write-Output 'loc=TW'}
 elseif($mode -eq 'wrong-country'){Write-Output 'ip=192.0.2.10';Write-Output 'loc=US'}
 elseif($mode -eq 'missing'){Write-Output 'ip=192.0.2.10'}
 else{Write-Output 'ip=192.0.2.10';Write-Output 'loc=TW'}
 exit 0
}
[IO.File]::WriteAllText($fixture,${function:Invoke-OfflineProbe}.ToString(),[Text.UTF8Encoding]::new($false))
$savedProbe=${function:Get-GuardProbePath}
$environmentNames=@('GUARD_EGRESS_TEST_LOG','GUARD_EGRESS_TEST_MODE','GUARD_EGRESS_TEST_CODE','GUARD_EGRESS_TEST_ERROR')
$savedEnvironment=@{};foreach($name in $environmentNames){$savedEnvironment[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
function Get-GuardProbePath {return $fixture}
function Reset-Probe([string]$mode='ok',[int]$code=28,[string]$errorText=''){
 if(Test-Path -LiteralPath $script:ProbeLog){Remove-Item -LiteralPath $script:ProbeLog -Force}
 $env:GUARD_EGRESS_TEST_LOG=$script:ProbeLog;$env:GUARD_EGRESS_TEST_MODE=$mode;$env:GUARD_EGRESS_TEST_CODE=[string]$code;$env:GUARD_EGRESS_TEST_ERROR=$errorText
 $script:SafetyCalls=0
}
function Read-ProbeCalls {if(Test-Path -LiteralPath $script:ProbeLog){Get-Content -LiteralPath $script:ProbeLog|ForEach-Object{$_|ConvertFrom-Json}}}
$config=[pscustomobject]@{Proxy='http://127.0.0.1:17890';ExpectedIPv4='192.0.2.10';ExpectedCountry='TW';ProbeTimeoutSeconds=8;ProbeUrls=@('https://claude.ai/cdn-cgi/trace')}
$safe={$script:SafetyCalls++}
try{
 Check 'Strict preflight accepts normal full success without session result' {
  Reset-Probe;$result=Assert-GuardEgress $config
  Demand ($null -eq $result -and @(Read-ProbeCalls).Count -eq 1) 'Strict preflight contract changed'
 }
 Check 'Strict preflight never retries a transient failure' {
  Reset-Probe 'recover';Reject {Assert-GuardEgress $config}
  Demand (@(Read-ProbeCalls).Count -eq 1) 'Strict preflight retried'
 }
 Check 'Session retry requires a safety callback before probing' {
  Reset-Probe;Reject {Assert-GuardEgress $config -SessionRetry} 'requires a fast safety check'
  Demand (@(Read-ProbeCalls).Count -eq 0) 'Probe ran without a callback'
 }
 Check 'All supported transient exits recover through the production transport seam' {
  foreach($code in @(28,52,55,56,35)){
   Reset-Probe 'recover' $code 'temporary TLS handshake transport failure'
   $result=Assert-GuardEgress $config -SessionRetry -FastCheck $safe
   Demand ($result.Verified -eq $true -and $result.State -eq 'VERIFIED' -and @($result.UnverifiedHosts).Count -eq 0) ('Recovery result invalid for '+$code)
   $calls=@(Read-ProbeCalls)
   Demand ($calls.Count -eq 2 -and $script:SafetyCalls -eq 1 -and $calls[1].Total -lt $calls[0].Total) ('Recovery budget or callback invalid for '+$code)
  }
 }
 Check 'Certificate and trust failures are fatal and never retried' {
  foreach($failure in @(@{Code=35;Text='certificate has expired'},@{Code=35;Text='SEC_E_UNTRUSTED_ROOT'},@{Code=35;Text='revocation check failed'},@{Code=60;Text='SSL peer certificate'},@{Code=77;Text='CA certificate file'},@{Code=91;Text='certificate status invalid'})){
   Reset-Probe 'always' $failure.Code $failure.Text
   Reject {Assert-GuardEgress $config -SessionRetry -FastCheck $safe}
   Demand (@(Read-ProbeCalls).Count -eq 1 -and $script:SafetyCalls -eq 0) 'Trust failure retried or downgraded'
  }
 }
 Check 'A successful trace with wrong IP country or missing fields is fatal' {
  foreach($mode in @('wrong-ip','wrong-country','missing')){
   Reset-Probe $mode;Reject {Assert-GuardEgress $config -SessionRetry -FastCheck $safe}
   Demand (@(Read-ProbeCalls).Count -eq 1 -and $script:SafetyCalls -eq 0) ('Invalid trace retried: '+$mode)
  }
 }
 Check 'Exhaustion is capped at three attempts and stays UNVERIFIED' {
  Reset-Probe 'always';$clock=[Diagnostics.Stopwatch]::StartNew()
  $result=Assert-GuardEgress $config -SessionRetry -FastCheck $safe;$clock.Stop()
  Demand (!$result.Verified -and $result.State -eq 'UNVERIFIED' -and @($result.UnverifiedHosts).Count -eq 1) 'Exhaustion was marked ready'
  Demand (@(Read-ProbeCalls).Count -eq 3 -and $result.UnverifiedHosts[0].Attempts -eq 3 -and $script:SafetyCalls -eq 3) 'Attempt cap or final safety audit missing'
  Demand ($clock.Elapsed.TotalSeconds -lt $config.ProbeTimeoutSeconds+2) 'Unbounded exhaustion'
 }
 Check 'A full-budget timeout starts no new probe and still checks safety' {
  Reset-Probe 'budget';$config.ProbeTimeoutSeconds=1;$clock=[Diagnostics.Stopwatch]::StartNew()
  try{$result=Assert-GuardEgress $config -SessionRetry -FastCheck $safe}finally{$config.ProbeTimeoutSeconds=8;$clock.Stop()}
  Demand (!$result.Verified -and $result.State -eq 'UNVERIFIED' -and @(Read-ProbeCalls).Count -eq 1 -and $script:SafetyCalls -eq 1) 'Budget exhaustion retried or skipped safety'
  Demand ($clock.Elapsed.TotalSeconds -lt 3) 'One-second probe exceeded bounded allowance'
 }
 Check 'Retry sleep and safety audit consume the same per-host probe budget' {
  Reset-Probe 'always';$config.ProbeTimeoutSeconds=2;$clock=[Diagnostics.Stopwatch]::StartNew()
  try{$result=Assert-GuardEgress $config -SessionRetry -FastCheck {$script:SafetyCalls++;Start-Sleep -Milliseconds 1250}}finally{$config.ProbeTimeoutSeconds=8;$clock.Stop()}
  Demand (!$result.Verified -and @(Read-ProbeCalls).Count -eq 1 -and $script:SafetyCalls -eq 2) 'A new probe started after safety exhausted the budget'
  Demand ($clock.Elapsed.TotalSeconds -ge 3 -and $clock.Elapsed.TotalSeconds -lt 6) 'Final safety audit wall time is not separately observable'
 }
 Check 'Stop proxy and route callback failures remain fatal between attempts' {
  foreach($reason in @('Stop requested by the local guard UI.','Local proxy listener is unavailable.','Routing changed.')){
   Reset-Probe 'always';$script:SafetyFailure=$reason
   Reject {Assert-GuardEgress $config -SessionRetry -FastCheck {$script:SafetyCalls++;throw $script:SafetyFailure}} $reason
   Demand (@(Read-ProbeCalls).Count -eq 1 -and $script:SafetyCalls -eq 1) 'Safety failure permitted another probe'
  }
 }
 Check 'Final safety audit failure is fatal even after full-budget exhaustion' {
  Reset-Probe 'budget';$config.ProbeTimeoutSeconds=1
  try{Reject {Assert-GuardEgress $config -SessionRetry -FastCheck {throw 'Routing changed after timeout.'}} 'Routing changed after timeout.'}finally{$config.ProbeTimeoutSeconds=8}
  Demand (@(Read-ProbeCalls).Count -eq 1) 'Probe restarted after final safety failure'
 }
 Check 'Mixed multi-host results never promote an unverified host' {
  Reset-Probe 'mixed';$config.ProbeUrls=@('https://claude.ai/cdn-cgi/trace','https://chatgpt.com/cdn-cgi/trace')
  try{$result=Assert-GuardEgress $config -SessionRetry -FastCheck $safe}finally{$config.ProbeUrls=@('https://claude.ai/cdn-cgi/trace')}
  Demand (!$result.Verified -and $result.State -eq 'UNVERIFIED' -and @($result.UnverifiedHosts).Count -eq 1 -and $result.UnverifiedHosts[0].Host -eq 'claude.ai') 'Multi-host aggregation hid a failed host'
  Demand (@(Read-ProbeCalls).Count -eq 4 -and $script:SafetyCalls -eq 3) 'Multi-host probe coverage changed'
 }
 Check 'A fully successful multi-host session is VERIFIED' {
  Reset-Probe;$config.ProbeUrls=@('https://claude.ai/cdn-cgi/trace','https://chatgpt.com/cdn-cgi/trace')
  try{$result=Assert-GuardEgress $config -SessionRetry -FastCheck $safe}finally{$config.ProbeUrls=@('https://claude.ai/cdn-cgi/trace')}
  Demand ($result.Verified -eq $true -and $result.State -eq 'VERIFIED' -and @(Read-ProbeCalls).Count -eq 2 -and $script:SafetyCalls -eq 0) 'Normal full success is not verified'
 }
}finally{
 Set-Item Function:Get-GuardProbePath $savedProbe
 foreach($name in $environmentNames){[Environment]::SetEnvironmentVariable($name,$savedEnvironment[$name],'Process')}
 $resolved=[IO.Path]::GetFullPath($fixtureRoot);$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
 if(!$resolved.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notmatch '^guard-egress-[0-9a-f]{32}$'){throw 'Refusing fixture cleanup outside owned temporary root'}
 Remove-Item -LiteralPath $resolved -Recurse -Force
}
$failed=@($checks|Where-Object {!$_.Passed}).Count
[pscustomobject]@{Passed=$checks.Count-$failed;Failed=$failed;Tests=$checks;NetworkRequests=$false;FirewallMutations=$false}|ConvertTo-Json -Depth 5
if($failed){exit 1}