# v2rayN sing-box only: bind the selected HTTP port to its actual running core.
function Get-V2rayNRuntime([string]$proxy) {
 $uri=[uri]$proxy
 $listeners=@(Get-NetTCPConnection -State Listen -LocalPort $uri.Port -ErrorAction SilentlyContinue|Where-Object LocalAddress -eq '127.0.0.1')
 $owners=@($listeners.OwningProcess|Sort-Object -Unique)
 if($owners.Count -ne 1){return $null}
 $core=Get-CimInstance Win32_Process -Filter ('ProcessId='+$owners[0]) -ErrorAction Stop
 if($core.Name -notin @('sing-box.exe','xray.exe','v2ray.exe')){return $null}
 $corePath=[string]$core.ExecutablePath
 $root=Split-Path (Split-Path (Split-Path $corePath -Parent) -Parent) -Parent
 if(!(Test-Path -LiteralPath (Join-Path $root 'v2rayN.exe') -PathType Leaf)){throw 'The HTTP port uses an unrecognized core location; a verifiable v2rayN installation is required.'}
 if($core.Name -ne 'sing-box.exe'){throw 'This version supports v2rayN with sing-box. The selected port currently belongs to another core.'}
 $configArgs=[regex]::Matches([string]$core.CommandLine,'(?i)(?:--config|-c)\s+(?:"([^"]+)"|([^\s]+))')
 if($configArgs.Count -ne 1 -or $core.CommandLine -cmatch '(?:--config-directory|-C|--directory|-D)\s'){throw 'Only one v2rayN generated sing-box config is supported; multiple files or custom working directories cannot be verified.'}
 $arg=if($configArgs[0].Groups[1].Success){$configArgs[0].Groups[1].Value}else{$configArgs[0].Groups[2].Value}
 if(![IO.Path]::IsPathRooted($arg)){
  if($arg -ne 'config.json'){throw 'Unrecognized relative sing-box config path.'}
  $arg=Join-Path $root 'binConfigs\config.json'
 }
 $path=[IO.Path]::GetFullPath($arg)
 if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw 'The running sing-box generated config was not found.'}
 if((Get-Item -LiteralPath $path).LastWriteTimeUtc -gt ([datetime]$core.CreationDate).ToUniversalTime().AddSeconds(1)){throw 'The generated sing-box config changed after core startup. Reload it in v2rayN and recheck.'}
 $model=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
 $inbound=@($model.inbounds|Where-Object {$_.type -in @('mixed','http') -and $_.listen -eq '127.0.0.1' -and $_.listen_port -eq $uri.Port -and !$_.users})
 if($inbound.Count -ne 1){return $null}
 $controller=[string]$model.experimental.clash_api.external_controller
 if($controller -notmatch '^127\.0\.0\.1:([0-9]{1,5})$'){throw 'A loopback sing-box Clash API is required to verify its live mode.'}
 $apiPort=[int]$matches[1]
 $apiOwner=@(Get-NetTCPConnection -State Listen -LocalPort $apiPort -ErrorAction SilentlyContinue|Where-Object {$_.LocalAddress -eq '127.0.0.1' -and $_.OwningProcess -eq $core.ProcessId})
 if($apiOwner.Count -ne 1){throw 'The sing-box mode API is not owned by the same process as the HTTP port.'}
 $request=[Net.HttpWebRequest]::Create('http://'+$controller+'/configs');$request.Proxy=$null;$request.AllowAutoRedirect=$false;$request.Timeout=10000
 if($model.experimental.clash_api.secret){$request.Headers['Authorization']='Bearer '+[string]$model.experimental.clash_api.secret}
 try{$response=$request.GetResponse();$reader=[IO.StreamReader]::new($response.GetResponseStream());try{$live=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose();$response.Dispose()}}catch{throw 'Cannot read the live sing-box mode from its loopback control API.'}
 if($live.mode -notin @('rule','global','Rule','Global')){throw 'The live v2rayN mode is Direct or unverified. Select Rule/Global and recheck.'}
 return [pscustomobject]@{Provider='v2rayN';Pid=[int]$core.ProcessId;ConfigPath=$path;Mode=[string]$live.mode;OwnerVerified=$true;Proxy=$proxy}
}
function Invoke-V2rayNAudit($config) {
 $proof=Get-V2rayNRuntime ([string]$config.Proxy)
 if(!$proof -or $proof.ConfigPath -ine $config.V2rayNConfigPath){throw 'The selected HTTP port no longer belongs to the approved v2rayN config.'}
 $copy=$config|ConvertTo-Json -Depth 15|ConvertFrom-Json
 $copy|Add-Member NoteProperty V2rayNRuntimeProof $proof -Force
 $path=Join-Path $script:GuardRoot ('.state\v2ray-audit-'+[guid]::NewGuid().ToString('N')+'.json')
 try{
  [IO.File]::WriteAllText($path,($copy|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
  $raw=& $config.PythonPath -X utf8 (Join-Path $script:GuardRoot 'GuardRouteAudit.py') $path;$code=$LASTEXITCODE
  $result=($raw -join "`n")|ConvertFrom-Json
  if($code -ne 0 -or !$result.ok){throw ('v2rayN routing audit: '+$result.error)}
  $after=Get-V2rayNRuntime ([string]$config.Proxy)
  if(!$after -or $after.Pid -ne $proof.Pid -or $after.ConfigPath -ine $proof.ConfigPath -or $after.Mode -ne $proof.Mode){throw 'v2rayN runtime changed during routing verification.'}
  return $result
 }finally{if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}
}