# Run the production script against in-memory cmdlets only. No Windows network access.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw (Join-Path $PSScriptRoot '../src/managed.ps1')
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$commands = $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true)
foreach ($command in $commands | Sort-Object { $_.GetCommandName() } -Unique) {
    $verb = $command.GetCommandName()
    if ($verb -in 'Where-Object','Out-Null') { continue }
    if ($verb -notin 'Get-NetAdapter','Get-NetIPAddress','Get-NetRoute','Set-NetIPInterface','Set-DnsClientServerAddress','Remove-NetRoute','New-NetRoute','Find-NetRoute','Get-DnsClientServerAddress','Resolve-DnsName','Start-Sleep') { throw "Unexpected command $verb" }
    $source = $source.Replace($verb, "Mock$verb")
}
$source = $source -replace 'exit (\d+)', 'throw "code$1"' -replace '(?m)^if \(!\$principal\.IsInRole.*$', ''
$source = $source.Replace("[void][Console]::In.ReadLine()", "MockWaitForHost")
$program = [scriptblock]::Create($source)
$env:TSULAB_DEVICE='mock'
$env:TSULAB_PREFIXES='0.0.0.0/1,128.0.0.0/1'
$env:TSULAB_PEERS='192.0.2.9'
function MockGet-NetAdapter {
    if ($case -ne 'released') { [pscustomobject]@{ Name='mock'; InterfaceGuid=$guid; Status='Up'; ifIndex=88 } }
}
function MockWaitForHost {
    if ($case -eq 'host-exit') { throw 'host pipe closed unexpectedly' }
}
function MockGet-NetIPAddress { $true }
function MockStart-Sleep {}
function MockGet-NetRoute {
    if ($env:TSULAB_STAGE -eq 'create') { return $true }
    if ($case -eq 'missing') { return }
    foreach ($p in $created) { [pscustomobject]@{ DestinationPrefix=$p } }
}
function MockRemove-NetRoute($InterfaceIndex,$NextHop,$DestinationPrefix,$PolicyStore,$Confirm) {
    if ($InterfaceIndex -ne 88 -or $NextHop -ne '10.0.0.1' -or $PolicyStore -ne 'ActiveStore') { throw 'Foreign route deletion' }
    if ($DestinationPrefix -ne '0.0.0.0/0' -and !$created.Remove($DestinationPrefix)) { throw 'Route was not created by this instance' }
}
function MockSet-NetIPInterface($InterfaceIndex) { if ($InterfaceIndex -ne 88) { throw 'Foreign metric change' } }
function MockSet-DnsClientServerAddress($InterfaceIndex, $ServerAddresses) {
    if ($InterfaceIndex -ne 88) { throw 'Foreign DNS change' }
    $script:dns = @($ServerAddresses)
}
function MockNew-NetRoute($InterfaceIndex,$DestinationPrefix,$PolicyStore) {
    if ($InterfaceIndex -ne 88 -or $PolicyStore -ne 'ActiveStore') { throw 'Foreign or persistent route' }
    $created.Add($DestinationPrefix)
}
function MockFind-NetRoute { [pscustomobject]@{IPAddress='192.0.2.1'; InterfaceIndex=$(if ($case -eq 'loop') {88} else {7})} }
function MockGet-DnsClientServerAddress { [pscustomobject]@{ServerAddresses=$script:dns} }
function MockResolve-DnsName { [pscustomobject]@{IPAddress=$(if ($case -eq 'dns') {'192.0.2.1'} else {'198.18.0.1'})} }
foreach ($case in 'ok','collision','missing','loop','dns','host-exit','released','still-present') {
    $env:TSULAB_STAGE=if ($case -eq 'collision') {'create'} elseif ($case -in 'released','still-present') {'released'} else {'ready'}
    $created=[Collections.Generic.List[string]]::new()
    $script:dns=@('192.0.2.1')
    $expected=@{ok='ok';collision='code12';missing='code15';loop='code16';dns='code17';'host-exit'='host pipe closed unexpectedly';released='code0';'still-present'='code18'}[$case]
    try { & $program; $actual='ok' } catch { $actual=$_.Exception.Message }
    if ($actual -ne $expected) { throw "$case expected $expected received $actual" }
    if ($created.Count -or $script:dns[0] -ne '192.0.2.1') { throw "$case left network settings behind" }
    Write-Output "$case passed"
}
