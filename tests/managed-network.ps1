# Run the production script against in-memory cmdlets only. No Windows network access.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw (Join-Path $PSScriptRoot '../src/managed.ps1')
$source = $source.Replace('& "$env:SystemRoot\System32\route.exe"', 'MockRouteExe')
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw $errors[0] }
$commands = $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst]},$true)
foreach ($command in $commands | Sort-Object { $_.GetCommandName() } -Unique) {
    $verb = $command.GetCommandName()
    if (!$verb) { throw 'Unexpected dynamic command' }
    if ($verb -in 'Where-Object','Sort-Object','Select-Object','Get-Mask','MockRouteExe','Out-Null') { continue }
    if ($verb -notin 'Get-NetAdapter','Get-NetIPAddress','New-NetIPAddress','Remove-NetIPAddress','Get-NetIPInterface','Get-NetRoute','Set-NetIPInterface','Set-DnsClientServerAddress','Remove-NetRoute','New-NetRoute','Find-NetRoute','Get-DnsClientServerAddress','Resolve-DnsName','Start-Sleep') { throw "Unexpected command $verb" }
    $source = $source.Replace($verb, "Mock$verb")
}
$source = $source -replace 'exit (\d+)', 'throw "code$1"' -replace '(?m)^if \(!\$principal\.IsInRole.*$', ''
$source = $source.Replace("[void][Console]::In.ReadLine()", "MockWaitForHost")
$program = [scriptblock]::Create($source)
$env:TSULAB_DEVICE='mock'
$env:TSULAB_PREFIXES='0.0.0.0/1,128.0.0.0/1'
$env:TSULAB_PEERS='192.0.2.9'
$env:TSULAB_TUN_IP='10.0.0.2'
$env:TSULAB_GATEWAY='10.0.0.1'
$env:TSULAB_TUN_PREFIX='24'
function MockRouteExe {
    if (($args -join ' ') -notmatch '^ADD (0\.0\.0\.0|128\.0\.0\.0) MASK 128\.0\.0\.0 10\.0\.0\.1 METRIC 1 IF 88$') { throw 'Unexpected IPv4 route' }
    $created.Add("$($args[1])/1")
    $script:LASTEXITCODE=0
}
function MockGet-NetIPInterface { [pscustomobject]@{InterfaceMetric=10} }
function MockNew-NetIPAddress($InterfaceIndex,$IPAddress) {
    if ($InterfaceIndex -ne 88 -or $IPAddress -ne 'fd00:dead:beef::1') { throw 'Unexpected address change' }
}
function MockRemove-NetIPAddress { throw 'Unexpected address removal' }
function MockGet-NetAdapter {
    if ($case -ne 'released') { [pscustomobject]@{ Name='mock'; InterfaceGuid=$guid; Status='Up'; ifIndex=88 } }
}
function MockWaitForHost {
    if ($case -eq 'host-exit') { throw 'host pipe closed unexpectedly' }
}
function MockGet-NetIPAddress($InterfaceIndex) {
    if ($InterfaceIndex -eq 7) { return [pscustomobject]@{IPAddress='192.0.2.2'} }
    [pscustomobject]@{IPAddress='10.0.0.2'; PrefixLength=24; AddressState='Preferred'}
}
function MockStart-Sleep {}
function MockGet-NetRoute($InterfaceIndex,$DestinationPrefix,$PolicyStore) {
    if ($DestinationPrefix -eq '0.0.0.0/0') {
        if (!$InterfaceIndex) { [pscustomobject]@{InterfaceIndex=7; NextHop='192.0.2.1'; RouteMetric=1} }
        elseif ($InterfaceIndex -eq 88) {
            [pscustomobject]@{InterfaceIndex=88; NextHop='10.0.0.1'; DestinationPrefix=$DestinationPrefix; PolicyStore=$PolicyStore}
        }
        return
    }
    if ($case -eq 'missing') { return }
    foreach ($p in $created) { [pscustomobject]@{ DestinationPrefix=$p } }
}
function MockRemove-NetRoute($Confirm) {
    process {
        if ($_.InterfaceIndex -ne 88 -or $_.NextHop -ne '10.0.0.1' -or $_.PolicyStore -ne 'ActiveStore') { throw 'Foreign route deletion' }
        if ($_.DestinationPrefix -ne '0.0.0.0/0') { throw 'Route was not created by this instance' }
    }
}
function MockSet-NetIPInterface($InterfaceIndex) { if ($InterfaceIndex -ne 88) { throw 'Foreign metric change' } }
function MockSet-DnsClientServerAddress($InterfaceIndex, $ServerAddresses) {
    if ($InterfaceIndex -ne 88) { throw 'Foreign DNS change' }
    $script:dns = @($ServerAddresses)
}
function MockNew-NetRoute($InterfaceIndex,$DestinationPrefix,$PolicyStore) {
    if ($InterfaceIndex -ne 88 -or $PolicyStore -ne 'ActiveStore') { throw 'Foreign or persistent route' }
    if ($DestinationPrefix -ne '::/0') { throw 'Unexpected IPv6 destination' }
    $created.Add($DestinationPrefix)
}
function MockFind-NetRoute { [pscustomobject]@{IPAddress='192.0.2.1'; InterfaceIndex=$(if ($case -eq 'loop') {88} else {7})} }
function MockGet-DnsClientServerAddress { [pscustomobject]@{ServerAddresses=$script:dns} }
function MockResolve-DnsName { [pscustomobject]@{IPAddress=$(if ($case -eq 'dns') {'192.0.2.1'} else {'198.18.0.1'})} }
foreach ($case in 'ok','proxy','block','collision','missing','loop','dns','host-exit','released','still-present') {
    $env:TSULAB_IPV6=if ($case -in 'proxy','block') { $case } else { 'direct' }
    $env:TSULAB_STAGE=if ($case -eq 'collision') {'create'} elseif ($case -in 'released','still-present') {'released'} else {'ready'}
    $created=[Collections.Generic.List[string]]::new()
    $script:dns=@('192.0.2.1')
    $expected=@{ok='ok';proxy='ok';block='ok';collision='code12';missing='code15';loop='code16';dns='code17';'host-exit'='host pipe closed unexpectedly';released='code0';'still-present'='code18'}[$case]
    try { & $program; $actual='ok' } catch { $actual=$_.Exception.Message }
    if ($actual -ne $expected) { throw "$case expected $expected received $actual" }
    # Wintun owns these transient routes. Verify their exact scope before simulated adapter close.
    $routes = if ($env:TSULAB_STAGE -ne 'ready') { '' } elseif ($case -in 'proxy','block') {
        '0.0.0.0/1,128.0.0.0/1,::/0'
    } else { '0.0.0.0/1,128.0.0.0/1' }
    if (($created -join ',') -ne $routes) { throw "$case unexpected transient routes" }
    if (($script:dns -join ',') -ne '192.0.2.1') { throw "$case left DNS settings behind" }
    Write-Output "$case passed"
}
