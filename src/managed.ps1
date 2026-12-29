$ErrorActionPreference = 'Stop'
$guid = [guid]'00000000-0000-0000-ab08-cadb462e0dfa'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 10 }
$name = $env:TSULAB_DEVICE
if ($env:TSULAB_STAGE -eq 'released') {
    for ($attempt=0; $attempt -lt 20; $attempt++) {
        $remaining = Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $guid }
        if (!$remaining) { exit 0 }
        Start-Sleep -Milliseconds 150
    }
    exit 18
}
if ($env:TSULAB_STAGE -ne 'ready') {
    if (!(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0')) { exit 11 }
    if ($env:TSULAB_STAGE -eq 'create') {
        if (Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq $name -or [guid]$_.InterfaceGuid -eq $guid }) { exit 12 }
        if (Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '10.0.0.0/24') { exit 13 }
    }
    exit 0
}
for ($attempt=0; $attempt -lt 30; $attempt++) {
    $nic = Get-NetAdapter | Where-Object { $_.Name -eq $name -and [guid]$_.InterfaceGuid -eq $guid -and $_.Status -eq 'Up' }
    if ($nic -and (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress '10.0.0.33' -AddressState Preferred -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 150
}
if (!$nic) { exit 14 }
$i = $nic.ifIndex
if (!$i -or @($nic).Count -ne 1) { exit 14 }
if (!(Get-NetIPAddress -InterfaceIndex $i -IPAddress '10.0.0.33' -AddressState Preferred)) { exit 14 }
$installed = [Collections.Generic.List[string]]::new()
$dnsChanged = $false
$originalDns = (Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses
try {
    # tun creates this route on the new device even with setup disabled.
    Remove-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -NextHop '10.0.0.1' -PolicyStore ActiveStore -Confirm:$false
    Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -InterfaceMetric 1 -PolicyStore ActiveStore
    Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses '10.0.0.1'
    $dnsChanged = $true
    if (!$env:TSULAB_PREFIXES) { exit 15 }
    $prefixes = $env:TSULAB_PREFIXES.Split(',')
    foreach ($prefix in $prefixes) {
        New-NetRoute -InterfaceIndex $i -DestinationPrefix $prefix -NextHop '10.0.0.1' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
        $installed.Add($prefix)
    }
    $routes = (Get-NetRoute -InterfaceIndex $i -NextHop '10.0.0.1' -PolicyStore ActiveStore).DestinationPrefix
    foreach ($prefix in $prefixes) { if ($routes -notcontains $prefix) { exit 15 } }
    foreach ($ip in $env:TSULAB_PEERS.Split(',')) {
        if (!(Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.IPAddress -and $_.InterfaceIndex -ne $i })) { exit 16 }
    }
    if ((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses -notcontains '10.0.0.1') { exit 17 }
    $answer = Resolve-DnsName 'tsulab-check.invalid.' -Type A -Server '10.0.0.1' -DnsOnly -QuickTimeout
    if (!($answer | Where-Object { $_.IPAddress -match '^198\.(18|19)\.' })) { exit 17 }
    [Console]::Out.WriteLine('ready')
    [Console]::Out.Flush()
    [void][Console]::In.ReadLine()
} finally {
    $same = Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $i -and [guid]$_.InterfaceGuid -eq $guid }
    if ($same) {
        foreach ($prefix in $installed) {
            Remove-NetRoute -InterfaceIndex $i -DestinationPrefix $prefix -NextHop '10.0.0.1' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
        }
        $currentDns = (Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        if ($dnsChanged -and @($currentDns).Count -eq 1 -and $currentDns[0] -eq '10.0.0.1') {
            if ($originalDns) {
                Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $originalDns
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses
            }
        }
    }
}
