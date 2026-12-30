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
        if (Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq $env:TSULAB_TUN_SUBNET) { exit 13 }
    }
    exit 0
}
$tunIp = $env:TSULAB_TUN_IP
$tunPrefix = [int]$env:TSULAB_TUN_PREFIX
$gateway = $env:TSULAB_GATEWAY
if (!$tunIp -or !$gateway) { exit 13 }
for ($attempt=0; $attempt -lt 30; $attempt++) {
    $nic = Get-NetAdapter | Where-Object { $_.Name -eq $name -and [guid]$_.InterfaceGuid -eq $guid -and $_.Status -eq 'Up' }
    if ($nic -and (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 150
}
if (!$nic) { exit 14 }
$i = $nic.ifIndex
if (!$i -or @($nic).Count -ne 1) { exit 14 }
if (!(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { exit 14 }
# Physical egress before the TUN takes over the default route.
$default = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
    Where-Object { $_.InterfaceIndex -ne $i -and $_.NextHop -ne '0.0.0.0' } |
    Sort-Object { $_.RouteMetric + [int](Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } |
    Select-Object -First 1
if (!$default) { exit 11 }
$physical = $default.InterfaceIndex
$physicalGateway = $default.NextHop
$physicalIp = (Get-NetIPAddress -InterfaceIndex $physical -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notmatch '^169\.254\.' } |
    Select-Object -First 1).IPAddress
if (!$physicalIp -or !$physicalGateway) { exit 11 }
$dnsChanged = $false
$originalDns = (Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses
try {
    # tun2proxy creates the adapter with its built-in address; replace it with the configured tun-addr.
    $oldIps = Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if (!($oldIps | Where-Object { $_.IPAddress -eq $tunIp -and $_.PrefixLength -eq $tunPrefix -and $_.AddressState -eq 'Preferred' })) {
        $oldIps | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $i -IPAddress $tunIp -PrefixLength $tunPrefix -ErrorAction Stop | Out-Null
    }
    Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -InterfaceMetric 1 -PolicyStore ActiveStore
    # Remove every default route on the TUN interface (tun2proxy's setup and New-NetIPAddress).
    Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    $dnsServer = $gateway
    Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $dnsServer
    $dnsChanged = $true
    # The parent installs and verifies IPv4 routes on this transient interface.
    [Console]::Out.WriteLine("routes $i")
    [Console]::Out.Flush()
    if ([Console]::In.ReadLine() -ne 'installed') { exit 15 }
    if ($env:TSULAB_IPV6 -in @('block', 'proxy')) {
        New-NetIPAddress -InterfaceIndex $i -IPAddress 'fd00:dead:beef::1' -PrefixLength 64 -ErrorAction SilentlyContinue | Out-Null
        New-NetRoute -InterfaceIndex $i -DestinationPrefix '::/0' -NextHop '::' -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
    }
    if ((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses -notcontains $dnsServer) { exit 17 }
    # Windows may still be checking the new address for duplicates.
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $address = Get-NetIPAddress -InterfaceIndex $i -IPAddress $tunIp -ErrorAction SilentlyContinue
        if ($address.AddressState -eq 'Preferred') { break }
        if ($address.AddressState -eq 'Duplicate') { exit 14 }
        Start-Sleep -Milliseconds 100
    }
    if ($address.AddressState -ne 'Preferred') { exit 14 }
    $answer = Resolve-DnsName 'tsulab-check.invalid.' -Type A -Server $dnsServer -DnsOnly -QuickTimeout
    if (!($answer | Where-Object { $_.IPAddress -match '^198\.(18|19)\.' })) { exit 17 }
    [Console]::Out.WriteLine("ready $physical $physicalIp $physicalGateway")
    [Console]::Out.Flush()
    [void][Console]::In.ReadLine()
} finally {
    $same = Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $i -and [guid]$_.InterfaceGuid -eq $guid }
    if ($same) {
        # All IPv4/IPv6 routes live on the transient Wintun interface: when the
        # adapter closes they disappear, so teardown stays fast and cannot time out.
        $currentDns = (Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        if ($dnsChanged -and @($currentDns).Count -eq 1 -and $currentDns[0] -eq $gateway) {
            if ($originalDns) {
                Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $originalDns
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses
            }
        }
    }
}