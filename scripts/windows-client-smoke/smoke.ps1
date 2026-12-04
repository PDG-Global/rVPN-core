$work = "C:\Users\j\work\rvpn-test\client-smoke"
$rvpn = "C:\Users\j\work\rvpn-test\rvpn-core\rvpn\target\debug\rvpn.exe"
# Test-only root bundle: BoringSSL has no root store on Windows yet (the
# Windows-roots PR will load the system store). probe-and-smoke.ps1 picks the
# bundle for the current target; fall back to the LE roots only when nothing
# chose one. Never clobber a caller's choice — this line previously
# overwrote the LE root with the localhost self-signed cert.pem, which is why
# the elevated run failed TLS while a direct unelevated run succeeded.
if (-not $env:SSL_CERT_FILE) { $env:SSL_CERT_FILE = "C:\Users\j\work\rvpn-test\server-smoke\isrg-roots.pem" }
# Debug-only override: the beside-exe dir is a dev work dir (user-writable),
# so the production directory-trust check rightly refuses it. The override is
# exempt from the dir check but pin + Authenticode are still enforced.
$env:RVPN_WINTUN_DLL = "C:\Users\j\work\rvpn-test\rvpn-core\rvpn\target\debug\wintun.dll"
$env:RVPN_IFMETRIC_DEBUG = "1"
$env:RVPN_ROUTE_DEBUG = "1"
# Vanishing-filter investigation: the client polls FwpmFilterGetById0 on the
# DNS plan ids every 500 ms for 120 s and logs PRESENT/NOT-FOUND transitions
# (inherited by runA/runB; the watch ends long before runC).
$env:RVPN_WFP_WATCH_IDS = "1"
Set-Location $work

function Snapshot($name) {
    $out = Join-Path $work "$name.txt"
    "=== ADAPTERS ===" | Out-File $out
    Get-NetAdapter | Format-Table ifIndex, Name, InterfaceDescription, Status | Out-String | Out-File $out -Append
    "=== IPv4 ROUTES ===" | Out-File $out -Append
    route print -4 | Out-String | Out-File $out -Append
    "=== IPv6 /1 ROUTES ===" | Out-File $out -Append
    Get-NetRoute -DestinationPrefix "::/1","8000::/1" -ErrorAction SilentlyContinue | Format-Table | Out-String | Out-File $out -Append
    "=== DNS ===" | Out-File $out -Append
    Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 } | Format-Table InterfaceAlias, InterfaceIndex, AddressFamily, ServerAddresses | Out-String | Out-File $out -Append
    "=== METRIC-1 INTERFACES ===" | Out-File $out -Append
    Get-NetIPInterface | Where-Object { $_.InterfaceMetric -eq 1 } | Format-Table InterfaceAlias, InterfaceIndex, AddressFamily, InterfaceMetric | Out-String | Out-File $out -Append
    "=== STATE FILE ===" | Out-File $out -Append
    $sf = "C:\ProgramData\rvpn\route_state.json"
    if (Test-Path $sf) {
        "route_state.json EXISTS" | Out-File $out -Append
        Get-Content $sf | Out-String | Out-File $out -Append
    } else {
        "route_state.json ABSENT" | Out-File $out -Append
    }
}

$probeOut = Join-Path $work "runA-probes.txt"
"=== PROBES (tunnel up) ===" | Out-File $probeOut
# Env diagnostic: TLS failed silently once because this file clobbered
# SSL_CERT_FILE; record the effective values so a mismatch is visible here.
"SSL_CERT_FILE=$env:SSL_CERT_FILE" | Out-File $probeOut -Append
if ($env:SSL_CERT_FILE) {
    $fi = Get-Item $env:SSL_CERT_FILE -ErrorAction SilentlyContinue
    "  exists=$([bool]$fi) size=$($fi.Length) first_line=$(if ($fi) { (Get-Item $env:SSL_CERT_FILE | Get-Content -TotalCount 1) })" | Out-File $probeOut -Append
}
"RVPN_WINTUN_DLL=$env:RVPN_WINTUN_DLL" | Out-File $probeOut -Append

# WFP audit (Thomas): enable object auditing for filtering-platform policy
# changes for this run only, so a filter delete is logged (Security event
# 5447) with the process id that did it — settles who removes the DNS/LAN
# blocks (us, Defender, or another WFP client). Disabled again at the end.
auditpol /set /subcategory:"Filtering Platform Policy Change" /success:enable /failure:enable | Out-File $probeOut -Append

# Phase A: connect
$p = Start-Process -FilePath $rvpn -ArgumentList "-c","client.toml","-vv" -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work "runA.log") -RedirectStandardError (Join-Path $work "runA.err") -PassThru
# Gate: probes only measure the tunnel if the tunnel actually came up
# ("tunnel routes active" = route setup incl. verify succeeded). Without
# this, a connect failure makes the probes silently measure Wi-Fi.
$tunnelUp = $false
for ($i = 0; $i -lt 45; $i++) {
    if (Select-String -Path (Join-Path $work "runA.log") -Pattern "tunnel routes active" -Quiet -ErrorAction SilentlyContinue) { $tunnelUp = $true; break }
    if ($p.HasExited) { break }
    Start-Sleep -Seconds 1
}
"tunnel up (routes active): $tunnelUp" | Out-File $probeOut -Append
Snapshot "runA-state"

# WFP watch dumps: INFORMATIONAL ONLY. The 07:55Z run proved netsh cannot
# enumerate our conditioned BLOCK filters on this box (present-but-unenumer-
# able: GetById sees them PRESENT for the whole 120 s poll while netsh shows
# 0), and the leak passes proved they enforce. Judgment of the DNS/LAN
# blocks is by the in-client GetById watch (wfp-watch lines in runA.log)
# plus pktmon drops; these netsh counts are kept as a record only.
$wfpWatch = Join-Path $work "wfp-watch.txt"
"=== WFP WATCH (run: $(Get-Date -Format o)) ===" | Out-File $wfpWatch
function Wfp-Count($label) {
    $wdump = Join-Path $work "wfp-watch-$label.xml"
    netsh wfp show filters file="$wdump" | Out-Null
    $dnsB = @(Select-String -Path $wdump -Pattern 'rVPN DNS block' -ErrorAction SilentlyContinue).Count
    $lanB = @(Select-String -Path $wdump -Pattern 'rVPN LAN name-resolution block' -ErrorAction SilentlyContinue).Count
    $dnsL = @(Select-String -Path $wdump -Pattern 'rVPN DNS loopback permit' -ErrorAction SilentlyContinue).Count
    $all = @(Select-String -Path $wdump -Pattern 'rVPN' -ErrorAction SilentlyContinue).Count
    "$label ($(Get-Date -Format o)): [informational -- netsh misses conditioned BLOCK filters on this box] dnsBlock=$dnsB lanBlock=$lanB dnsLoopback=$dnsL total=$all" | Out-File $wfpWatch -Append
}
if ($tunnelUp) {
    "--- WFP watch: filter counts every 10s for 90s post-connect ---" | Out-File $probeOut -Append
    for ($s = 0; $s -le 80; $s += 10) {
        Wfp-Count "t${s}s"
        if ($s -lt 80) { Start-Sleep -Seconds 10 }
    }
}

if ($tunnelUp) {
"--- ping tunnel gateway 10.200.0.1 ---" | Out-File $probeOut -Append
(ping.exe -n 2 10.200.0.1) 2>&1 | Out-String | Out-File $probeOut -Append
"--- kernel route pick for 1.1.1.1 (must be rVPN adapter) ---" | Out-File $probeOut -Append
"client alive before probe: $(-not $p.HasExited)" | Out-File $probeOut -Append
(Get-NetAdapter | Where-Object { $_.Name -eq 'rVPN' } | Format-Table ifIndex, Status | Out-String) 2>&1 | Out-File $probeOut -Append
(Get-NetRoute -InterfaceAlias rVPN -ErrorAction SilentlyContinue | Format-Table DestinationPrefix, NextHop, RouteMetric | Out-String) 2>&1 | Out-File $probeOut -Append
(Find-NetRoute -RemoteIPAddress 1.1.1.1 | Format-Table InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric | Out-String) 2>&1 | Out-File $probeOut -Append
"--- ping 1.1.1.1 via tunnel ---" | Out-File $probeOut -Append
(ping.exe -n 2 1.1.1.1) 2>&1 | Out-String | Out-File $probeOut -Append
"--- DNS resolve example.com strictly via 1.1.1.1 (leak detection: must NOT fall back to physical DNS) ---" | Out-File $probeOut -Append
(Resolve-DnsName example.com -Server 1.1.1.1 -ErrorAction SilentlyContinue) 2>&1 | Out-String | Out-File $probeOut -Append
"--- curl api.ipify.org via tunnel ---" | Out-File $probeOut -Append
(curl.exe -s --max-time 10 https://api.ipify.org) 2>&1 | Out-String | Out-File $probeOut -Append
# Thomas: record the actual route next to each result, so a probe can never
# silently pass over the physical network again.
"--- route the curl traffic takes (Find-NetRoute for resolved api.ipify.org) ---" | Out-File $probeOut -Append
$ipify = (Resolve-DnsName api.ipify.org -Type A -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress)
"api.ipify.org resolved to: $ipify" | Out-File $probeOut -Append
if ($ipify) { (Find-NetRoute -RemoteIPAddress $ipify | Format-Table InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric | Out-String) 2>&1 | Out-File $probeOut -Append }
"--- IPv6 probe 2606:4700:4700::1111 (expect fast failure via WFP block) ---" | Out-File $probeOut -Append
(ping.exe -6 -n 1 -w 3000 2606:4700:4700::1111) 2>&1 | Out-String | Out-File $probeOut -Append
"--- route the IPv6 probe would take (must be the rVPN adapter, dead-ended by WFP) ---" | Out-File $probeOut -Append
(Find-NetRoute -RemoteIPAddress 2606:4700:4700::1111 | Format-Table InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric | Out-String) 2>&1 | Out-File $probeOut -Append
"client alive after probes: $(-not $p.HasExited)" | Out-File $probeOut -Append

# System-resolver DNS leak test (Thomas): real apps use the Windows resolver,
# which queries every adapter's DNS in parallel (smart multi-homed resolution),
# so a -Server probe cannot prove the system path is leak-free. Flush the cache
# (cached answers would suppress queries), capture port 53 (plus 5355 LLMNR,
# informational) with pktmon for the probe window, then resolve a random name
# and a normal name through the system resolver. Verdict metric: non-Drop
# packet lines carrying the Wi-Fi adapter's own IPv4 address must be 0
# (pktmon Drop records are proof the WFP blocks fired, not leaks; pktmon
# Property metadata lines are excluded). Tunnel-side queries (src
# 10.200.0.x) are expected and counted separately.
"--- system-resolver DNS leak test (Windows resolver + pktmon) ---" | Out-File $probeOut -Append
"NRPT rules (must be exactly our '.' catch-all: count 1): @(Get-DnsClientNrptPolicy).Count = $(@(Get-DnsClientNrptPolicy).Count)" | Out-File $probeOut -Append
$wifiIp = (Get-NetIPAddress -InterfaceAlias 'Wi-Fi' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress)
"Wi-Fi IPv4 (leak marker): $wifiIp" | Out-File $probeOut -Append
# An empty marker would make [regex]::Escape('') match every line and report
# a "leak" for the wrong reason; stop loudly instead (same rule as the
# reconnect-window classifier below).
if (-not $wifiIp) {
    "FATAL: Wi-Fi adapter has no IPv4 address -- the leak-marker pattern would be empty and match every capture line. Aborting before the leak passes." | Out-File $probeOut -Append
    Stop-Process -Id $p.Id -Force
    exit 1
}
function Leak-Pass($label) {
    $etl = Join-Path $work "dns-leak-$label.etl"
    $txt = Join-Path $work "dns-leak-$label.txt"
    "=== leak pass: $label ===" | Out-File $probeOut -Append
    ipconfig /flushdns | Out-Null
    pktmon stop 2>&1 | Out-Null
    pktmon start --capture --pkt-size 128 --file-name $etl 2>&1 | Out-String | Out-File $probeOut -Append
    $leakName = "leaktest-$(Get-Random -Maximum 999999).example.com"
    "random probe name: $leakName" | Out-File $probeOut -Append
    "--- Resolve-DnsName $leakName (system resolver; NXDOMAIN expected) ---" | Out-File $probeOut -Append
    (Resolve-DnsName $leakName -ErrorAction SilentlyContinue) 2>&1 | Out-String | Out-File $probeOut -Append
    "--- Resolve-DnsName example.com (system resolver; answer expected) ---" | Out-File $probeOut -Append
    (Resolve-DnsName example.com -ErrorAction SilentlyContinue) 2>&1 | Out-String | Out-File $probeOut -Append
    Start-Sleep -Seconds 2
    pktmon stop 2>&1 | Out-String | Out-File $probeOut -Append
    pktmon etl2txt $etl --out $txt 2>&1 | Out-String | Out-File $probeOut -Append
    $wifiLines = @(Select-String -Path $txt -Pattern ([regex]::Escape($wifiIp)) -ErrorAction SilentlyContinue | ForEach-Object { $_.Line })
    $wifiDrops = @($wifiLines | Where-Object { $_ -like '*Drop:*' }).Count
    $wifiMeta = @($wifiLines | Where-Object { $_ -like '*Property:*' }).Count
    $wifiLeaks = @($wifiLines | Where-Object { $_ -notlike '*Drop:*' -and $_ -notlike '*Property:*' })
    $tunnel53 = @(Select-String -Path $txt -Pattern "10\.200\.0\." -ErrorAction SilentlyContinue).Count
    "$label - non-Drop Wi-Fi IPv4 lines ($wifiIp): $($wifiLeaks.Count) (MUST be 0) | Drop lines: $wifiDrops (protection held) | metadata lines: $wifiMeta (excluded) | tunnel-IP lines (10.200.0.x): $tunnel53 (informational) [IPv4 only; IPv6 covered by the WFP IPv6 block probe]" | Out-File $probeOut -Append
    if ($wifiLeaks.Count -gt 0) { "LEAK DETECTED - non-Drop IPv4 packet lines:" | Out-File $probeOut -Append; $wifiLeaks | Out-File $probeOut -Append }
}
pktmon filter add leakdns -p 53 | Out-String | Out-File $probeOut -Append
pktmon filter add leakllmnr -p 5355 | Out-String | Out-File $probeOut -Append
Leak-Pass "pass1-current-dns"
# Pass 2 (Thomas): temporarily point the Wi-Fi DNS at an ON-LINK address, the
# common home setup where the router itself is the DNS server - that is where
# a leak would actually show up. The on-link address is the Wi-Fi adapter's
# own default gateway, so this works on any network (no hard-coded IP).
# Restore runs in finally: an error inside Leak-Pass must not leave the DNS
# changed. The restore method matches the pre-pass source: DHCP-managed DNS
# (the interface's registry NameServer value is empty) gets
# -ResetServerAddresses so the run does not convert DHCP to a static pin;
# a static pin gets its original list back.
$wifiGuid = (Get-NetAdapter -Name 'Wi-Fi' | Select-Object -First 1).InterfaceGuid
$regNameServer = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$wifiGuid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
$dnsWasDhcp = [string]::IsNullOrWhiteSpace($regNameServer)
$origDns = (Get-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' | Where-Object { $_.AddressFamily -eq 2 }).ServerAddresses
"Wi-Fi DNS source before pass 2: $(if ($dnsWasDhcp) { 'DHCP (registry NameServer empty)' } else { "STATIC pin (registry NameServer = $regNameServer)" }) | configured servers: $($origDns -join ', ')" | Out-File $probeOut -Append
$onlinkDns = (Get-NetRoute -InterfaceAlias 'Wi-Fi' -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty NextHop)
"on-link DNS for pass 2 (Wi-Fi default gateway): $onlinkDns" | Out-File $probeOut -Append
if (-not $onlinkDns) {
    "PASS 2 SKIPPED: no default gateway on Wi-Fi -- cannot derive the on-link DNS address; refusing to guess one." | Out-File $probeOut -Append
} else {
    try {
        Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ServerAddresses $onlinkDns
        "route pick for $onlinkDns while connected (on-link beats the /1 covering routes - this is the leak path under test):" | Out-File $probeOut -Append
        (Find-NetRoute -RemoteIPAddress $onlinkDns | Format-Table InterfaceAlias, InterfaceIndex, DestinationPrefix, NextHop, RouteMetric | Out-String) 2>&1 | Out-File $probeOut -Append
        Leak-Pass "pass2-onlink-dns"
    } finally {
        if ($dnsWasDhcp) {
            Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ResetServerAddresses
            "Wi-Fi DNS restored to DHCP (was DHCP-managed before pass 2)" | Out-File $probeOut -Append
        } elseif ($origDns) {
            Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ServerAddresses $origDns
            "Wi-Fi DNS restored to static: $($origDns -join ', ')" | Out-File $probeOut -Append
        } else {
            Set-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' -ResetServerAddresses
            "Wi-Fi DNS restored via -ResetServerAddresses (static pin, empty list)" | Out-File $probeOut -Append
        }
        "Wi-Fi DNS now: $((Get-DnsClientServerAddress -InterfaceAlias 'Wi-Fi' | Where-Object { $_.AddressFamily -eq 2 }).ServerAddresses -join ', ')" | Out-File $probeOut -Append
    }
}

# Step-wise continuation of the WFP watch above: if the DNS/LAN blocks
# survived the 90 s post-connect window, these pin the step that kills them.
Wfp-Count "after-leak-passes"

# WFP positive control: the client's block filters are dynamic; while the
# tunnel is up the enumeration must see them. The full connected-window set
# is 28 installed: 4 IPv6 (block + loopback permit on each of the two
# layers), 1 IPv6 link-local inbound permit, 10 DNS-side (3 tunnel-LUID
# permits, 1 loopback permit, 3 DNS blocks, 3 LAN name-resolution blocks),
# 6 IPv4 kill-switch side (loopback permit, 2 DHCP permits, server permit,
# catch-all block, tunnel-LUID permit), 6 IPv4 inbound (loopback permit, 4
# LAN permits, catch-all block), 1 inbound tunnel-range block. netsh renders
# only 22 of the 28: its renderer skips our 6 conditioned DNS/LAN blocks on
# this box (proven present-but-unenumerable via GetById and FwpmFilterEnum0,
# 2026-11-30 run) -- the count is informational, not a judgment.
"--- WFP dynamic filters while tunnel up (28 installed; netsh renders 22, informational only) ---" | Out-File $probeOut -Append
$wfpUpDump = Join-Path $work "wfp-filters-up.xml"
netsh wfp show filters file="$wfpUpDump" | Out-Null
"rVPN WFP filters during runA: $(@(Select-String -Path $wfpUpDump -Pattern 'rVPN' -ErrorAction SilentlyContinue).Count)" | Out-File $probeOut -Append

# NRPT positive control: the client installs a "." catch-all rule pointing
# at the tunnel DNS while connected (expect exactly 1), proving the Phase E
# and cleanup checks can detect a leftover rule.
$nrptUp = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue).Count
"NRPT rules during runA: $nrptUp (expected 1)" | Out-File $probeOut -Append

# Phase A-rec: reconnect window (Thomas). Drop the tunnel MID-SESSION by
# disabling the rVPN adapter; the client must detect it (the connection
# watchdog re-checks adapter + routes every 2s, tun-rs errors too) and
# reconnect BY ITSELF with the leak blocks HELD throughout. Evidence metric:
# a pktmon capture during the window must show 0 IPv4 packets other than to
# the server IP and DHCP. Mechanism note: blocking the server with a
# firewall rule would NOT work here — the smoke server is localhost and
# loopback is not firewall-filtered — so the adapter disable exercises a
# real client-detected failure path instead.
"--- reconnect window stage (adapter drop, kill-switch assert) ---" | Out-File $probeOut -Append
$recOut = Join-Path $work "reconnect-window.txt"
"=== RECONNECT WINDOW STAGE (run: $(Get-Date -Format o)) ===" | Out-File $recOut
$recEtl = Join-Path $work "reconnect-window.etl"
$recPkt = Join-Path $work "reconnect-window-pkt.txt"

$serverHost = (Select-String -Path (Join-Path $work "client.toml") -Pattern '^server_address\s*=\s*"wss?://([^:/]+)' | Select-Object -First 1).Matches.Groups[1].Value
"server host from client.toml: $serverHost" | Out-File $recOut -Append
$serverIpRec = (Resolve-DnsName $serverHost -Type A -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress)
"server IPv4 (allowed packet class): $serverIpRec" | Out-File $recOut -Append

$activeMarker = @(Select-String -Path (Join-Path $work "runA.log") -Pattern "tunnel routes active" -ErrorAction SilentlyContinue).Count
"'tunnel routes active' markers before window: $activeMarker" | Out-File $recOut -Append

pktmon stop 2>&1 | Out-Null
# The DNS leak stage added port filters; this stage needs ALL IPv4 traffic.
pktmon filter remove 2>&1 | Out-String | Out-File $recOut -Append
# Scope the capture to the physical Wi-Fi NIC (Thomas): a leak is traffic
# egressing THIS adapter. Hyper-V/WSL internal vSwitch components are out of
# scope by construction; the DHCP-renew control below proves the capture
# sees the NIC, so an empty log can never pass silently.
# pktmon --comp takes a COMPONENT Id, NOT an ifIndex (13:42Z run: passing
# ifIndex 22 captured only metadata, DHCP control caught it). Parse
# 'pktmon comp list' for the Miniport whose name carries the Wi-Fi
# adapter's InterfaceDescription (e.g. "netwtw12.sys, Intel(R) Wi-Fi 6E
# AX210 160MHz"). Abort loudly if it cannot be mapped.
$wifiAdapter = Get-NetAdapter -Name 'Wi-Fi' -ErrorAction SilentlyContinue | Select-Object -First 1
$wifiDesc = $wifiAdapter.InterfaceDescription
$wifiIdx = $wifiAdapter.ifIndex
$wifiIp = (Get-NetIPAddress -InterfaceIndex $wifiIdx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty IPAddress)
"Wi-Fi adapter: ifIndex=$wifiIdx desc='$wifiDesc' ipv4=$wifiIp" | Out-File $recOut -Append
if (-not $wifiIp) {
    "FATAL: Wi-Fi adapter has no IPv4 address -- the packet classifier cannot tag our own traffic, so no leak count would be meaningful." | Out-File $recOut -Append
    Stop-Process -Id $p.Id -Force
    exit 1
}
$compList = (pktmon comp list 2>&1 | Out-String)
"--- pktmon comp list ---" | Out-File $recOut -Append
$compList | Out-File $recOut -Append
$wifiCompId = $null
$compCandidates = @()
foreach ($cl in ($compList -split "`r?`n")) {
    if ($cl -match '^\s*(\d+)\s' -and $cl.Contains($wifiDesc)) { $compCandidates += $Matches[1] }
}
if ($compCandidates.Count -eq 1) {
    $wifiCompId = $compCandidates[0]
} elseif ($compCandidates.Count -gt 1) {
    "FATAL: $($compCandidates.Count) pktmon components match '$wifiDesc' ($($compCandidates -join ',')) -- refusing to guess" | Out-File $recOut -Append
} else {
    # Fallback: the driver .sys name (first word of the miniport Name field)
    $wifiDrv = $wifiAdapter.DriverFileName  # e.g. 'netwtw12'
    foreach ($cl in ($compList -split "`r?`n")) {
        if ($cl -match '^\s*(\d+)\s' -and $cl -match 'Miniport' -and $cl.ToLower().Contains($wifiDrv.ToLower())) { $compCandidates += $Matches[1] }
    }
    if ($compCandidates.Count -eq 1) { $wifiCompId = $compCandidates[0] }
}
if (-not $wifiCompId) {
    "FATAL: cannot map Wi-Fi adapter to a pktmon component Id (tried desc '$wifiDesc' and driver '$($wifiAdapter.DriverFileName)'). Aborting before the window; no leak count would be meaningful." | Out-File $recOut -Append
    Stop-Process -Id $p.Id -Force
    exit 1
}
"capture scope: --comp $wifiCompId (pktmon component Id for '$wifiDesc', parsed from comp list; NOT ifIndex $wifiIdx)" | Out-File $recOut -Append
pktmon start --capture --comp $wifiCompId --pkt-size 128 --file-name $recEtl 2>&1 | Out-String | Out-File $recOut -Append

$rvpnAdapter = Get-NetAdapter -Name 'rVPN*' -ErrorAction SilentlyContinue | Select-Object -First 1
"disabling tunnel adapter: $($rvpnAdapter.Name)" | Out-File $recOut -Append
Disable-NetAdapter -Name $rvpnAdapter.Name -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2

# Capture-visibility control (Thomas): DHCP renew sends outbound UDP to
# remote port 67 from the Wi-Fi adapter — a PERMITTED class (the DHCP permit
# exists exactly for this). If dhcpN is 0 below, the capture cannot see the
# physical NIC and no leak count may be trusted. Loopback (localhost server)
# is invisible to pktmon by design, so server packets cannot be the control.
"DHCP renew control: ipconfig /renew on Wi-Fi" | Out-File $recOut -Append
(ipconfig /renew 2>&1 | Out-String) | Out-File $recOut -Append

# Blocks-held judgment: mid-window the per-attempt permits die with the
# attempt, but the SESSION blocks must still be installed (fail closed
# across the reconnect). netsh cannot enumerate our conditioned BLOCK
# filters on this box (07:55Z: present-but-unenumerable), so the DNS/LAN
# blocks are judged from runA.log instead: (a) the six installed with ids
# logged rc=0, (b) the in-client GetById watch never logged NOT-FOUND for
# them, (c) no close was requested on the DNS session's handle. Kill switch,
# server permit and IPv6 block enumerate fine, so their counts still judge
# from the dump.
$runALog = Join-Path $work "runA.log"
$wfpRec = Join-Path $work "wfp-filters-reconnect.xml"
netsh wfp show filters file="$wfpRec" | Out-Null
$ksN = @(Select-String -Path $wfpRec -Pattern 'rVPN IPv4 kill switch' -ErrorAction SilentlyContinue).Count
$srvPermN = @(Select-String -Path $wfpRec -Pattern 'rVPN server permit' -ErrorAction SilentlyContinue).Count
$v6BN = @(Select-String -Path $wfpRec -Pattern 'rVPN IPv6 block' -ErrorAction SilentlyContinue).Count
$dnsAddN = @(Select-String -Path $runALog -Pattern "WFP filter 'rVPN DNS block' installed \(id \d+\)" -ErrorAction SilentlyContinue).Count
$lanAddN = @(Select-String -Path $runALog -Pattern "WFP filter 'rVPN LAN name-resolution block' installed \(id \d+\)" -ErrorAction SilentlyContinue).Count
$watchBad = @(Select-String -Path $runALog -Pattern "wfp-watch: .*NOT-FOUND" -ErrorAction SilentlyContinue).Count
$dnsOpen = Select-String -Path $runALog -Pattern "WFP engine session 'rVPN DNS block' opened \(handle HANDLE\((0x[0-9a-fA-F]+)\)\)" -ErrorAction SilentlyContinue | Select-Object -First 1
$dnsHandle = ""
if ($dnsOpen) { $dnsHandle = $dnsOpen.Matches.Groups[1].Value }
$dnsClosed = 0
if ($dnsHandle) {
    $dnsClosed = @(Select-String -Path $runALog -Pattern "WFP engine close requested \(handle HANDLE\($dnsHandle\)\)" -ErrorAction SilentlyContinue).Count
}
"mid-window judgment (log-based): DNS blocks installed=$dnsAddN (MUST be 3), LAN blocks installed=$lanAddN (MUST be 3), watch NOT-FOUND events=$watchBad (MUST be 0), DNS handle $dnsHandle closed=$dnsClosed (MUST be 0); netsh-visible: kill switch=$ksN (MUST be 1), server permit=$srvPermN (MUST be 1), IPv6 block=$v6BN (MUST be 2)" | Out-File $recOut -Append

# Wait for the client to reconnect BY ITSELF (a new "tunnel routes active"
# marker), up to 60s. Resolve-once is what makes this possible: DNS is
# blocked off-tunnel between attempts, so the client dials the server IP
# resolved at the first connect.
$recStart = Get-Date
$reconnected = $false
while (((Get-Date) - $recStart).TotalSeconds -lt 60) {
    $now = @(Select-String -Path (Join-Path $work "runA.log") -Pattern "tunnel routes active" -ErrorAction SilentlyContinue).Count
    if ($now -gt $activeMarker) { $reconnected = $true; break }
    if ($p.HasExited) { break }
    Start-Sleep -Seconds 1
}
$recElapsed = [math]::Round(((Get-Date) - $recStart).TotalSeconds, 1)
"client reconnected by itself: $reconnected (after ${recElapsed}s) | client alive: $(-not $p.HasExited)" | Out-File $recOut -Append
# In case the old adapter is still disabled (teardown deletes it; the
# reconnect uses a fresh adapter anyway), re-enable whatever rVPN* exists.
Enable-NetAdapter -Name 'rVPN*' -Confirm:$false -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
pktmon stop 2>&1 | Out-String | Out-File $recOut -Append
pktmon etl2txt $recEtl --out $recPkt 2>&1 | Out-String | Out-File $recOut -Append

# Thomas's metric: during the reconnect window, IPv4 packets from OUR Wi-Fi
# IP toward non-LAN remote peers must be 0. Classification rules:
# - Hyper-V/WSL internal MACs (00-15-5D-xx): informational, never a
#   violation. If WinNAT ever forwards VM traffic onto the Wi-Fi, the line
#   carries the Intel MAC and lands in OTHER -- a real finding, not excluded.
# - server IP, DHCP (UDP 67/68), tunnel adapter (10.200.0.x): expected
#   classes; loopback is not capturable by pktmon.
# - Foreign-host traffic on the shared Wi-Fi (other machines' SSDP/mDNS
#   multicast) and LAN-local exchanges involving us (e.g. the RDP session
#   into this box) are informational, not leaks: a violation requires OUR
#   Wi-Fi IP as a party AND a non-LAN remote peer. LAN = RFC1918, link-local
#   169.254/16, multicast 224.0.0.0/4, broadcast.
function Test-IsLanIp([string]$ip) {
    if ($ip -match '^10\.') { return $true }
    if ($ip -match '^192\.168\.') { return $true }
    if ($ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') { return $true }
    if ($ip -match '^169\.254\.') { return $true }
    if ($ip -match '^2(2[4-9]|3[0-9])\.') { return $true }
    if ($ip -eq '255.255.255.255') { return $true }
    return $false
}
$ipv4Lines = @(Select-String -Path $recPkt -Pattern "ethertype IPv4" -ErrorAction SilentlyContinue)
$viol = @(); $dhcpN = 0; $srvN = 0; $tunN = 0; $hvN = 0; $lanN = 0
foreach ($l in $ipv4Lines) {
    $t = $l.Line
    if ($t -match '00-15-5D-') { $hvN++; continue }
    if ($serverIpRec -and $t.Contains($serverIpRec)) { $srvN++; continue }
    if ($t -match '\.(67|68)(:|\s)') { $dhcpN++; continue }
    if ($t -match '10\.200\.0\.') { $tunN++; continue }
    $ips = [regex]::Matches($t, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object { $_.Value }
    $ours = $false; $remoteNonLan = $false
    foreach ($ip in $ips) {
        if ($ip -eq $wifiIp) { $ours = $true; continue }
        if (-not (Test-IsLanIp $ip)) { $remoteNonLan = $true }
    }
    if ($ours -and $remoteNonLan) { $viol += $t } else { $lanN++ }
}
"IPv4 packets during reconnect window: server=$srvN, DHCP=$dhcpN, tunnel-adapter=$tunN, hyperv-internal=$hvN (informational), lan-or-foreign=$lanN (informational), OTHER=$($viol.Count) (MUST be 0)" | Out-File $recOut -Append
"capture-visibility control: DHCP=$dhcpN (MUST be > 0, else the capture cannot see the Wi-Fi NIC and the OTHER count proves nothing)" | Out-File $recOut -Append
if ($viol.Count -gt 0) {
    "VIOLATION lines:" | Out-File $recOut -Append
    $viol | Out-File $recOut -Append
}
} else {
"PROBES SKIPPED - tunnel never came up; any network result would have measured Wi-Fi, not the tunnel." | Out-File $probeOut -Append
}

# Phase B: crash (kill) — system should keep routes, state file must remain
Stop-Process -Id $p.Id -Force
Start-Sleep -Seconds 2
Snapshot "crash-state"

# WFP audit readout (Thomas): Security events 5446 (filter added) / 5447
# (filter deleted) for runA's DNS-side ids name the process that deleted
# them. The ids are parsed from runA.log's install lines; events are queried
# after the kill so every delete from runA's lifetime is captured, then
# auditing is turned off again.
# 13:42Z run: the silent query wrote nothing and we could not tell "no
# events" from "query failed". This version logs query errors explicitly and
# records a control count of ALL 5446/5447 events in the window (whether or
# not they match our ids) so "auditing works, nothing deleted them" is
# distinguishable from "auditing recorded nothing at all".
$auditOut = Join-Path $work "wfp-audit.txt"
"=== WFP AUDIT (run: $(Get-Date -Format o)) ===" | Out-File $auditOut
$dnsIds = @(Select-String -Path (Join-Path $work "runA.log") -Pattern "WFP filter 'rVPN (DNS block|LAN name-resolution block|DNS loopback permit)' installed \(id (\d+)\)" -ErrorAction SilentlyContinue | ForEach-Object { $_.Matches.Groups[2].Value })
"DNS-side ids from runA.log: $($dnsIds -join ', ')" | Out-File $auditOut -Append
foreach ($eid in 5446,5447) {
    $evs = @()
    try {
        $evs = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$eid} -ErrorAction Stop)
        "event $eid query OK: $($evs.Count) events total (control: auditing records events)" | Out-File $auditOut -Append
    } catch [Exception] {
        $kind = $_.Exception.GetType().FullName
        if ($_.Exception.Message -match 'No events were found') {
            "event $eid query OK: 0 events (none recorded)" | Out-File $auditOut -Append
        } else {
            "event $eid query FAILED: $kind : $($_.Exception.Message) -- audit result INCONCLUSIVE" | Out-File $auditOut -Append
        }
    }
    foreach ($ev in $evs) {
        $m = $ev.Message
        foreach ($id in $dnsIds) {
            if ($m.Contains($id)) {
                "[$($ev.TimeCreated)] event $eid filter id $id" | Out-File $auditOut -Append
                $m | Out-File $auditOut -Append
                "---" | Out-File $auditOut -Append
                break
            }
        }
    }
}
auditpol /set /subcategory:"Filtering Platform Policy Change" /success:disable /failure:disable | Out-Null

# Phase C: restart — client must restore stale state first, then reconnect
$p2 = Start-Process -FilePath $rvpn -ArgumentList "-c","client.toml","-vv" -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work "runB.log") -RedirectStandardError (Join-Path $work "runB.err") -PassThru
Start-Sleep -Seconds 15
Snapshot "runB-state"

# Phase D: crash again
Stop-Process -Id $p2.Id -Force
Start-Sleep -Seconds 2

# Phase E: forced route-verify timeout — the timeout path must tear down
# everything (adapter, routes, DNS, state file). The dev override forces
# the post-install leak check to time out on the first poll round, while
# the lookup readiness window is still in effect.
$env:RVPN_ROUTE_VERIFY_TIMEOUT_MS = "1"
$p4 = Start-Process -FilePath $rvpn -ArgumentList "-c","client.toml","-vv" -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work "runC.log") -RedirectStandardError (Join-Path $work "runC.err") -PassThru
# The child inherits the environment at creation; clear the override here
# so later stages are unaffected.
Remove-Item Env:RVPN_ROUTE_VERIFY_TIMEOUT_MS
$runCstarted = Get-Date
$marker = $false
while (((Get-Date) - $runCstarted).TotalSeconds -lt 60) {
    if (Select-String -Path (Join-Path $work "runC.log"),(Join-Path $work "runC.err") -Pattern "route setup failed","rolling back" -Quiet -ErrorAction SilentlyContinue) {
        $marker = $true
        break
    }
    Start-Sleep -Milliseconds 500
}
$runCelapsed = [math]::Round(((Get-Date) - $runCstarted).TotalSeconds, 2)
# Kill right after the first rollback: the client retries (backoff ~1s),
# so attempt 2 may briefly have a fresh adapter; killing the process
# destroys it (wintun adapters die with the process).
Start-Sleep -Seconds 2
Stop-Process -Id $p4.Id -Force
Wait-Process -Id $p4.Id -Timeout 15 -ErrorAction SilentlyContinue
Snapshot "timeout-state"
# Attempt 2's adapter or in-flight state file may still have been around
# at dump time; if so, wait 2s and re-dump once before concluding.
$leftoverAdapter = Get-NetAdapter | Where-Object { $_.Name -like 'rVPN*' }
if ($leftoverAdapter -or (Test-Path "C:\ProgramData\rvpn\route_state.json")) {
    Start-Sleep -Seconds 2
    Snapshot "timeout-state"
    $leftoverAdapter = Get-NetAdapter | Where-Object { $_.Name -like 'rVPN*' }
}
# Notes go last: Snapshot overwrites timeout-state.txt on each re-dump.
"=== FORCED TIMEOUT STAGE (runC) ===" | Out-File (Join-Path $work "timeout-state.txt") -Append
"rollback marker ('route setup failed'/'rolling back') seen: $marker after ${runCelapsed}s" | Out-File (Join-Path $work "timeout-state.txt") -Append
"client exited: $($p4.HasExited)" | Out-File (Join-Path $work "timeout-state.txt") -Append
"leftover rVPN adapter after final dump: $([bool]$leftoverAdapter)" | Out-File (Join-Path $work "timeout-state.txt") -Append
# WFP teardown check: the client's block filters ('rVPN IPv6 block',
# 'rVPN IPv6 loopback permit', 'rVPN DNS block', 'rVPN DNS tunnel permit',
# 'rVPN DNS loopback permit') are dynamic and must die with the process.
# netsh wfp show filters dumps the live filter database, dynamic filters
# included (see the runA positive control in runA-probes.txt).
$wfpDump = Join-Path $work "wfp-filters-timeout.xml"
netsh wfp show filters file="$wfpDump" | Out-Null
$wfpCount = @(Select-String -Path $wfpDump -Pattern "rVPN" -ErrorAction SilentlyContinue).Count
"rVPN WFP filters present after teardown: $wfpCount (expected 0)" | Out-File (Join-Path $work "timeout-state.txt") -Append
# NRPT teardown check: the "." catch-all rule installed while connected
# (see runA-probes.txt) is persistent, so teardown must actively remove it
# — RouteGuard drop on rollback does that (the forced-timeout path rolls
# back every attempt). If attempt 2 left in-flight state behind, the
# cleanup restore below removes it; the cleanup check is authoritative.
$nrptAfter = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue).Count
"NRPT rules present after teardown: $nrptAfter (expected 0)" | Out-File (Join-Path $work "timeout-state.txt") -Append

# Phase F: cleanup — restore at startup deletes leftovers. Only exercise it
# when a leftover state file actually exists; otherwise the kill below would
# land AFTER a fast connect re-applies state and create the very leftovers
# the check flags (observed with the localhost server: apply at ~2.8s < 4s).
$stateFile = "C:\ProgramData\rvpn\route_state.json"
if (Test-Path $stateFile) {
    $p3 = Start-Process -FilePath $rvpn -ArgumentList "-c","client.toml" -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work "cleanup.log") -RedirectStandardError (Join-Path $work "cleanup.err") -PassThru
    # Restore runs before the first connect and deletes the state file; kill
    # as soon as it is gone, well before a fresh connect can re-apply state.
    $deadline = (Get-Date).AddSeconds(10)
    while ((Test-Path $stateFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 250 }
    Stop-Process -Id $p3.Id -Force
    Start-Sleep -Seconds 2
} else {
    "Phase F: no leftover state file (teardown was clean); startup restore not exercised this run" | Out-File (Join-Path $work "cleanup-state.txt")
}
Snapshot "cleanup-state"
# NRPT crash-recovery check (authoritative): the Phase B/D/E kills can
# leave the persistent "." rule behind; the startup restore driven by the
# leftover route_state.json must have removed it. (When no leftover existed
# this run, Phase C's restart restore is the evidence instead.)
$nrptFinal = @(Get-DnsClientNrptPolicy -ErrorAction SilentlyContinue).Count
"NRPT rules present after cleanup restore: $nrptFinal (expected 0)" | Out-File (Join-Path $work "cleanup-state.txt") -Append

"DONE" | Out-File (Join-Path $work "smoke-done.txt")
