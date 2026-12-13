param(
    [string]$ReportPath = (Join-Path ([IO.Path]::GetTempPath()) "windows-port-monitor-$PID.html"),
    [switch]$NoOpen
)

$ErrorActionPreference = 'Stop'

function Encode([object]$Value) {
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-AddressScope([string]$Address) {
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return 'Unavailable' }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'This PC only' }
    if ($ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any)) {
        return 'All interfaces for this IP version'
    }
    return 'Specific interface'
}

function Format-Endpoint([string]$Address, [int]$Port) {
    if ($Address.Contains(':')) { return '[{0}]:{1}' -f $Address, $Port }
    return '{0}:{1}' -f $Address, $Port
}


function Read-NetstatEndpoints {
    $lines = @(& netstat.exe -ano)
    if ($LASTEXITCODE -ne 0) { throw 'netstat did not complete.' }
    foreach ($line in $lines) {
        $parts = $line.Trim() -split '\s+'
        if ($parts[0] -notin 'TCP', 'UDP' -or $parts.Count -lt 4) { continue }
        $local = $parts[1] -match '^(?:\[(?<address>[^\]]+)\]|(?<address>[^:]+)):(?<port>\d+)$'
        if (-not $local) { continue }
        $localAddress = $Matches.address
        $localPort = [int]$Matches.port
        $ownerId = [int]$parts[-1]
        if ($parts[0] -eq 'TCP' -and $parts.Count -ge 5) {
            $remoteAddress = ''
            $remotePort = 0
            if ($parts[2] -match '^(?:\[(?<address>[^\]]+)\]|(?<address>[^:]+)):(?<port>\d+)$') {
                $remoteAddress = $Matches.address
                $remotePort = [int]$Matches.port
            }
            $state = switch ($parts[3]) {
                'LISTENING' { 'Listen' }
                'ESTABLISHED' { 'Established' }
                default { $parts[3] }
            }
            [pscustomobject]@{ Protocol = 'TCP'; LocalAddress = $localAddress; LocalPort = $localPort
                RemoteAddress = $remoteAddress; RemotePort = $remotePort; State = $state; OwningProcess = $ownerId }
        } elseif ($parts[0] -eq 'UDP') {
            [pscustomobject]@{ Protocol = 'UDP'; LocalAddress = $localAddress; LocalPort = $localPort; OwningProcess = $ownerId }
        }
    }
}

$lookup = @{}
Get-Process | ForEach-Object { $lookup[$_.Id] = @{ Name = $_.ProcessName; Path = $_.Path } }

$issues = [Collections.Generic.List[string]]::new()
$tcp = @()
$udp = @()
$tcpUnavailable = $false
$udpUnavailable = $false
try { $tcp = @(Get-NetTCPConnection) }
catch { $tcpUnavailable = $true }
try { $udp = @(Get-NetUDPEndpoint) }
catch { $udpUnavailable = $true }
if ($tcpUnavailable -or $udpUnavailable) {
    try {
        $fallback = @(Read-NetstatEndpoints)
        if ($tcpUnavailable) { $tcp = @($fallback | Where-Object Protocol -eq 'TCP') }
        if ($udpUnavailable) { $udp = @($fallback | Where-Object Protocol -eq 'UDP') }
        $issues.Add('Windows restricted the primary endpoint tables. This snapshot includes results from netstat.')
    } catch {
        if ($tcpUnavailable) { $issues.Add('Windows did not return the TCP connection table.') }
        if ($udpUnavailable) { $issues.Add('Windows did not return the UDP endpoint table.') }
    }
}

$firewall = @()
try {
    $policies = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    $profiles = @(Get-NetConnectionProfile | Select-Object -ExpandProperty NetworkCategory -Unique)
    $firewall = @(foreach ($profile in $profiles) {
        $name = if ($profile -eq 'DomainAuthenticated') { 'Domain' } else { [string]$profile }
        foreach ($entry in $policies | Where-Object Name -eq $name) {
            '{0} profile · enabled: {1} · default inbound: {2}' -f $name, $entry.Enabled, $entry.DefaultInboundAction
        }
    })
} catch {
    $issues.Add('Windows Firewall profile settings were unavailable.')
}

$entries = @(
    foreach ($item in $tcp) {
        $kind = switch ([string]$item.State) {
            'Listen' { 'Listening' }
            'Established' { 'Connected' }
            default { 'Other TCP' }
        }
        $localScope = Get-AddressScope $item.LocalAddress
        $reason = switch ($kind) {
            'Listening' {
                if ($localScope -eq 'This PC only') { 'Loopback binding. Other devices cannot connect directly to this address.' }
                else { 'Network binding. Check inbound firewall rules for this app and port.' }
            }
            'Connected' { 'Live TCP session. The port does not establish encryption or trust.' }
            default { 'TCP state: {0}' -f $item.State }
        }
        $peer = if ($kind -ne 'Listening' -and $item.RemotePort -gt 0) {
            Format-Endpoint $item.RemoteAddress $item.RemotePort
        } else { '—' }
        [pscustomobject]@{
            Type = $kind
            Protocol = 'TCP'
            OwnerId = $item.OwningProcess
            Local = Format-Endpoint $item.LocalAddress $item.LocalPort
            Peer = $peer
            Scope = $localScope
            Note = $reason
        }
    }
    foreach ($item in $udp) {
        $scope = Get-AddressScope $item.LocalAddress
        $reason = if ($scope -eq 'This PC only') {
            'Loopback binding. The Windows endpoint table does not show UDP destinations.'
        } else {
            'Network binding. Check inbound firewall rules. UDP destinations are unavailable in this snapshot.'
        }
        [pscustomobject]@{
            Type = 'UDP endpoint'
            Protocol = 'UDP'
            OwnerId = $item.OwningProcess
            Local = Format-Endpoint $item.LocalAddress $item.LocalPort
            Peer = 'Unavailable'
            Scope = $scope
            Note = $reason
        }
    }
)

$defenderAlerts = @{}
$defenderSummary = 'Active threat records unavailable.'
try {
    $threats = @(Get-MpThreat | Where-Object IsActive -eq $true)
    $defenderSummary = '{0} active threat records. Only exact executable paths can be matched to an app.' -f $threats.Count
    foreach ($threat in $threats) {
        foreach ($resource in $threat.Resources) {
            if ($resource -match '^(?:file|process):_(?<path>[a-z]:\\.+)$') {
                $defenderAlerts[$Matches.path] = $threat.ThreatName
            }
        }
    }
} catch {
    $issues.Add('Microsoft Defender threat records could not be read.')
}

function Get-FileSignatureStatus([string]$Path) {
    if ($Path -notmatch '^[a-z]:\\') { return 'Unavailable' }
    try {
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return 'Unavailable' }
        return [string](Get-AuthenticodeSignature -LiteralPath $Path).Status
    } catch {
        return 'Unavailable'
    }
}

function Get-SecurityFinding($Entry, [string]$Path, [string]$SignatureStatus) {
    if ($Path -and $defenderAlerts.ContainsKey($Path)) {
        return [pscustomobject]@{ Label = 'Defender alert'; Detail = 'Active Defender record for this executable: ' + $defenderAlerts[$Path] }
    }
    switch ($SignatureStatus) {
        'HashMismatch' { return [pscustomobject]@{ Label = 'Review'; Detail = 'The executable does not match its signature.' } }
        'NotTrusted' { return [pscustomobject]@{ Label = 'Review'; Detail = 'Windows does not trust the executable signature.' } }
    }
    if ($Entry.Type -in 'Listening','UDP endpoint' -and $Entry.Scope -in 'All interfaces for this IP version','Specific interface') {
        return [pscustomobject]@{ Label = 'Review'; Detail = "Network binding; check the inbound rules. Signature: $SignatureStatus." }
    }
    if ($SignatureStatus -eq 'Valid') {
        return [pscustomobject]@{ Label = 'Signed'; Detail = 'Windows validated the executable signature. This does not certify its activity.' }
    }
    if ($SignatureStatus -eq 'NotSigned') {
        return [pscustomobject]@{ Label = 'Unverified'; Detail = 'This executable is unsigned.' }
    }
    return [pscustomobject]@{ Label = 'Unverified'; Detail = 'A valid signature could not be confirmed.' }
}

$signatureCache = @{}

$rows = @(
    foreach ($entry in $entries | Sort-Object Type, Local, OwnerId) {
        $process = $lookup[[int]$entry.OwnerId]
        $app = if ($process) { $process.Name } else { 'Unavailable' }
        $owner = '{0} · PID {1}' -f $app, $entry.OwnerId
        $path = if ($process) { $process.Path } else { '' }
        $signatureStatus = 'Unavailable'
        if ($path) {
            if (-not $signatureCache.ContainsKey($path)) { $signatureCache[$path] = Get-FileSignatureStatus $path }
            $signatureStatus = $signatureCache[$path]
        }
        $finding = Get-SecurityFinding $entry $path $signatureStatus
        $badgeClass = $finding.Label -replace ' ', '-'
        '<tr data-kind="{0}" data-security="{6}"><td>{0}</td><td>{1}</td><td><span class="badge {7}">{6}</span><small>{8}</small></td><td><code>{2}</code></td><td><code>{3}</code></td><td>{4}</td><td>{5}</td></tr>' -f (Encode $entry.Type), (Encode $owner), (Encode $entry.Local), (Encode $entry.Peer), (Encode $entry.Scope), (Encode $entry.Note), (Encode $finding.Label), (Encode $badgeClass), (Encode $finding.Detail)
    }
) -join [Environment]::NewLine

$firewallText = if ($firewall.Count) { $firewall -join ' | ' } else { 'Active firewall profile details unavailable.' }
$banner = if ($issues.Count) { '<p role="status" class="notice">{0}</p>' -f (Encode ($issues -join ' ')) } else { '' }
$listeners = @($entries | Where-Object Type -eq 'Listening').Count
$connected = @($entries | Where-Object Type -eq 'Connected').Count
$udpCount = @($entries | Where-Object Type -eq 'UDP endpoint').Count

$template = @'
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Windows Port Monitor</title>
<style>
:root{color-scheme:dark;--bg:#10151d;--panel:#161f2b;--line:#324057;--ink:#eef4fb;--muted:#b7c5d8;--accent:#8dd9cb}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}main{max-width:1360px;margin:auto;padding:clamp(18px,4vw,52px)}
h1{font-size:clamp(30px,5vw,52px);letter-spacing:-.04em;line-height:1;margin:0 0 12px}p{margin:0 0 14px;color:var(--muted)}
.summary{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:24px 0 16px}.summary div{background:var(--panel);border:1px solid var(--line);padding:12px}.summary strong{display:block;color:var(--accent);font-size:26px}
.controls{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0 10px}.controls label{display:grid;gap:4px}.controls label:first-child{flex:1;min-width:210px}input,select{font:inherit;padding:8px;color:var(--ink);background:var(--panel);border:1px solid var(--line)}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:2px}.table{overflow:auto;border:1px solid var(--line)}table{width:100%;min-width:740px;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:11px;border-bottom:1px solid var(--line)}th{background:var(--panel)}td:nth-child(4),td:nth-child(5){overflow-wrap:anywhere}code{color:var(--accent)}.badge{display:inline-block;padding:2px 7px;border:1px solid currentColor;border-radius:4px;white-space:nowrap}.badge.Defender-alert{color:#ffadad}.badge.Review{color:#f8cf8a}.badge.Signed{color:#8dd9cb}.badge.Unverified{color:var(--muted)}td small{display:block;margin-top:4px;color:var(--muted)}.notice{padding:10px;border-left:3px solid #e8af62}.empty{padding:10px;margin:0}
</style>
</head>
<body>
<main>
<h1>Windows Port Monitor</h1>
<p>Connection snapshot from {{WHEN}}. Run the launcher again to refresh.</p>
{{NOTICE}}
<div class="summary">
<div><strong>{{LISTEN}}</strong>TCP listeners</div>
<div><strong>{{CONNECTED}}</strong>Connected TCP</div>
<div><strong>{{UDP}}</strong>UDP endpoints</div>
</div>
<p><strong>Windows Firewall</strong> · {{FIREWALL}}</p>
<p><strong>Microsoft Defender</strong> · {{DEFENDER}}</p>
<p><strong>Security flags</strong> mark a Defender detection, exposure to review, or executable signature status. A connection snapshot cannot establish whether anyone is intercepting traffic.</p>
<p>Firewall defaults are context only. Individual allow and block rules, routers, and network policies can affect reachability.</p>
<div class="controls">
<label>Search apps, addresses, or ports<input id="query" type="search" autocomplete="off"></label>
<label>Show<select id="kind"><option value="">All endpoints</option><option>Listening</option><option>Connected</option><option>UDP endpoint</option><option>Other TCP</option></select></label>
<label>Security<select id="security"><option value="">All flags</option><option>Defender alert</option><option>Review</option><option>Signed</option><option>Unverified</option></select></label>
</div>
<p id="count" role="status"></p>
<div class="table">
<table>
<thead><tr><th scope="col">Type</th><th scope="col">App</th><th scope="col">Security</th><th scope="col">Local</th><th scope="col">Remote</th><th scope="col">Local binding</th><th scope="col">What it means</th></tr></thead>
<tbody>{{ROWS}}</tbody>
</table>
<p id="empty" class="empty" hidden>No endpoints match this view.</p>
</div>
</main>
<script>
const rows = Array.from(document.querySelectorAll('tbody tr'));
const query = document.getElementById('query');
const kind = document.getElementById('kind');
const security = document.getElementById('security');
const count = document.getElementById('count');
const empty = document.getElementById('empty');
function filter() {
  const term = query.value.trim().toLowerCase();
  let visible = 0;
  for (const row of rows) {
    row.hidden = Boolean((kind.value && row.dataset.kind !== kind.value) || (security.value && row.dataset.security !== security.value) || !row.textContent.toLowerCase().includes(term));
    if (!row.hidden) visible += 1;
  }
  count.textContent = visible + ' of ' + rows.length + ' endpoints';
  empty.hidden = visible !== 0;
}
query.addEventListener('input', filter);
kind.addEventListener('change', filter);
security.addEventListener('change', filter);
filter();
</script>
</body>
</html>
'@

$resolved = [IO.Path]::GetFullPath($ReportPath)
$escapedTime = Encode (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
$html = $template.Replace('{{WHEN}}', $escapedTime).Replace('{{NOTICE}}', $banner).
    Replace('{{LISTEN}}', [string]$listeners).Replace('{{CONNECTED}}', [string]$connected).
    Replace('{{UDP}}', [string]$udpCount).Replace('{{FIREWALL}}', (Encode $firewallText)).
    Replace('{{DEFENDER}}', (Encode $defenderSummary)).Replace('{{ROWS}}', $rows)
[IO.File]::WriteAllText($resolved, $html, [Text.UTF8Encoding]::new($false))
if (-not $NoOpen) {
    Write-Host ('Report saved to: {0}' -f $resolved)
    Invoke-Item -LiteralPath $resolved
}
