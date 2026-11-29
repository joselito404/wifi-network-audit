<#
.SYNOPSIS
    Read-only Wi-Fi and network diagnostic audit script for Windows (v2.0.0).

.DESCRIPTION
    Collects strictly sequential baseline metrics (active egress routing,
    Wi-Fi link & background traffic delta, active WlanScan RF survey with
    5 GHz 80 MHz OBSS and 6 GHz support, adapter hardware/power/offloads/USB
    IOCTL audit, NDIS third-party filters, VPN/QoS services, 24h vs 14d WLAN
    and System driver reset events, idle ICMP latency with jitter and TCP
    fallback, MTU DF probe, and uncached random-subdomain DNS benchmark),
    followed by duration-bounded sequential Download/Upload bufferbloat tests
    with parallel ICMP probing ONLY during active load.

    Strictly read-only: makes no changes to Windows settings, registry,
    drivers, or network adapters. Does not require Administrator privileges.

.LICENSE
    MIT License
#>

[CmdletBinding()]
param(
    [ValidateSet('Markdown', 'Json')]
    [string]$Format = 'Markdown',

    [bool]$Anonymize = $true,

    [switch]$SkipLoadTest,

    [ValidateRange(1, 200)]
    [int]$PingCount = 20,

    [string]$OutFile = '',

    [switch]$Quiet,

    [switch]$NoActiveScan,

    [switch]$FullScan,

    [ValidateRange(4, 30)]
    [int]$LoadDurationSec = 8,

    [string]$DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=100000000',

    [string]$UploadUrl = 'https://speed.cloudflare.com/__up'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SchemaVersion = '2.0.0'
$script:ScriptVersion = '2.0.0'
$script:InvCulture = [System.Globalization.CultureInfo]::InvariantCulture

function Write-AuditProgress {
    param([string]$Message)
    if (-not $Quiet) {
        try { [Console]::Error.WriteLine("[wifi-audit] $Message") } catch { }
    }
}

function Format-InvariantNumber {
    param($Value)
    if ($null -eq $Value) { return 'N/A' }
    if ($Value -is [double] -or $Value -is [float] -or $Value -is [decimal]) {
        return ([double]$Value).ToString('0.##', $script:InvCulture)
    }
    return [string]$Value
}

function Format-SignedDelta {
    param(
        $Value,
        [string]$Unit = ' ms'
    )
    if ($null -eq $Value) { return 'N/A' }
    $num = [double]$Value
    $formatted = $num.ToString('0.##', $script:InvCulture)
    if ($num -ge 0) {
        return "+$formatted$Unit"
    }
    return "$formatted$Unit"
}

function Parse-InvariantDouble {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $clean = $Text.Trim() -replace ',', '.'
    [double]$val = 0
    if ([double]::TryParse($clean, [System.Globalization.NumberStyles]::Float, $script:InvCulture, [ref]$val)) {
        return $val
    }
    return $null
}

# ============================================================================
# Compact JSON Formatter (avoids PS 5.1 excessive indentation bloat)
# ============================================================================

$script:JsonFormatterCode = @'
using System;
using System.Text;

public static class WifiAuditJsonFormatter
{
    public static string Format(string compactJson, int indentSpaces)
    {
        if (string.IsNullOrEmpty(compactJson)) return compactJson;
        var sb = new StringBuilder(compactJson.Length + 2048);
        int indent = 0;
        bool inString = false;
        bool escaped = false;
        int len = compactJson.Length;

        for (int i = 0; i < len; i++)
        {
            char c = compactJson[i];
            if (inString)
            {
                sb.Append(c);
                if (escaped)
                {
                    escaped = false;
                }
                else if (c == '\\')
                {
                    escaped = true;
                }
                else if (c == '"')
                {
                    inString = false;
                }
                continue;
            }

            if (c == '"')
            {
                inString = true;
                sb.Append(c);
            }
            else if (c == '{' || c == '[')
            {
                char closeChar = (c == '{') ? '}' : ']';
                int j = i + 1;
                while (j < len && char.IsWhiteSpace(compactJson[j])) j++;
                if (j < len && compactJson[j] == closeChar)
                {
                    sb.Append(c);
                    sb.Append(closeChar);
                    i = j;
                }
                else
                {
                    sb.Append(c);
                    indent++;
                    sb.Append('\n');
                    sb.Append(' ', indent * indentSpaces);
                }
            }
            else if (c == '}' || c == ']')
            {
                if (indent > 0) indent--;
                sb.Append('\n');
                sb.Append(' ', indent * indentSpaces);
                sb.Append(c);
            }
            else if (c == ',')
            {
                sb.Append(c);
                sb.Append('\n');
                sb.Append(' ', indent * indentSpaces);
            }
            else if (c == ':')
            {
                sb.Append(": ");
            }
            else if (!char.IsWhiteSpace(c))
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }
}
'@

function Format-CompactJson {
    param(
        $InputObject,
        [int]$Depth = 10
    )
    $compressed = $InputObject | ConvertTo-Json -Depth $Depth -Compress
    try {
        if (-not ([System.Management.Automation.PSTypeName]'WifiAuditJsonFormatter').Type) {
            Add-Type -TypeDefinition $script:JsonFormatterCode -Language CSharp -ErrorAction Stop
        }
        return [WifiAuditJsonFormatter]::Format($compressed, 2)
    } catch {
        return $compressed
    }
}

# ============================================================================
# Anonymization Helpers (Safe against short-SSID corruption)
# ============================================================================

$script:MacMap = @{}
$script:MacCounter = 0
$script:PublicIpMap = @{}
$script:PublicIpCounter = 0
$script:NeighborSsidMap = @{}
$script:NeighborSsidCounter = 0
$script:OwnSsidRaw = $null

$script:PreservedPublicIps = @(
    '1.1.1.1', '1.0.0.1',
    '8.8.8.8', '8.8.4.4',
    '9.9.9.9', '149.112.112.112',
    '208.67.222.222', '208.67.220.220'
)

function Test-IsPrivateOrPreservedIp {
    param([string]$IpString)

    if ([string]::IsNullOrWhiteSpace($IpString)) { return $true }
    if ($script:PreservedPublicIps -contains $IpString) { return $true }

    [System.Net.IPAddress]$ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($IpString, [ref]$ipObj)) {
        return $true
    }

    if ($ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $ipObj.GetAddressBytes()
        if ($bytes[0] -eq 10) { return $true }
        if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) { return $true }
        if ($bytes[0] -eq 192 -and $bytes[1] -eq 168) { return $true }
        if ($bytes[0] -eq 127) { return $true }
        if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) { return $true }
        if ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127) { return $true }
        if ($bytes[0] -eq 0) { return $true }
        return $false
    }

    if ($ipObj.IsIPv6LinkLocal -or $ipObj.IsIPv6SiteLocal -or [System.Net.IPAddress]::IsLoopback($ipObj)) {
        return $true
    }
    $v6Bytes = $ipObj.GetAddressBytes()
    if (($v6Bytes[0] -band 0xFE) -eq 0xFC) { return $true }

    return $false
}

function Protect-MacAddress {
    param([string]$Mac)
    if (-not $Anonymize -or [string]::IsNullOrWhiteSpace($Mac)) { return $Mac }
    $norm = $Mac.Trim().ToLowerInvariant() -replace '-', ':'
    if ($norm -like 'xx:xx:xx:*') { return $norm }
    if (-not $script:MacMap.ContainsKey($norm)) {
        $script:MacCounter++
        $suffix = '{0:x2}' -f ($script:MacCounter % 256)
        $script:MacMap[$norm] = "xx:xx:xx:xx:xx:$suffix"
    }
    return $script:MacMap[$norm]
}

function Protect-IpAddress {
    param([string]$Ip)
    if (-not $Anonymize -or [string]::IsNullOrWhiteSpace($Ip)) { return $Ip }
    $trimmed = $Ip.Trim()
    if ($trimmed.StartsWith('[PUBLIC_IP_', [System.StringComparison]::Ordinal)) { return $trimmed }
    if (Test-IsPrivateOrPreservedIp -IpString $trimmed) { return $trimmed }
    if (-not $script:PublicIpMap.ContainsKey($trimmed)) {
        $script:PublicIpCounter++
        $script:PublicIpMap[$trimmed] = ('[PUBLIC_IP_{0:d2}]' -f $script:PublicIpCounter)
    }
    return $script:PublicIpMap[$trimmed]
}

function Protect-Ssid {
    param(
        [string]$Ssid,
        [switch]$IsOwn
    )
    if (-not $Anonymize -or [string]::IsNullOrWhiteSpace($Ssid)) { return $Ssid }
    if ($IsOwn) {
        $script:OwnSsidRaw = $Ssid
        return '[REDACTED_SSID]'
    }
    if ($Ssid -eq '<hidden>' -or $Ssid -eq '[REDACTED_SSID]' -or $Ssid -eq 'Own_WiFi' -or $Ssid -match '^Neighbor_\d+$') {
        return $Ssid
    }
    if (-not $script:NeighborSsidMap.ContainsKey($Ssid)) {
        $script:NeighborSsidCounter++
        $script:NeighborSsidMap[$Ssid] = ('Neighbor_{0}' -f $script:NeighborSsidCounter)
    }
    return $script:NeighborSsidMap[$Ssid]
}

function Protect-FreeText {
    param([string]$Text)
    if (-not $Anonymize -or [string]::IsNullOrWhiteSpace($Text)) { return $Text }

    # 1. Mask explicit WLAN event profile/network/SSID fields first (covers any SSID length safely)
    $result = [regex]::Replace(
        $Text,
        '(?i)((?:Nombre de perfil|Nombre de red|SSID de red|Network SSID|Profile Name|Network Name|Nom du profil|Profilname|Nome profilo|Profielnaam|Nazwa profilu|SSID)\s*:\s*)([^\r\n,;)\]]+)',
        '$1[REDACTED_SSID]'
    )

    # 2. Mask MAC addresses
    $result = [regex]::Replace($result, '(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b', {
        param($m)
        Protect-MacAddress -Mac $m.Value
    })

    # 3. Mask public IPv4 addresses
    $result = [regex]::Replace($result, '\b(?:\d{1,3}\.){3}\d{1,3}\b', {
        param($m)
        Protect-IpAddress -Ip $m.Value
    })

    # 4. Mask own SSID in free text ONLY if length >= 4 and with strict token boundaries
    if (-not [string]::IsNullOrWhiteSpace($script:OwnSsidRaw) -and $script:OwnSsidRaw.Length -ge 4) {
        $pattern = '(?<![A-Za-z0-9_])' + [regex]::Escape($script:OwnSsidRaw) + '(?![A-Za-z0-9_])'
        $result = [regex]::Replace($result, $pattern, '[REDACTED_SSID]', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    # 5. Mask known neighbor SSIDs ONLY if length >= 4 and with strict token boundaries (longest first)
    $neighborKeys = @($script:NeighborSsidMap.Keys | Where-Object { $_ -and $_.Length -ge 4 } | Sort-Object -Property Length -Descending)
    foreach ($key in $neighborKeys) {
        $pattern = '(?<![A-Za-z0-9_])' + [regex]::Escape($key) + '(?![A-Za-z0-9_])'
        $result = [regex]::Replace($result, $pattern, $script:NeighborSsidMap[$key], [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    return $result
}

# ============================================================================
# Statistics, Math & Wi-Fi Normalization Helpers
# ============================================================================

function Get-Percentile {
    param(
        [double[]]$Values,
        [double]$Percentile = 95
    )
    if (-not $Values -or @($Values).Count -eq 0) { return $null }
    $sorted = @($Values | Sort-Object)
    if ($sorted.Count -eq 1) { return [math]::Round($sorted[0], 2) }
    $rank = ($Percentile / 100.0) * ($sorted.Count - 1)
    $low = [int][math]::Floor($rank)
    $high = [int][math]::Ceiling($rank)
    if ($low -eq $high) {
        return [math]::Round($sorted[$low], 2)
    }
    $weight = $rank - $low
    $val = $sorted[$low] + ($sorted[$high] - $sorted[$low]) * $weight
    return [math]::Round($val, 2)
}

function Get-JitterMs {
    param([double[]]$RttSamples)
    if (-not $RttSamples -or @($RttSamples).Count -lt 2) { return $null }
    $arr = @($RttSamples)
    [double]$diffSum = 0.0
    for ($i = 1; $i -lt $arr.Count; $i++) {
        $diffSum += [math]::Abs($arr[$i] - $arr[$i - 1])
    }
    return [math]::Round(($diffSum / [double]($arr.Count - 1)), 2)
}

function ConvertTo-LatencyStats {
    param(
        [double[]]$RttSamples,
        [int]$SentCount
    )
    $arr = if ($RttSamples) { @($RttSamples) } else { @() }
    $received = $arr.Count

    # Invariant: when sent == 0, loss_pct MUST be null (never 100)
    $lossPct = if ($SentCount -gt 0) {
        [math]::Round((($SentCount - $received) / [double]$SentCount) * 100.0, 2)
    } else {
        $null
    }

    if ($received -eq 0) {
        return [ordered]@{
            sent      = $SentCount
            received  = 0
            loss_pct  = $lossPct
            min_ms    = $null
            avg_ms    = $null
            p95_ms    = $null
            max_ms    = $null
            jitter_ms = $null
        }
    }

    $measure = $arr | Measure-Object -Minimum -Maximum -Average
    $jitterMs = $null
    if ($received -ge 2) {
        [double]$diffSum = 0.0
        for ($ji = 1; $ji -lt $received; $ji++) {
            $diffSum += [math]::Abs($arr[$ji] - $arr[$ji - 1])
        }
        $jitterMs = [math]::Round(($diffSum / [double]($received - 1)), 2)
    }
    return [ordered]@{
        sent      = $SentCount
        received  = $received
        loss_pct  = $lossPct
        min_ms    = [math]::Round($measure.Minimum, 2)
        avg_ms    = [math]::Round($measure.Average, 2)
        p95_ms    = Get-Percentile -Values $arr -Percentile 95
        max_ms    = [math]::Round($measure.Maximum, 2)
        jitter_ms = $jitterMs
    }
}

function Get-BandFromChannel {
    param(
        [int]$Channel,
        [string]$RawBand = ''
    )
    if ($RawBand -match '6\s*GHz') { return '6 GHz' }
    if ($RawBand -match '5\s*GHz') { return '5 GHz' }
    if ($RawBand -match '2[.,]4\s*GHz') { return '2.4 GHz' }
    if ($Channel -gt 177 -and $Channel -le 233) { return '6 GHz' }
    if ($Channel -ge 1 -and $Channel -le 14) { return '2.4 GHz' }
    if ($Channel -ge 32 -and $Channel -le 177) { return '5 GHz' }
    return 'unknown'
}

function Test-IsDfsChannel {
    param(
        [int]$Channel,
        [string]$Band = ''
    )
    # Invariant: 6 GHz channels MUST NOT be marked as DFS
    if ($Band -eq '6 GHz' -or $Band -eq '2.4 GHz') { return $false }
    return ($Channel -ge 52 -and $Channel -le 144)
}

function Get-5GHz80MHzBlock {
    param([int]$Channel)
    if ($Channel -ge 36 -and $Channel -le 48) { return '36-48' }
    if ($Channel -ge 52 -and $Channel -le 64) { return '52-64' }
    if ($Channel -ge 100 -and $Channel -le 112) { return '100-112' }
    if ($Channel -ge 116 -and $Channel -le 128) { return '116-128' }
    if ($Channel -ge 132 -and $Channel -le 144) { return '132-144' }
    if ($Channel -ge 149 -and $Channel -le 165) { return '149-165' }
    return $null
}

function Convert-SignalPercentToRssi {
    param($SignalPercent)
    if ($null -eq $SignalPercent) { return $null }
    $pct = [math]::Min(100, [math]::Max(0, [int]$SignalPercent))
    return [int][math]::Round(($pct / 2.0) - 100.0)
}

function Resolve-NormalizedWifiState {
    param(
        [string]$RawState,
        [string]$Bssid = '',
        [string]$Ssid = '',
        [string]$AdapterStatus = ''
    )
    if (-not [string]::IsNullOrWhiteSpace($RawState)) {
        $st = $RawState.Trim().ToLowerInvariant()
        # Check disconnected forms BEFORE connected forms (multi-locale EN/ES/FR/DE/IT/NL/PL)
        if ($st -match '^(disconnected|desconectad[oa]|d.{1,2}connect.{1,2}|getrennt|nicht\s+verbunden|disconness[oa]|niet\s+verbonden|verbroken|roz.{1,2}.{1,2}czon[yaeo]|media\s+disconnected|down|not\s+present|disabled)') {
            return 'disconnected'
        }
        if ($st -match '^(connected|conectad[oa]|connect.{1,2}|verbunden|conness[oa]|verbonden|po.{1,2}.{1,2}czon[yaeo]|up|associated)') {
            return 'connected'
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($Bssid) -or -not [string]::IsNullOrWhiteSpace($Ssid)) {
        return 'connected'
    }
    if (-not [string]::IsNullOrWhiteSpace($AdapterStatus)) {
        $as = $AdapterStatus.Trim().ToLowerInvariant()
        if ($as -eq 'up') { return 'connected' }
        if ($as -in @('disconnected', 'disabled', 'not present', 'down')) { return 'disconnected' }
    }
    return 'unknown'
}

function Convert-LinkSpeedToMbps {
    param($Adapter)
    if (-not $Adapter) { return $null }
    try {
        if ($Adapter.PSObject.Properties['ReceiveLinkSpeed'] -and $null -ne $Adapter.ReceiveLinkSpeed -and [double]$Adapter.ReceiveLinkSpeed -gt 0) {
            return [math]::Round(([double]$Adapter.ReceiveLinkSpeed / 1000000.0), 2)
        }
        if ($Adapter.PSObject.Properties['TransmitLinkSpeed'] -and $null -ne $Adapter.TransmitLinkSpeed -and [double]$Adapter.TransmitLinkSpeed -gt 0) {
            return [math]::Round(([double]$Adapter.TransmitLinkSpeed / 1000000.0), 2)
        }
        if ($Adapter.PSObject.Properties['LinkSpeed'] -and $Adapter.LinkSpeed) {
            $ls = [string]$Adapter.LinkSpeed
            if ($ls -match '([\d.,]+)\s*(Gbps|Mbps|Kbps|bps)') {
                $num = Parse-InvariantDouble -Text $Matches[1]
                if ($null -ne $num) {
                    switch ($Matches[2].ToLowerInvariant()) {
                        'gbps' { return [math]::Round($num * 1000.0, 2) }
                        'mbps' { return [math]::Round($num, 2) }
                        'kbps' { return [math]::Round($num / 1000.0, 2) }
                        'bps'  { return [math]::Round($num / 1000000.0, 4) }
                    }
                }
            }
        }
    } catch { }
    return $null
}

# ============================================================================
# (1) Active Wi-Fi Link, Interface Errors & Background Traffic Delta
# ============================================================================

function Get-WifiLinkAudit {
    $wifiAdapters = @()
    $activeWifiAdapter = $null
    try {
        $wifiAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            $_.MediaType -match '802\.11' -or
            $_.PhysicalMediaType -match '802\.11' -or
            $_.NdisPhysicalMedium -eq 9
        })
        $activeWifiAdapter = $wifiAdapters | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
        if (-not $activeWifiAdapter) {
            $activeWifiAdapter = $wifiAdapters | Select-Object -First 1
        }
    } catch { }

    $rawLines = @()
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rawLines = @(& netsh wlan show interfaces 2>&1)
    } catch {
        $rawLines = @()
    } finally {
        $ErrorActionPreference = $prevEap
    }

    # Split netsh output into per-interface blocks
    $rawBlocks = New-Object System.Collections.Generic.List[object]
    $currentBlock = New-Object System.Collections.Generic.List[string]
    foreach ($line in $rawLines) {
        $s = [string]$line
        if ([string]::IsNullOrWhiteSpace($s)) {
            if ($currentBlock.Count -gt 0) {
                $rawBlocks.Add(@($currentBlock))
                $currentBlock = New-Object System.Collections.Generic.List[string]
            }
            continue
        }
        if ($s -match '^\s*(Name|Nombre|Nom|Nome|Naam|Nazwa)\s*:\s*(.+)$' -and $currentBlock.Count -gt 0) {
            if (@($currentBlock | Where-Object { $_ -match '^\s*(Name|Nombre|Nom|Nome|Naam|Nazwa)\s*:' }).Count -gt 0) {
                $rawBlocks.Add(@($currentBlock))
                $currentBlock = New-Object System.Collections.Generic.List[string]
            }
        }
        $currentBlock.Add($s)
    }
    if ($currentBlock.Count -gt 0) {
        $rawBlocks.Add(@($currentBlock))
    }

    $parsedBlocks = New-Object System.Collections.Generic.List[object]
    foreach ($blockLines in $rawBlocks) {
        $kvCount = @($blockLines | Where-Object { $_ -match '^\s*[^:]+:\s*.+$' }).Count
        if ($kvCount -lt 2) { continue }

        $bIfaceName = $null
        $bDesc = $null
        $bStateRaw = $null
        $bSsid = $null
        $bBssid = $null
        $bRawBand = $null
        $bChannel = $null
        $bChanWidth = $null
        $bRadioType = $null
        $bAuth = $null
        $bCipher = $null
        $bSignalPct = $null
        $bRssiDbm = $null
        $bRxRate = $null
        $bTxRate = $null
        $bRawValues = New-Object System.Collections.Generic.List[string]

        foreach ($s in $blockLines) {
            if ($s -match '^\s*[^:]+:\s*(.+)$') {
                $bRawValues.Add($Matches[1].Trim())
            }
            if ($s -match '^\s*(Name|Nombre|Nom|Nome|Naam|Nazwa)\s*:\s*(.+)$' -and -not $bIfaceName) {
                $bIfaceName = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Description|Descripci.{1,2}n|Beschreibung|Descrizione|Beschrijving|Opis)\s*:\s*(.+)$' -and -not $bDesc) {
                $bDesc = $Matches[2].Trim()
            } elseif ($s -match '^\s*(State|Estado|.{1,2}tat|Status|Stato|Stan)\s*:\s*(.+)$' -and -not $bStateRaw) {
                $bStateRaw = $Matches[2].Trim()
            } elseif ($s -match '^\s*SSID\s*:\s*(.+)$' -and -not $bSsid) {
                $bSsid = $Matches[1].Trim()
            } elseif ($s -match '^\s*(AP\s+)?BSSID\s*:\s*([0-9a-fA-F:.-]+)$' -and -not $bBssid) {
                $bBssid = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Band|Banda|Bande|Frequenzband|Pasmo)\s*:\s*(.+)$' -and -not $bRawBand) {
                $bRawBand = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Channel\s+width|Ancho\s+de\s+canal|Largeur\s+de\s+canal|Kanalbreite|Larghezza\s+(?:del\s+)?canale|Kanaalbreedte|Szeroko.{1,2}.{1,2}\s+kana.{1,2}u)\s*:\s*(\d+)' -and $null -eq $bChanWidth) {
                $bChanWidth = [int]$Matches[2]
            } elseif ($s -match '^\s*(Channel|Canal|Kanal|Canale|Kana.{1,2})\s*:\s*(\d+)\s*$' -and $null -eq $bChannel) {
                $bChannel = [int]$Matches[2]
            } elseif ($s -match '^\s*(Radio type|Tipo de radio|Type de radio|Funktyp|Tipo radio|Radiotype|Typ radia)\s*:\s*(.+)$' -and -not $bRadioType) {
                $bRadioType = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Authentication|Autenticaci.{1,2}n|Authentification|Authentifizierung|Autenticazione|Verificatie|Uwierzytelnianie)\s*:\s*(.+)$' -and -not $bAuth) {
                $bAuth = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Cipher|Encryption|Cifrado|Chiffrement|Verschl.{1,2}sselung|Crittografia|Codering|Szyfrowanie|Szyfr)\s*:\s*(.+)$' -and -not $bCipher) {
                $bCipher = $Matches[2].Trim()
            } elseif ($s -match '^\s*(Signal|Se.{1,2}al|Segnale|Signaal|Sygna.{1,2})\s*:\s*(\d+)\s*%' -and $null -eq $bSignalPct) {
                $bSignalPct = [int]$Matches[2]
            } elseif ($s -match '^\s*Rssi\s*:\s*(-?\d+)' -and $null -eq $bRssiDbm) {
                $bRssiDbm = [int]$Matches[1]
            } elseif ($s -match '^\s*(Receive rate|Velocidad de recepci.{1,2}n|Vitesse de r.{1,2}ception|Empfangsrate|Velocit.{1,2}\s+di\s+ricezione|Ontvangstsnelheid|Szybko.{1,2}.{1,2}\s+odbierania).*:\s*([\d.,]+)' -and $null -eq $bRxRate) {
                $cleanNum = $Matches[2].Trim() -replace ',', '.'
                [double]$parsedNum = 0
                if ([double]::TryParse($cleanNum, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedNum)) {
                    $bRxRate = $parsedNum
                }
            } elseif ($s -match '^\s*(Transmit rate|Velocidad de transmisi.{1,2}n|Vitesse de transmission|.{1,2}bertragungsrate|Velocit.{1,2}\s+di\s+trasmissione|Verzendsnelheid|Szybko.{1,2}.{1,2}\s+przesy.{1,2}ania).*:\s*([\d.,]+)' -and $null -eq $bTxRate) {
                $cleanNum = $Matches[2].Trim() -replace ',', '.'
                [double]$parsedNum = 0
                if ([double]::TryParse($cleanNum, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedNum)) {
                    $bTxRate = $parsedNum
                }
            }
        }

        if (-not $bRadioType) {
            foreach ($s in $blockLines) {
                if ($s -match ':\s*(802\.11[a-zA-Z0-9/]+)\s*$') {
                    $bRadioType = $Matches[1].Trim()
                    break
                }
            }
        }
        if ($null -eq $bSignalPct) {
            foreach ($s in $blockLines) {
                if ($s -match ':\s*(\d{1,3})\s*%\s*$') {
                    $bSignalPct = [int]$Matches[1]
                    break
                }
            }
        }

        $normState = 'unknown'
        if (-not [string]::IsNullOrWhiteSpace($bStateRaw)) {
            $stLow = $bStateRaw.Trim().ToLowerInvariant()
            if ($stLow -match '^(disconnected|desconectad[oa]|d.{1,2}connect.{1,2}|getrennt|nicht\s+verbunden|disconness[oa]|niet\s+verbonden|verbroken|roz.{1,2}.{1,2}czon[yaeo]|media\s+disconnected|down|not\s+present|disabled)') {
                $normState = 'disconnected'
            } elseif ($stLow -match '^(connected|conectad[oa]|connect.{1,2}|verbunden|conness[oa]|verbonden|po.{1,2}.{1,2}czon[yaeo]|up|associated)') {
                $normState = 'connected'
            }
        }
        if ($normState -eq 'unknown' -and (-not [string]::IsNullOrWhiteSpace($bBssid) -or -not [string]::IsNullOrWhiteSpace($bSsid))) {
            $normState = 'connected'
        }
        $isConnected = ($normState -eq 'connected')
        $matchesActiveAdapter = $false
        if ($activeWifiAdapter) {
            $matchesActiveAdapter = (
                ($bIfaceName -and $bIfaceName -eq $activeWifiAdapter.Name) -or
                ($bDesc -and $bDesc -eq $activeWifiAdapter.InterfaceDescription) -or
                ($bRawValues -contains $activeWifiAdapter.Name) -or
                ($bRawValues -contains $activeWifiAdapter.InterfaceDescription)
            )
        }

        $parsedBlocks.Add([pscustomobject]@{
            interface_name         = $bIfaceName
            description            = $bDesc
            state                  = $normState
            ssid                   = $bSsid
            bssid                  = $bBssid
            raw_band               = $bRawBand
            channel                = $bChannel
            channel_width_mhz      = $bChanWidth
            radio_type             = $bRadioType
            authentication         = $bAuth
            cipher                 = $bCipher
            signal_percent         = $bSignalPct
            rssi_dbm               = $bRssiDbm
            receive_rate_mbps      = $bRxRate
            transmit_rate_mbps     = $bTxRate
            is_connected           = $isConnected
            matches_active_adapter = $matchesActiveAdapter
        })
    }

    $selectedBlock = $parsedBlocks | Where-Object { $_.matches_active_adapter -and $_.is_connected } | Select-Object -First 1
    if (-not $selectedBlock) {
        $selectedBlock = $parsedBlocks | Where-Object { $_.is_connected } | Select-Object -First 1
    }
    if (-not $selectedBlock) {
        $selectedBlock = $parsedBlocks | Where-Object { $_.matches_active_adapter } | Select-Object -First 1
    }
    if (-not $selectedBlock) {
        $selectedBlock = $parsedBlocks | Select-Object -First 1
    }

    $ifaceName = if ($selectedBlock -and $selectedBlock.interface_name) { $selectedBlock.interface_name } elseif ($activeWifiAdapter) { $activeWifiAdapter.Name } else { $null }
    $description = if ($selectedBlock -and $selectedBlock.description) { $selectedBlock.description } elseif ($activeWifiAdapter) { $activeWifiAdapter.InterfaceDescription } else { $null }
    $adapterStatus = if ($activeWifiAdapter) { [string]$activeWifiAdapter.Status } else { '' }
    $state = if ($selectedBlock) {
        $selectedBlock.state
    } else {
        $asLow = $adapterStatus.Trim().ToLowerInvariant()
        if ($asLow -eq 'up') { 'connected' }
        elseif ($asLow -in @('disconnected', 'disabled', 'not present', 'down')) { 'disconnected' }
        else { 'unknown' }
    }
    $ssid = if ($selectedBlock) { $selectedBlock.ssid } else { $null }
    $bssid = if ($selectedBlock) { $selectedBlock.bssid } else { $null }
    $rawBand = if ($selectedBlock) { $selectedBlock.raw_band } else { $null }
    $channel = if ($selectedBlock) { $selectedBlock.channel } else { $null }
    $chanWidth = if ($selectedBlock) { $selectedBlock.channel_width_mhz } else { $null }
    $radioType = if ($selectedBlock) { $selectedBlock.radio_type } else { $null }
    $auth = if ($selectedBlock) { $selectedBlock.authentication } else { $null }
    $cipher = if ($selectedBlock) { $selectedBlock.cipher } else { $null }
    $signalPct = if ($selectedBlock) { $selectedBlock.signal_percent } else { $null }
    $rssiDbm = if ($selectedBlock -and $null -ne $selectedBlock.rssi_dbm) {
        $selectedBlock.rssi_dbm
    } elseif ($null -ne $signalPct) {
        $clampedPct = [math]::Min(100, [math]::Max(0, [int]$signalPct))
        [int][math]::Round(($clampedPct / 2.0) - 100.0)
    } else {
        $null
    }
    $rxRate = if ($selectedBlock) { $selectedBlock.receive_rate_mbps } else { $null }
    $txRate = if ($selectedBlock) { $selectedBlock.transmit_rate_mbps } else { $null }

    $band = if ($null -ne $channel) {
        Get-BandFromChannel -Channel $channel -RawBand ([string]$rawBand)
    } elseif ($rawBand -and $rawBand -match '(2[.,]4|5|6)\s*GHz') {
        ($Matches[1] -replace ',', '.') + ' GHz'
    } else {
        'unknown'
    }
    $isDfs = if ($null -ne $channel) { Test-IsDfsChannel -Channel $channel -Band $band } else { $false }

    # Cipher warning (critical if TKIP/WEP; later cross-checked against AP BSSID in rf_scan)
    $cipherWarning = $null
    if ($cipher) {
        if ($cipher -match '(?i)\bTKIP\b') {
            $cipherWarning = 'CRITICAL: Link cipher is TKIP (forces legacy 802.11a/g 54 Mbps cap and disables 802.11n/ac/ax rates). Switch AP to WPA2-AES (CCMP) or WPA3-SAE.'
        } elseif ($cipher -match '(?i)\bWEP\b') {
            $cipherWarning = 'CRITICAL: Insecure legacy WEP cipher detected. Switch AP to WPA2-AES (CCMP) or WPA3-SAE.'
        } elseif ($state -eq 'connected' -and $cipher -match '(?i)^(None|Open|Ninguno)$') {
            $cipherWarning = 'WARNING: Connected to an unencrypted open Wi-Fi network (Cipher: None).'
        }
    }

    # Interface errors + 3-second background traffic delta via Get-NetAdapterStatistics
    $rxErr = $null; $txErr = $null; $rxDisc = $null; $txDisc = $null
    $bgSampleSec = 0; $bgRxKbps = $null; $bgTxKbps = $null

    if ($ifaceName) {
        try {
            $stats0 = Get-NetAdapterStatistics -Name $ifaceName -ErrorAction SilentlyContinue
            if ($stats0) {
                if ($null -ne $stats0.ReceivedPacketErrors) { $rxErr = [int64]$stats0.ReceivedPacketErrors }
                if ($null -ne $stats0.OutboundPacketErrors) { $txErr = [int64]$stats0.OutboundPacketErrors }
                if ($null -ne $stats0.ReceivedDiscardedPackets) { $rxDisc = [int64]$stats0.ReceivedDiscardedPackets }
                if ($null -ne $stats0.OutboundDiscardedPackets) { $txDisc = [int64]$stats0.OutboundDiscardedPackets }

                if ($state -eq 'connected' -and $null -ne $stats0.ReceivedBytes -and $null -ne $stats0.SentBytes) {
                    $swBg = [System.Diagnostics.Stopwatch]::StartNew()
                    Start-Sleep -Seconds 3
                    $stats1 = Get-NetAdapterStatistics -Name $ifaceName -ErrorAction SilentlyContinue
                    $swBg.Stop()
                    if ($stats1 -and $swBg.Elapsed.TotalSeconds -gt 0) {
                        $elSec = $swBg.Elapsed.TotalSeconds
                        $rxBytesDelta = [math]::Max(0, ([double]$stats1.ReceivedBytes - [double]$stats0.ReceivedBytes))
                        $txBytesDelta = [math]::Max(0, ([double]$stats1.SentBytes - [double]$stats0.SentBytes))
                        $bgSampleSec = [int][math]::Round($elSec)
                        $bgRxKbps = [math]::Round((($rxBytesDelta * 8.0) / ($elSec * 1000.0)), 2)
                        $bgTxKbps = [math]::Round((($txBytesDelta * 8.0) / ($elSec * 1000.0)), 2)
                    }
                }
            }
        } catch { }
    }

    if ($null -eq $rxErr -and $null -eq $txErr -and $description) {
        try {
            $perfAll = Get-CimInstance -ClassName Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction SilentlyContinue
            if ($perfAll) {
                $normDesc = ($description -replace '[()/\\#]', '_')
                $prefixLen = [math]::Min(16, $description.Length)
                $matched = $perfAll | Where-Object {
                    $_.Name -eq $description -or $_.Name -eq $normDesc -or $_.Name -like "*$($description.Substring(0, $prefixLen))*"
                } | Select-Object -First 1
                if ($matched) {
                    $rxErr = [int64]$matched.PacketsReceivedErrors
                    $txErr = [int64]$matched.PacketsOutboundErrors
                    $rxDisc = [int64]$matched.PacketsReceivedDiscarded
                    $txDisc = [int64]$matched.PacketsOutboundDiscarded
                }
            }
        } catch { }
    }

    return [ordered]@{
        interface_name           = $ifaceName
        description              = $description
        state                    = $state
        raw_ssid                 = $ssid
        raw_bssid                = $bssid
        ssid                     = Protect-Ssid -Ssid $ssid -IsOwn
        bssid                    = Protect-MacAddress -Mac $bssid
        band                     = $band
        channel                  = $channel
        channel_width_mhz        = $chanWidth
        is_dfs                   = $isDfs
        radio_type               = $radioType
        authentication           = $auth
        cipher                   = $cipher
        cipher_warning           = $cipherWarning
        signal_percent           = $signalPct
        rssi_dbm                 = $rssiDbm
        receive_rate_mbps        = $rxRate
        transmit_rate_mbps       = $txRate
        interface_errors         = [ordered]@{
            rx_errors   = $rxErr
            tx_errors   = $txErr
            rx_discards = $rxDisc
            tx_discards = $txDisc
        }
        background_traffic_delta = [ordered]@{
            sample_sec = $bgSampleSec
            rx_kbps    = $bgRxKbps
            tx_kbps    = $bgTxKbps
        }
    }
}

# ============================================================================
# (2) Effective Egress Routing Audit (Find-NetRoute -> Get-NetRoute -> route)
# ============================================================================

function Get-DefaultGatewayIpv4 {
    param([string]$InterfaceName)
    try {
        $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Sort-Object -Property @{ Expression = { $_.RouteMetric + $_.InterfaceMetric } }, RouteMetric, InterfaceMetric)
        if ($InterfaceName) {
            $ifMatch = $routes | Where-Object { $_.InterfaceAlias -eq $InterfaceName -and $_.NextHop -ne '0.0.0.0' } | Select-Object -First 1
            if ($ifMatch) { return $ifMatch.NextHop }
        }
        $first = $routes | Where-Object { $_.NextHop -ne '0.0.0.0' } | Select-Object -First 1
        if ($first) { return $first.NextHop }
    } catch { }
    return $null
}

function Get-EgressRoutingAudit {
    param(
        [string]$WifiInterfaceName,
        [string]$WifiState
    )

    $activeIface = $null
    $ifIndex = $null
    $localIpRaw = $null
    $gatewayIpRaw = $null

    # Primary: Find-NetRoute -RemoteIPAddress 1.1.1.1
    try {
        $found = @(Find-NetRoute -RemoteIPAddress '1.1.1.1' -ErrorAction SilentlyContinue)
        if ($found.Count -gt 0) {
            $srcObj = $found | Where-Object { $_.PSObject.Properties['IPAddress'] } | Select-Object -First 1
            $rtObj = $found | Where-Object { $_.PSObject.Properties['NextHop'] } | Select-Object -First 1
            if ($srcObj -and $srcObj.IPAddress) {
                $localIpRaw = [string]$srcObj.IPAddress
            }
            if ($rtObj) {
                if ($rtObj.InterfaceAlias) { $activeIface = [string]$rtObj.InterfaceAlias }
                if ($null -ne $rtObj.InterfaceIndex) { $ifIndex = [int]$rtObj.InterfaceIndex }
                if ($rtObj.NextHop -and $rtObj.NextHop -ne '0.0.0.0') { $gatewayIpRaw = [string]$rtObj.NextHop }
            }
        }
    } catch { }

    # Fallback 1: Get-NetRoute 0.0.0.0/0
    if (-not $activeIface -and $null -eq $ifIndex) {
        try {
            $defRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Sort-Object -Property @{ Expression = { $_.RouteMetric + $_.InterfaceMetric } }, RouteMetric, InterfaceMetric |
                Select-Object -First 1
            if ($defRoute) {
                $activeIface = [string]$defRoute.InterfaceAlias
                $ifIndex = [int]$defRoute.InterfaceIndex
                if ($defRoute.NextHop -and $defRoute.NextHop -ne '0.0.0.0') {
                    $gatewayIpRaw = [string]$defRoute.NextHop
                }
            }
        } catch { }
    }

    # Fallback 2: route print -4
    if (-not $gatewayIpRaw -and -not $localIpRaw) {
        $prevEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $rpLines = @(& route print -4 2>&1)
            $bestMetric = [int]::MaxValue
            foreach ($rl in $rpLines) {
                $rs = [string]$rl
                if ($rs -match '^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s*$') {
                    $mVal = [int]$Matches[3]
                    if ($mVal -lt $bestMetric) {
                        $bestMetric = $mVal
                        $gatewayIpRaw = $Matches[1]
                        $localIpRaw = $Matches[2]
                    }
                }
            }
        } catch { } finally {
            $ErrorActionPreference = $prevEap
        }
    }

    # Resolve adapter details
    $egressAdapter = $null
    try {
        if ($null -ne $ifIndex) {
            $egressAdapter = Get-NetAdapter -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        }
        if (-not $egressAdapter -and $activeIface) {
            $egressAdapter = Get-NetAdapter -Name $activeIface -ErrorAction SilentlyContinue | Select-Object -First 1
        }
        if (-not $egressAdapter -and $localIpRaw) {
            $ipMatch = Get-NetIPAddress -IPAddress $localIpRaw -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ipMatch) {
                $ifIndex = [int]$ipMatch.InterfaceIndex
                $egressAdapter = Get-NetAdapter -InterfaceIndex $ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1
                if (-not $activeIface) { $activeIface = $ipMatch.InterfaceAlias }
            }
        }
        if (-not $localIpRaw -and $null -ne $ifIndex) {
            $ipObj = Get-NetIPAddress -InterfaceIndex $ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
            if ($ipObj) { $localIpRaw = [string]$ipObj.IPAddress }
        }
    } catch { }

    if (-not $activeIface -and $egressAdapter) {
        $activeIface = $egressAdapter.Name
    }

    $linkSpeedMbps = Convert-LinkSpeedToMbps -Adapter $egressAdapter
    $vpnPattern = '(?i)(WARP|Cloudflare|WireGuard|OpenVPN|Wintun|TAP-Windows|Tailscale|ZeroTier|AnyConnect|NordLynx|Mullvad|ProtonVPN|SoftEther|SEVPN|PPP|VPN|Tunnel|Hamachi|Radmin|GlobalProtect|PANGP|Forti)'
    $ifaceType = 'unknown'
    if ($egressAdapter) {
        $aName = [string]$egressAdapter.Name
        $aDesc = [string]$egressAdapter.InterfaceDescription
        $aMedia = [string]$egressAdapter.MediaType
        $aPhys = [string]$egressAdapter.PhysicalMediaType
        $ndisMed = if ($egressAdapter.PSObject.Properties['NdisPhysicalMedium']) { [int]$egressAdapter.NdisPhysicalMedium } else { -1 }
        $ifTypeNum = if ($egressAdapter.PSObject.Properties['ifType']) { [int]$egressAdapter.ifType } else { -1 }

        if ($aName -match $vpnPattern -or $aDesc -match $vpnPattern -or $ifTypeNum -in @(23, 53, 131)) {
            $ifaceType = 'vpn'
        } elseif ($aMedia -match '802\.11' -or $aPhys -match '802\.11' -or $ndisMed -eq 9) {
            $ifaceType = 'wifi'
        } elseif ($aMedia -match '802\.3' -or $aPhys -match '802\.3' -or $ndisMed -eq 14 -or $aName -match '(?i)ethernet' -or $aDesc -match '(?i)(ethernet|gigabit|pcie.*gbe|lan)') {
            $ifaceType = 'ethernet'
        } else {
            $ifaceType = 'other'
        }
    } elseif ($activeIface) {
        if ($activeIface -match $vpnPattern) { $ifaceType = 'vpn' }
        elseif ($activeIface -match '(?i)(wi-?fi|wlan|wireless)') { $ifaceType = 'wifi' }
        elseif ($activeIface -match '(?i)(ethernet|lan)') { $ifaceType = 'ethernet' }
        else { $ifaceType = 'other' }
    }

    $matchesWifi = $false
    if ($WifiInterfaceName -and $activeIface) {
        $matchesWifi = ($activeIface.Equals($WifiInterfaceName, [System.StringComparison]::OrdinalIgnoreCase))
    } elseif ($ifaceType -eq 'wifi' -and $WifiState -eq 'connected') {
        $matchesWifi = $true
    }

    $warning = $null
    if ($WifiState -eq 'disconnected') {
        if ($ifaceType -eq 'ethernet') {
            $warning = "CRITICAL: Wi-Fi is disconnected; active egress traffic routes through Ethernet ($activeIface), not Wi-Fi."
        } elseif ($ifaceType -eq 'vpn') {
            $warning = "CRITICAL: Wi-Fi is disconnected; active egress traffic routes through VPN/Tunnel ($activeIface)."
        } elseif ($activeIface) {
            $warning = "CRITICAL: Wi-Fi is disconnected; active egress traffic routes through $ifaceType interface ($activeIface)."
        } else {
            $warning = 'CRITICAL: Wi-Fi is disconnected and no active default egress route to 1.1.1.1 was found.'
        }
    } elseif (-not $activeIface) {
        $warning = 'CRITICAL: No active default egress route to 1.1.1.1 was found (offline or missing default gateway).'
    } elseif (-not $matchesWifi) {
        if ($ifaceType -eq 'vpn') {
            $warning = "WARNING: Active egress routes through VPN/Tunnel ($activeIface) instead of directly over Wi-Fi ($WifiInterfaceName); latency and throughput measurements traverse the tunnel."
        } else {
            $warning = "CRITICAL: Active egress routes through $ifaceType interface ($activeIface) instead of Wi-Fi ($WifiInterfaceName); speed and ping measurements do NOT test the Wi-Fi link."
        }
    }

    # Keep raw gateway internally for ping/MTU/DNS; fall back to Wi-Fi route gateway if VPN next-hop was 0.0.0.0
    $effectiveGwRaw = $gatewayIpRaw
    if (-not $effectiveGwRaw) {
        $effectiveGwRaw = Get-DefaultGatewayIpv4 -InterfaceName $WifiInterfaceName
    }

    return [ordered]@{
        active_interface     = $activeIface
        interface_type       = $ifaceType
        local_ip             = Protect-IpAddress -Ip $localIpRaw
        gateway_ip           = Protect-IpAddress -Ip $effectiveGwRaw
        raw_gateway_ip       = $effectiveGwRaw
        link_speed_mbps      = $linkSpeedMbps
        matches_wifi_adapter = $matchesWifi
        warning              = $warning
    }
}

# ============================================================================
# (3) Active WlanScan (wlanapi.dll) + RF Scan + 5 GHz OBSS 80 MHz + 6 GHz
# ============================================================================

$script:WlanScanCode = @'
using System;
using System.Runtime.InteropServices;

public static class WlanActiveScanner
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WLAN_INTERFACE_INFO
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strInterfaceDescription;
        public int isState;
    }

    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(
        uint dwClientVersion,
        IntPtr pReserved,
        out uint pdwNegotiatedVersion,
        out IntPtr phClientHandle);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(
        IntPtr hClientHandle,
        IntPtr pReserved,
        out IntPtr ppInterfaceList);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanScan(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        IntPtr pDot11Ssid,
        IntPtr pIeData,
        IntPtr pReserved);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    public static bool TriggerScanAllInterfaces()
    {
        IntPtr handle = IntPtr.Zero;
        IntPtr listPtr = IntPtr.Zero;
        uint negVer;
        bool anyTriggered = false;

        try
        {
            uint res = WlanOpenHandle(2, IntPtr.Zero, out negVer, out handle);
            if (res != 0 || handle == IntPtr.Zero) return false;

            res = WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr);
            if (res != 0 || listPtr == IntPtr.Zero) return false;

            int count = Marshal.ReadInt32(listPtr, 0);
            int itemSize = Marshal.SizeOf(typeof(WLAN_INTERFACE_INFO));
            long baseAddr = listPtr.ToInt64() + 8;

            for (int i = 0; i < count; i++)
            {
                IntPtr itemPtr = new IntPtr(baseAddr + (i * itemSize));
                WLAN_INTERFACE_INFO info = (WLAN_INTERFACE_INFO)Marshal.PtrToStructure(itemPtr, typeof(WLAN_INTERFACE_INFO));
                Guid g = info.InterfaceGuid;
                uint scanRes = WlanScan(handle, ref g, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (scanRes == 0)
                {
                    anyTriggered = true;
                }
            }
        }
        catch
        {
            return anyTriggered;
        }
        finally
        {
            if (listPtr != IntPtr.Zero) WlanFreeMemory(listPtr);
            if (handle != IntPtr.Zero) WlanCloseHandle(handle, IntPtr.Zero);
        }

        return anyTriggered;
    }
}
'@

function Invoke-ActiveWlanScan {
    if ($NoActiveScan) { return $false }
    try {
        if (-not ([System.Management.Automation.PSTypeName]'WlanActiveScanner').Type) {
            Add-Type -TypeDefinition $script:WlanScanCode -Language CSharp -ErrorAction Stop
        }
        $ok = [WlanActiveScanner]::TriggerScanAllInterfaces()
        if ($ok) {
            Start-Sleep -Milliseconds 3500
        }
        return [bool]$ok
    } catch {
        return $false
    }
}

function Get-RfScanAudit {
    param(
        [string]$OwnSsid,
        [string]$OwnBssid,
        [string]$OwnBand,
        $OwnChannel,
        $OwnSignalPercent
    )

    $activeScanTriggered = Invoke-ActiveWlanScan

    $rawLines = @()
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $rawLines = @(& netsh wlan show networks mode=bssid 2>&1)
    } catch {
        $rawLines = @()
    } finally {
        $ErrorActionPreference = $prevEap
    }

    $allNetworks = New-Object System.Collections.Generic.List[object]
    $currentSsid = ''
    $currentAuth = $null
    $currentCipher = $null
    $currentBssid = $null
    $currentSignal = $null
    $currentRssi = $null
    $currentRadio = $null
    $currentChannel = $null
    $currentBand = ''
    $currentChanUtil = $null
    $ownBssidCipher = $null

    $flushEntry = {
        if ($currentBssid) {
            $ch = if ($null -ne $currentChannel) { [int]$currentChannel } else { 0 }
            $b = if ($ch -gt 0) {
                Get-BandFromChannel -Channel $ch -RawBand $currentBand
            } elseif ($currentBand -match '(2[.,]4|5|6)\s*GHz') {
                ($Matches[1] -replace ',', '.') + ' GHz'
            } else {
                'unknown'
            }
            $isOwn = ($OwnBssid -and ($currentBssid.ToLowerInvariant() -eq $OwnBssid.ToLowerInvariant()))
            if ($isOwn -and $currentCipher) {
                $ownBssidCipher = $currentCipher
            }
            $displaySsid = if ([string]::IsNullOrWhiteSpace($currentSsid)) {
                '<hidden>'
            } elseif ($isOwn -or ($OwnSsid -and $currentSsid -eq $OwnSsid)) {
                Protect-Ssid -Ssid $currentSsid -IsOwn
            } else {
                Protect-Ssid -Ssid $currentSsid
            }
            $rssiVal = if ($null -ne $currentRssi) {
                $currentRssi
            } elseif ($null -ne $currentSignal) {
                Convert-SignalPercentToRssi -SignalPercent $currentSignal
            } else {
                $null
            }

            $allNetworks.Add([ordered]@{
                ssid                    = $displaySsid
                bssid                   = Protect-MacAddress -Mac $currentBssid
                band                    = $b
                channel                 = if ($ch -gt 0) { $ch } else { $null }
                signal_percent          = $currentSignal
                rssi_dbm                = $rssiVal
                radio_type              = $currentRadio
                authentication          = $currentAuth
                cipher                  = $currentCipher
                channel_utilization_pct = $currentChanUtil
                is_own                  = [bool]$isOwn
            })
        }
    }

    foreach ($line in $rawLines) {
        $s = [string]$line
        if ($s -match '^\s*SSID\s+\d+\s*:\s*(.*)$') {
            & $flushEntry
            $currentSsid = $Matches[1].Trim()
            $currentAuth = $null
            $currentCipher = $null
            $currentBssid = $null
            $currentSignal = $null
            $currentRssi = $null
            $currentRadio = $null
            $currentChannel = $null
            $currentBand = ''
            $currentChanUtil = $null
        } elseif ($s -match '^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:.-]+)$') {
            & $flushEntry
            $currentBssid = $Matches[1].Trim()
            $currentSignal = $null
            $currentRssi = $null
            $currentRadio = $null
            $currentChannel = $null
            $currentBand = ''
            $currentChanUtil = $null
        } elseif ($s -match '^\s*(Authentication|Autenticaci.{1,2}n|Authentification|Authentifizierung|Autenticazione|Verificatie|Uwierzytelnianie)\s*:\s*(.+)$') {
            $currentAuth = $Matches[2].Trim()
        } elseif ($s -match '^\s*(Encryption|Cipher|Cifrado|Chiffrement|Verschl.{1,2}sselung|Crittografia|Codering|Szyfrowanie|Szyfr)\s*:\s*(.+)$') {
            $currentCipher = $Matches[2].Trim()
        } elseif ($s -match '^\s*(Channel\s+Utilization|Uso\s+del\s+canal|Utilizaci.{1,2}n\s+de(?:l)?\s+canal|Utilisation\s+du\s+canal|Kanalauslastung|Utilizzo\s+(?:del\s+)?canale|Kanaalgebruik|Wykorzystanie\s+kana.{1,2}u)\s*:\s*(.+)$') {
            $valStr = $Matches[2].Trim()
            if ($valStr -match '\(\s*(\d{1,3})\s*%') {
                $currentChanUtil = [int]$Matches[1]
            } elseif ($valStr -match '^(\d{1,3})\s*%') {
                $currentChanUtil = [int]$Matches[1]
            } elseif ($valStr -match '^(\d{1,3})\b') {
                $rawByte = [int]$Matches[1]
                $currentChanUtil = if ($rawByte -le 255) { [int][math]::Round(($rawByte / 255.0) * 100.0) } else { $null }
            }
        } elseif ($s -match '^\s*(Signal|Se.{1,2}al|Segnale|Signaal|Sygna.{1,2})\s*:\s*(\d+)\s*%') {
            $currentSignal = [int]$Matches[2]
        } elseif ($s -match '^\s*Rssi\s*:\s*(-?\d+)') {
            $currentRssi = [int]$Matches[1]
        } elseif ($s -match '^\s*(Radio type|Tipo de radio|Type de radio|Funktyp|Tipo radio|Radiotype|Typ radia)\s*:\s*(.+)$') {
            $currentRadio = $Matches[2].Trim()
        } elseif ($s -match '^\s*(Band|Banda|Bande|Frequenzband|Pasmo)\s*:\s*(.+)$') {
            $currentBand = $Matches[2].Trim()
        } elseif ($s -match '^\s*(Channel|Canal|Kanal|Canale|Kana.{1,2})\s*:\s*(\d+)\s*$') {
            $currentChannel = [int]$Matches[2]
        } elseif (-not $currentRadio -and $currentBssid -and $s -match ':\s*(802\.11[a-zA-Z0-9/]+)\s*$') {
            $currentRadio = $Matches[1].Trim()
        }
    }
    & $flushEntry

    # Aggregate band statistics across ALL scanned competing BSSIDs (before truncation)
    $ch1 = 0; $ch6 = 0; $ch11 = 0; $ch24Other = 0
    $ch5NonDfs = 0; $ch5Dfs = 0; $ch5Upper = 0
    $ch6Total = 0
    $competitorCount = 0

    $blockNames = @('36-48', '52-64', '100-112', '116-128', '132-144', '149-165')
    $blockStats = [ordered]@{}
    foreach ($bn in $blockNames) {
        $blockStats[$bn] = [ordered]@{
            bssid_count                 = 0
            max_signal_percent          = $null
            max_channel_utilization_pct = $null
        }
    }

    $ownBlock = if ($OwnBand -eq '5 GHz' -and $null -ne $OwnChannel) {
        Get-5GHz80MHzBlock -Channel ([int]$OwnChannel)
    } else {
        $null
    }
    $strongerInOwnBlock = New-Object System.Collections.Generic.List[object]

    foreach ($n in $allNetworks) {
        if ($n.is_own) { continue }
        $competitorCount++
        $ch = $n.channel
        if ($n.band -eq '6 GHz') {
            $ch6Total++
            continue
        }
        if ($null -eq $ch) { continue }
        if ($n.band -eq '2.4 GHz') {
            switch ([int]$ch) {
                1  { $ch1++ }
                6  { $ch6++ }
                11 { $ch11++ }
                default { $ch24Other++ }
            }
        } elseif ($n.band -eq '5 GHz') {
            if ($ch -ge 36 -and $ch -le 48) { $ch5NonDfs++ }
            elseif ($ch -ge 52 -and $ch -le 144) { $ch5Dfs++ }
            elseif ($ch -ge 149) { $ch5Upper++ }

            $blk = Get-5GHz80MHzBlock -Channel ([int]$ch)
            if ($blk -and $blockStats.Contains($blk)) {
                $bs = $blockStats[$blk]
                $bs.bssid_count++
                if ($null -ne $n.signal_percent) {
                    if ($null -eq $bs.max_signal_percent -or $n.signal_percent -gt $bs.max_signal_percent) {
                        $bs.max_signal_percent = $n.signal_percent
                    }
                }
                if ($null -ne $n.channel_utilization_pct) {
                    if ($null -eq $bs.max_channel_utilization_pct -or $n.channel_utilization_pct -gt $bs.max_channel_utilization_pct) {
                        $bs.max_channel_utilization_pct = $n.channel_utilization_pct
                    }
                }
                if ($ownBlock -and $blk -eq $ownBlock -and $null -ne $OwnSignalPercent -and $null -ne $n.signal_percent) {
                    if ($n.signal_percent -ge [int]$OwnSignalPercent) {
                        $strongerInOwnBlock.Add([ordered]@{
                            ssid                    = $n.ssid
                            bssid                   = $n.bssid
                            channel                 = $n.channel
                            signal_percent          = $n.signal_percent
                            channel_utilization_pct = $n.channel_utilization_pct
                        })
                    }
                }
            }
        }
    }

    # Select cleanest 5 GHz 80 MHz block (tie-break preference: 36-48, 100-112, 52-64, 132-144, 116-128, 149-165)
    $blockTieOrder = @{
        '36-48'   = 0
        '100-112' = 1
        '52-64'   = 2
        '132-144' = 3
        '116-128' = 4
        '149-165' = 5
    }
    $recommendedBlock = $null
    $bestScore = [double]::MaxValue
    foreach ($bn in $blockNames) {
        $bs = $blockStats[$bn]
        $cnt = [double]$bs.bssid_count
        $util = if ($null -ne $bs.max_channel_utilization_pct) { [double]$bs.max_channel_utilization_pct } elseif ($cnt -eq 0) { 0.0 } else { 25.0 }
        $sig = if ($null -ne $bs.max_signal_percent) { [double]$bs.max_signal_percent } else { 0.0 }
        $tie = [double]$blockTieOrder[$bn]
        $score = ($cnt * 10000.0) + ($util * 100.0) + $sig + ($tie * 0.01)
        if ($score -lt $bestScore) {
            $bestScore = $score
            $recommendedBlock = $bn
        }
    }

    $obssWarning = $null
    if ($ownBlock -and $blockStats.Contains($ownBlock)) {
        $ownBs = $blockStats[$ownBlock]
        if ($strongerInOwnBlock.Count -gt 0 -and $null -ne $ownBs.max_channel_utilization_pct -and $ownBs.max_channel_utilization_pct -ge 40) {
            $obssWarning = "HIGH OBSS CONTENTION: Own 80 MHz block ($ownBlock) has $($ownBs.bssid_count) competing BSSID(s), $($strongerInOwnBlock.Count) with signal >= own ($OwnSignalPercent%), and peak QBSS utilization $($ownBs.max_channel_utilization_pct)%. Cleanest observed block: $recommendedBlock."
        } elseif ($strongerInOwnBlock.Count -gt 0 -or $ownBs.bssid_count -ge 4) {
            $obssWarning = "OBSS CONTENTION: Own 80 MHz block ($ownBlock) shares airtime with $($ownBs.bssid_count) competing BSSID(s) ($($strongerInOwnBlock.Count) stronger/equal to own). Cleanest observed block: $recommendedBlock."
        } elseif ($null -ne $ownBs.max_channel_utilization_pct -and $ownBs.max_channel_utilization_pct -ge 50) {
            $obssWarning = "HIGH CHANNEL UTILIZATION: Peak QBSS utilization in own 80 MHz block ($ownBlock) is $($ownBs.max_channel_utilization_pct)%. Cleanest observed block: $recommendedBlock."
        }
    }

    $lowScanWarning = if ($allNetworks.Count -le 1) {
        "WARNING: RF scan returned only $($allNetworks.Count) BSSID(s). Windows WLAN scan cache may be stale, Location permissions may restrict scanning, or no neighboring APs are in range."
    } else {
        $null
    }

    # Sort all networks: own AP first, then strongest signal descending
    $sortedNetworks = @($allNetworks | Sort-Object -Property @(
        @{ Expression = { if ($_.is_own) { 1 } else { 0 } }; Descending = $true },
        @{ Expression = { if ($null -ne $_.signal_percent) { [int]$_.signal_percent } else { -1 } }; Descending = $true }
    ))

    # Truncate to Top-20 + all BSSIDs in own 80 MHz block unless -FullScan
    $finalNetworks = New-Object System.Collections.Generic.List[object]
    $truncated = $false
    if ($FullScan -or $sortedNetworks.Count -le 20) {
        foreach ($item in $sortedNetworks) { $finalNetworks.Add($item) }
    } else {
        $keptKeys = New-Object 'System.Collections.Generic.HashSet[string]'
        $idx = 0
        foreach ($item in $sortedNetworks) {
            $itemBlock = if ($item.band -eq '5 GHz' -and $null -ne $item.channel) { Get-5GHz80MHzBlock -Channel ([int]$item.channel) } else { $null }
            $inOwnBlock = ($ownBlock -and $itemBlock -eq $ownBlock)
            if ($idx -lt 20 -or $item.is_own -or $inOwnBlock) {
                $k = "$($item.bssid)|$($item.channel)|$($item.ssid)"
                if ($keptKeys.Add($k)) {
                    $finalNetworks.Add($item)
                }
            }
            $idx++
        }
        $truncated = ($finalNetworks.Count -lt $sortedNetworks.Count)
    }

    return [ordered]@{
        active_scan_triggered = $activeScanTriggered
        total_bssids          = $allNetworks.Count
        competitor_bssids     = $competitorCount
        networks_truncated    = $truncated
        low_scan_warning      = $lowScanWarning
        own_bssid_cipher      = $ownBssidCipher
        band_2_4ghz           = [ordered]@{
            ch1   = $ch1
            ch6   = $ch6
            ch11  = $ch11
            other = $ch24Other
            total = ($ch1 + $ch6 + $ch11 + $ch24Other)
        }
        band_5ghz             = [ordered]@{
            non_dfs_36_48  = $ch5NonDfs
            dfs_52_144     = $ch5Dfs
            upper_149_plus = $ch5Upper
            total          = ($ch5NonDfs + $ch5Dfs + $ch5Upper)
        }
        band_6ghz             = [ordered]@{
            total = $ch6Total
        }
        obss_5ghz_80mhz       = [ordered]@{
            own_block                                  = $ownBlock
            blocks                                     = $blockStats
            stronger_or_equal_competitors_in_own_block = @($strongerInOwnBlock.ToArray())
            recommended_cleanest_block                 = $recommendedBlock
            obss_warning                               = $obssWarning
        }
        networks              = @($finalNetworks.ToArray())
    }
}

# ============================================================================
# (4) Adapter Hardware, Power Management, Offloads, Bluetooth & USB IOCTL
# ============================================================================

$script:UsbIoctlCode = @'
using System;
using System.Runtime.InteropServices;

public static class UsbHubInspector
{
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        uint nInBufferSize,
        IntPtr lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct USB_DEVICE_DESCRIPTOR
    {
        public byte bLength;
        public byte bDescriptorType;
        public ushort bcdUSB;
        public byte bDeviceClass;
        public byte bDeviceSubClass;
        public byte bDeviceProtocol;
        public byte bMaxPacketSize0;
        public ushort idVendor;
        public ushort idProduct;
        public ushort bcdDevice;
        public byte iManufacturer;
        public byte iProduct;
        public byte iSerialNumber;
        public byte bNumConfigurations;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct USB_NODE_CONNECTION_INFORMATION_EX
    {
        public uint ConnectionIndex;
        public USB_DEVICE_DESCRIPTOR DeviceDescriptor;
        public byte CurrentConfigurationValue;
        public byte Speed;
        public byte DeviceIsHub;
        public ushort DeviceAddress;
        public uint NumberOfOpenPipeInfos;
        public uint ConnectionStatus;
    }

    public class UsbPortResult
    {
        public bool Found;
        public uint PortIndex;
        public ushort BcdUsb;
        public byte Speed;
        public ushort IdVendor;
        public ushort IdProduct;
        public string Error;
    }

    public static UsbPortResult QueryDeviceOnHub(string hubDevicePath, ushort targetVid, ushort targetPid, int maxPorts)
    {
        var result = new UsbPortResult { Found = false };
        IntPtr handle = CreateFile(hubDevicePath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (handle == new IntPtr(-1))
        {
            handle = CreateFile(hubDevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        }
        if (handle == new IntPtr(-1))
        {
            result.Error = "CreateFile failed with Win32 error " + Marshal.GetLastWin32Error();
            return result;
        }

        try
        {
            int structSize = Marshal.SizeOf(typeof(USB_NODE_CONNECTION_INFORMATION_EX));
            int bufSize = structSize + 1024;
            IntPtr buffer = Marshal.AllocHGlobal(bufSize);
            try
            {
                for (uint port = 1; port <= (uint)maxPorts; port++)
                {
                    for (int i = 0; i < bufSize; i++) Marshal.WriteByte(buffer, i, 0);
                    Marshal.WriteInt32(buffer, 0, (int)port);

                    uint bytesReturned;
                    bool ok = DeviceIoControl(
                        handle,
                        IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                        buffer,
                        (uint)bufSize,
                        buffer,
                        (uint)bufSize,
                        out bytesReturned,
                        IntPtr.Zero);

                    if (!ok) continue;

                    var info = (USB_NODE_CONNECTION_INFORMATION_EX)Marshal.PtrToStructure(buffer, typeof(USB_NODE_CONNECTION_INFORMATION_EX));
                    if (info.ConnectionStatus == 1 &&
                        info.DeviceDescriptor.idVendor == targetVid &&
                        info.DeviceDescriptor.idProduct == targetPid)
                    {
                        result.Found = true;
                        result.PortIndex = port;
                        result.BcdUsb = info.DeviceDescriptor.bcdUSB;
                        result.Speed = info.Speed;
                        result.IdVendor = info.DeviceDescriptor.idVendor;
                        result.IdProduct = info.DeviceDescriptor.idProduct;
                        return result;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            CloseHandle(handle);
        }

        return result;
    }
}
'@

function Get-PowerCfgSettingIndexes {
    param(
        [string]$SubgroupGuid,
        [string]$SettingGuid
    )
    $acVal = $null
    $dcVal = $null
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $qOut = @(& powercfg /q SCHEME_CURRENT $SubgroupGuid $SettingGuid 2>&1)
        $hexValues = New-Object System.Collections.Generic.List[int]
        foreach ($line in $qOut) {
            $s = [string]$line
            if ($s -match '(Current AC Power Setting Index|.{1,2}ndice de configuraci.{1,2}n de energ.{1,2}a de CA actual|alimentation secteur|Wechselstrom-Energieeinstellungsindex|alimentazione CA|netstroominstelling|zasilania sieciowego).*:\s*0x([0-9a-fA-F]+)') {
                $acVal = [Convert]::ToInt32($Matches[2], 16)
            } elseif ($s -match '(Current DC Power Setting Index|.{1,2}ndice de configuraci.{1,2}n de energ.{1,2}a de CC actual|alimentation sur batterie|Gleichstrom-Energieeinstellungsindex|alimentazione CC|accustroominstelling|zasilania bateryjnego).*:\s*0x([0-9a-fA-F]+)') {
                $dcVal = [Convert]::ToInt32($Matches[2], 16)
            }
            if ($s -match ':\s*0x([0-9a-fA-F]{8})\s*$') {
                $hexValues.Add([Convert]::ToInt32($Matches[1], 16))
            }
        }
        # Locale-agnostic positional fallback: last two 8-digit hex indexes are AC then DC
        if ($null -eq $acVal -and $null -eq $dcVal -and $hexValues.Count -ge 2) {
            $acVal = $hexValues[$hexValues.Count - 2]
            $dcVal = $hexValues[$hexValues.Count - 1]
        }
    } catch { } finally {
        $ErrorActionPreference = $prevEap
    }
    return [ordered]@{ ac = $acVal; dc = $dcVal }
}

function Get-DriverInstalledDate {
    param(
        [string]$PnpDeviceId,
        [string]$HardwareId
    )
    if ([string]::IsNullOrWhiteSpace($PnpDeviceId)) { return $null }

    # 1. Primary: Microsoft-Windows-Kernel-PnP/Configuration Event ID 400
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'
            Id      = 400
        } -MaxEvents 250 -ErrorAction SilentlyContinue)
        $matchToken = $PnpDeviceId
        if ($PnpDeviceId -match '(VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4}|VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4})') {
            $matchToken = $Matches[1]
        }
        foreach ($ev in $events) {
            $xmlText = $null
            try { $xmlText = $ev.ToXml() } catch { }
            if (($xmlText -and $xmlText.IndexOf($PnpDeviceId, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                ($xmlText -and $xmlText.IndexOf($matchToken, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                return $ev.TimeCreated.ToString('yyyy-MM-dd', $script:InvCulture)
            }
        }
    } catch { }

    # 2. Fallback 1: DEVPKEY_Device_InstallDate
    try {
        $instProp = Get-PnpDeviceProperty -InstanceId $PnpDeviceId -KeyName 'DEVPKEY_Device_InstallDate' -ErrorAction SilentlyContinue
        if ($instProp -and $instProp.Data) {
            $dt = [DateTime]$instProp.Data
            return $dt.ToString('yyyy-MM-dd', $script:InvCulture)
        }
    } catch { }

    # 3. Fallback 2: Bounded tail read of C:\Windows\INF\setupapi.dev.log
    try {
        $setupLog = 'C:\Windows\INF\setupapi.dev.log'
        if (Test-Path -LiteralPath $setupLog) {
            $matchToken = $PnpDeviceId
            if ($PnpDeviceId -match '(VEN_[0-9A-Fa-f]{4}&DEV_[0-9A-Fa-f]{4}|VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4})') {
                $matchToken = $Matches[1]
            }
            $fs = [System.IO.File]::Open($setupLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            try {
                $maxReadBytes = 4194304
                if ($fs.Length -gt $maxReadBytes) {
                    $null = $fs.Seek($fs.Length - $maxReadBytes, [System.IO.SeekOrigin]::Begin)
                }
                $sr = New-Object System.IO.StreamReader($fs)
                try {
                    $lastInstallDate = $null
                    $inMatchedSection = $false
                    while ($null -ne ($line = $sr.ReadLine())) {
                        if ($line.StartsWith('>>>  [')) {
                            $inMatchedSection = (
                                $line.IndexOf($PnpDeviceId, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                                $line.IndexOf($matchToken, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                            )
                        } elseif ($inMatchedSection -and $line -match 'Section start\s+(\d{4})/(\d{2})/(\d{2})') {
                            $lastInstallDate = "$($Matches[1])-$($Matches[2])-$($Matches[3])"
                            $inMatchedSection = $false
                        }
                    }
                    if ($lastInstallDate) { return $lastInstallDate }
                } finally {
                    $sr.Dispose()
                }
            } finally {
                $fs.Dispose()
            }
        }
    } catch { }

    return $null
}

function Get-AdapterHardwareAudit {
    param(
        [string]$InterfaceName,
        [string]$AdapterDescription
    )

    $netAdapter = $null
    try {
        if ($InterfaceName) {
            $netAdapter = Get-NetAdapter -Name $InterfaceName -ErrorAction SilentlyContinue | Select-Object -First 1
        }
        if (-not $netAdapter -and $AdapterDescription) {
            $netAdapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -eq $AdapterDescription } | Select-Object -First 1
        }
    } catch { }

    $pnpId = if ($netAdapter -and $netAdapter.PSObject.Properties['PnPDeviceID']) { [string]$netAdapter.PnPDeviceID } else { $null }
    $busType = 'Unknown'
    if ($pnpId) {
        if ($pnpId -like 'PCI\*') { $busType = 'PCIe' }
        elseif ($pnpId -like 'USB\*') { $busType = 'USB' }
        elseif ($pnpId -like 'ACPI\*' -or $pnpId -like 'SD\*' -or $pnpId -like 'CNVI*') { $busType = 'Integrated' }
    }

    $driverVersion = $null
    $driverDate = $null
    $driverProvider = $null
    $hardwareId = $pnpId

    if ($netAdapter) {
        if ($netAdapter.PSObject.Properties['DriverVersion'] -and $netAdapter.DriverVersion) {
            $driverVersion = [string]$netAdapter.DriverVersion
        } elseif ($netAdapter.PSObject.Properties['DriverVersionString'] -and $netAdapter.DriverVersionString) {
            $driverVersion = [string]$netAdapter.DriverVersionString
        }
        if ($netAdapter.PSObject.Properties['DriverDate'] -and $netAdapter.DriverDate) {
            try { $driverDate = ([DateTime]$netAdapter.DriverDate).ToString('yyyy-MM-dd', $script:InvCulture) } catch { $driverDate = [string]$netAdapter.DriverDate }
        }
        if ($netAdapter.PSObject.Properties['DriverProvider'] -and $netAdapter.DriverProvider) {
            $driverProvider = [string]$netAdapter.DriverProvider
        }
    }

    if ($pnpId) {
        try {
            $hwProp = Get-PnpDeviceProperty -InstanceId $pnpId -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction SilentlyContinue
            if ($hwProp -and $hwProp.Data) {
                $hwArr = @($hwProp.Data)
                if ($hwArr.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$hwArr[0])) {
                    $hardwareId = [string]$hwArr[0]
                }
            }
            if (-not $driverVersion) {
                $dv = Get-PnpDeviceProperty -InstanceId $pnpId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue
                if ($dv -and $dv.Data) { $driverVersion = [string]$dv.Data }
            }
            if (-not $driverDate) {
                $dd = Get-PnpDeviceProperty -InstanceId $pnpId -KeyName 'DEVPKEY_Device_DriverDate' -ErrorAction SilentlyContinue
                if ($dd -and $dd.Data) {
                    try { $driverDate = ([DateTime]$dd.Data).ToString('yyyy-MM-dd', $script:InvCulture) } catch { $driverDate = [string]$dd.Data }
                }
            }
            if (-not $driverProvider) {
                $dp = Get-PnpDeviceProperty -InstanceId $pnpId -KeyName 'DEVPKEY_Device_DriverProvider' -ErrorAction SilentlyContinue
                if ($dp -and $dp.Data) { $driverProvider = [string]$dp.Data }
            }
        } catch { }
    }

    $driverInstalledAt = Get-DriverInstalledDate -PnpDeviceId $pnpId -HardwareId $hardwareId

    # Power Management (powercfg + HKLM Net Class + Fast Startup)
    $wirelessMap = @{ 0 = 'Maximum Performance'; 1 = 'Low Power Saving'; 2 = 'Medium Power Saving'; 3 = 'Maximum Power Saving' }
    $aspmMap = @{ 0 = 'Off'; 1 = 'Moderate power savings'; 2 = 'Maximum power savings' }
    $usbSuspMap = @{ 0 = 'Disabled'; 1 = 'Enabled' }

    $wPower = Get-PowerCfgSettingIndexes -SubgroupGuid '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1' -SettingGuid '12bbebe6-58d6-4636-95bb-3217ef867c1a'
    $aspmPower = Get-PowerCfgSettingIndexes -SubgroupGuid '501a4d13-42af-4429-9fd1-a8218c268e20' -SettingGuid 'ee12f906-d277-404b-b6da-e5fa1a576df5'
    $usbPower = Get-PowerCfgSettingIndexes -SubgroupGuid '2a737441-1930-4402-8d77-b2bebba308a3' -SettingGuid '48e6b7a6-50f5-4782-a5d4-53bb8f07e226'

    $wirelessAc = if ($null -ne $wPower.ac -and $wirelessMap.ContainsKey($wPower.ac)) { $wirelessMap[$wPower.ac] } else { 'Unknown' }
    $wirelessDc = if ($null -ne $wPower.dc -and $wirelessMap.ContainsKey($wPower.dc)) { $wirelessMap[$wPower.dc] } else { 'Unknown' }
    $pcieAspmAc = if ($null -ne $aspmPower.ac -and $aspmMap.ContainsKey($aspmPower.ac)) { $aspmMap[$aspmPower.ac] } else { 'Unknown' }
    $usbSuspAc = if ($null -ne $usbPower.ac -and $usbSuspMap.ContainsKey($usbPower.ac)) { $usbSuspMap[$usbPower.ac] } else { 'Unknown' }
    $usbSuspDc = if ($null -ne $usbPower.dc -and $usbSuspMap.ContainsKey($usbPower.dc)) { $usbSuspMap[$usbPower.dc] } else { 'Unknown' }

    $fastStartup = $null
    try {
        $pwrReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -ErrorAction SilentlyContinue
        if ($pwrReg -and $null -ne $pwrReg.HiberbootEnabled) {
            $fastStartup = ([int]$pwrReg.HiberbootEnabled -eq 1)
        }
    } catch { }

    $pnpCapabilities = $null
    $regPowerKeys = [ordered]@{
        LpsEn     = $null
        IpsEn     = $null
        LpsWowEn  = $null
        L1Support = $null
    }
    try {
        $netClassPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
        $ifaceGuid = if ($netAdapter -and $netAdapter.PSObject.Properties['InterfaceGuid']) { [string]$netAdapter.InterfaceGuid } else { $null }
        $subKeys = @(Get-ChildItem -Path $netClassPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' })
        foreach ($sk in $subKeys) {
            $props = Get-ItemProperty -Path $sk.PSPath -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            $matched = $false
            if ($ifaceGuid -and $props.PSObject.Properties['NetCfgInstanceId'] -and ([string]$props.NetCfgInstanceId).Equals($ifaceGuid, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matched = $true
            } elseif ($AdapterDescription -and $props.PSObject.Properties['DriverDesc'] -and ([string]$props.DriverDesc) -eq $AdapterDescription) {
                $matched = $true
            }
            if ($matched) {
                if ($props.PSObject.Properties['PnPCapabilities'] -and $null -ne $props.PnPCapabilities) {
                    $pnpCapabilities = [int]$props.PnPCapabilities
                }
                foreach ($rk in @('LpsEn', 'IpsEn', 'LpsWowEn', 'L1Support')) {
                    if ($props.PSObject.Properties[$rk] -and $null -ne $props.$rk) {
                        $regPowerKeys[$rk] = [string]$props.$rk
                    }
                }
                break
            }
        }
    } catch { }

    # Advanced Properties (curated key Wi-Fi diagnostic properties to keep JSON compact)
    $advProps = [ordered]@{}
    if ($InterfaceName) {
        try {
            $allAdv = @(Get-NetAdapterAdvancedProperty -Name $InterfaceName -ErrorAction SilentlyContinue)
            $advFilter = '(?i)(roam|band|wireless\s*mode|802\.11|channel\s*width|bandwidth|mimo|power\s*sav|uapsd|wake|bg\s*scan|globalbg|tx\s*power|transmit\s*power|throughput|fat\s*channel|coalesc|adaptiv|concurrent|antenna|preamble|beacon|lps|ips|rts|amsdu|ampdu|vht|ht\s*mode|he\s*mode|6ghz|prefer)'
            foreach ($p in $allAdv) {
                $kw = if ($p.PSObject.Properties['RegistryKeyword']) { [string]$p.RegistryKeyword } else { '' }
                $dn = if ($p.PSObject.Properties['DisplayName']) { [string]$p.DisplayName } else { '' }
                $dv = if ($p.PSObject.Properties['DisplayValue'] -and -not [string]::IsNullOrWhiteSpace([string]$p.DisplayValue)) {
                    [string]$p.DisplayValue
                } elseif ($p.PSObject.Properties['RegistryValue']) {
                    ([string](@($p.RegistryValue) -join ','))
                } else {
                    ''
                }
                if ($kw -match $advFilter -or $dn -match $advFilter) {
                    $keyLabel = if (-not [string]::IsNullOrWhiteSpace($kw)) { $kw } else { $dn }
                    if (-not [string]::IsNullOrWhiteSpace($keyLabel) -and -not $advProps.Contains($keyLabel)) {
                        $advProps[$keyLabel] = $dv
                    }
                }
            }
        } catch { }
    }

    # Offloads (RSC / LSO)
    $rscV4 = $null; $rscV6 = $null; $lsoV2V4 = $null
    if ($InterfaceName) {
        try {
            $rsc = Get-NetAdapterRsc -Name $InterfaceName -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($rsc) {
                if ($rsc.PSObject.Properties['IPv4Enabled']) { $rscV4 = [bool]$rsc.IPv4Enabled }
                if ($rsc.PSObject.Properties['IPv6Enabled']) { $rscV6 = [bool]$rsc.IPv6Enabled }
            }
        } catch { }
        try {
            $lso = Get-NetAdapterLso -Name $InterfaceName -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($lso -and $lso.PSObject.Properties['V2IPv4Enabled']) {
                $lsoV2V4 = [bool]$lso.V2IPv4Enabled
            }
        } catch { }
    }

    # Combo Bluetooth adapter detection
    $comboBt = [ordered]@{
        present        = $false
        name           = $null
        driver_version = $null
        driver_date    = $null
    }
    try {
        $btDevices = @(Get-PnpDevice -Class 'Bluetooth' -Status 'OK' -ErrorAction SilentlyContinue | Where-Object {
            $_.FriendlyName -and
            $_.FriendlyName -notmatch '(?i)(Enumerator|RFCOMM|Protocol|Avrcp|Service|Hands-Free|Headset|Audio|Mouse|Keyboard|Controller|DualSense)' -and
            $_.InstanceId -match '^(USB|PCI|ACPI)\\'
        })
        $btRadio = $btDevices | Where-Object { $_.FriendlyName -match '(?i)(Realtek|Intel|MediaTek|Qualcomm|Broadcom|Wireless Bluetooth|Bluetooth Adapter|Generic Bluetooth)' } | Select-Object -First 1
        if (-not $btRadio) { $btRadio = $btDevices | Select-Object -First 1 }
        if ($btRadio) {
            $comboBt.present = $true
            $comboBt.name = [string]$btRadio.FriendlyName
            $btDv = Get-PnpDeviceProperty -InstanceId $btRadio.InstanceId -KeyName 'DEVPKEY_Device_DriverVersion' -ErrorAction SilentlyContinue
            if ($btDv -and $btDv.Data) { $comboBt.driver_version = [string]$btDv.Data }
            $btDd = Get-PnpDeviceProperty -InstanceId $btRadio.InstanceId -KeyName 'DEVPKEY_Device_DriverDate' -ErrorAction SilentlyContinue
            if ($btDd -and $btDd.Data) {
                try { $comboBt.driver_date = ([DateTime]$btDd.Data).ToString('yyyy-MM-dd', $script:InvCulture) } catch { $comboBt.driver_date = [string]$btDd.Data }
            }
        }
    } catch { }

    # USB details (IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX when USB)
    $usbDetails = [ordered]@{
        applicable          = $false
        bus_speed           = 'N/A'
        is_usb3_capable_hub = $null
        bottleneck_detected = $false
    }
    if ($busType -eq 'USB' -and $pnpId) {
        $usbDetails.applicable = $true
        $usbDetails.bus_speed = 'Unknown'
        try {
            if ($pnpId -match 'VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})') {
                $vid = [Convert]::ToUInt16($Matches[1], 16)
                $pidVal = [Convert]::ToUInt16($Matches[2], 16)

                $hubIds = New-Object System.Collections.Generic.List[string]
                $currId = $pnpId
                $rootHubType = $null
                for ($depth = 0; $depth -lt 8; $depth++) {
                    $prop = Get-PnpDeviceProperty -InstanceId $currId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction SilentlyContinue
                    if (-not $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Data)) { break }
                    $parentId = [string]$prop.Data
                    if ($parentId -like 'USB\*') {
                        $hubIds.Add($parentId)
                        if ($parentId -match 'ROOT_HUB30') { $rootHubType = 'ROOT_HUB30' }
                        elseif ($parentId -match 'ROOT_HUB20' -and -not $rootHubType) { $rootHubType = 'ROOT_HUB20' }
                    }
                    $currId = $parentId
                }

                if ($rootHubType -eq 'ROOT_HUB30') { $usbDetails.is_usb3_capable_hub = $true }
                elseif ($rootHubType -eq 'ROOT_HUB20') { $usbDetails.is_usb3_capable_hub = $false }

                if (-not ([System.Management.Automation.PSTypeName]'UsbHubInspector').Type) {
                    Add-Type -TypeDefinition $script:UsbIoctlCode -Language CSharp -ErrorAction Stop
                }

                $hubGuid = '{f18a0e88-c30c-11d0-8815-00a0c906bed8}'
                $speedMap = @{
                    0 = 'LowSpeed (USB 1.0, 1.5 Mbps)'
                    1 = 'FullSpeed (USB 1.1, 12 Mbps)'
                    2 = 'HighSpeed (USB 2.0, 480 Mbps)'
                    3 = 'SuperSpeed (USB 3.0+, 5+ Gbps)'
                }
                foreach ($hId in $hubIds) {
                    $devPath = '\\?\' + ($hId -replace '\\', '#') + '#' + $hubGuid
                    $qRes = [UsbHubInspector]::QueryDeviceOnHub($devPath, $vid, $pidVal, 32)
                    if ($qRes.Found) {
                        $bcdHex = ('{0:X4}' -f $qRes.BcdUsb)
                        $usbDetails.bus_speed = if ($speedMap.ContainsKey([int]$qRes.Speed)) {
                            "$($speedMap[[int]$qRes.Speed]) [bcdUSB=$bcdHex]"
                        } else {
                            "Unknown ($($qRes.Speed)) [bcdUSB=$bcdHex]"
                        }
                        if ($rootHubType -eq 'ROOT_HUB30' -and ($bcdHex -eq '0200' -or [int]$qRes.Speed -le 2)) {
                            $usbDetails.bottleneck_detected = $true
                        }
                        break
                    }
                }
            }
        } catch { }
    }

    return [ordered]@{
        bus_type            = $busType
        driver_version      = $driverVersion
        driver_date         = $driverDate
        driver_provider     = $driverProvider
        driver_installed_at = $driverInstalledAt
        hardware_id         = $hardwareId
        power_management    = [ordered]@{
            wireless_power_saving_ac = $wirelessAc
            wireless_power_saving_dc = $wirelessDc
            pcie_aspm_ac             = $pcieAspmAc
            usb_selective_suspend_ac = $usbSuspAc
            usb_selective_suspend_dc = $usbSuspDc
            pnp_capabilities         = $pnpCapabilities
            fast_startup_enabled     = $fastStartup
            registry_power_keys      = $regPowerKeys
        }
        advanced_properties = $advProps
        offloads            = [ordered]@{
            rsc_ipv4    = $rscV4
            rsc_ipv6    = $rscV6
            lso_v2_ipv4 = $lsoV2V4
        }
        combo_bluetooth     = $comboBt
        usb_details         = $usbDetails
    }
}

# ============================================================================
# (5) System Filters (NDIS), VPN/QoS Services & WLAN/Driver Events (24h vs 14d)
# ============================================================================

function Get-SystemAndFiltersAudit {
    param(
        [string]$InterfaceName,
        [string]$EgressInterfaceName = '',
        [string]$EgressInterfaceType = ''
    )

    # 1. Third-party NDIS filters
    $ndisFilters = New-Object System.Collections.Generic.List[string]
    if ($InterfaceName) {
        try {
            # Microsoft inbox Windows and Hyper-V NDIS components use reserved ms_* and vms_* ComponentID prefixes
            $msInboxRegex = '^(?i)(ms_|vms_)'
            $bindings = @(Get-NetAdapterBinding -Name $InterfaceName -IncludeHidden -ErrorAction SilentlyContinue)
            foreach ($b in $bindings) {
                if (-not $b.Enabled) { continue }
                $cid = [string]$b.ComponentID
                $dname = [string]$b.DisplayName
                if ([string]::IsNullOrWhiteSpace($cid)) { continue }
                if ($cid -notmatch $msInboxRegex) {
                    $label = if (-not [string]::IsNullOrWhiteSpace($dname)) { "$cid ($dname)" } else { $cid }
                    if (-not $ndisFilters.Contains($label)) {
                        $ndisFilters.Add($label)
                    }
                }
            }
        } catch { }
    }

    # 2. Active VPN/tunnel interfaces (routing traffic) vs installed/idle VPN/QoS background services
    $activeVpnIfaces = New-Object System.Collections.Generic.List[string]
    $vpnIfacePattern = '(?i)(WARP|Cloudflare|WireGuard|OpenVPN|Wintun|TAP-Windows|Tailscale|ZeroTier|AnyConnect|NordLynx|Mullvad|ProtonVPN|SoftEther|SEVPN|PPP|VPN|Tunnel|Hamachi|Radmin|GlobalProtect|PANGP|Forti)'
    try {
        $allRoutes = @(Get-NetRoute -ErrorAction SilentlyContinue)
        $allIps = @(Get-NetIPAddress -ErrorAction SilentlyContinue)
        $upAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        foreach ($a in $upAdapters) {
            if ($a.Name -match $vpnIfacePattern -or $a.InterfaceDescription -match $vpnIfacePattern) {
                $isEgress = (-not [string]::IsNullOrWhiteSpace($EgressInterfaceName) -and $a.Name -eq $EgressInterfaceName)
                $ifaceRoutes = @($allRoutes | Where-Object { $_.InterfaceIndex -eq $a.ifIndex })
                $hasDefaultOrSplitRoute = @($ifaceRoutes | Where-Object {
                    $_.DestinationPrefix -in @('0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '::/0', '::/1', '8000::/1')
                }).Count -gt 0
                $hasRoutableIp = @($allIps | Where-Object {
                    $_.InterfaceIndex -eq $a.ifIndex -and
                    $_.IPAddress -notmatch '^(169\.254\.|127\.|fe80:|::1$)'
                }).Count -gt 0
                $hasNonLocalRoute = @($ifaceRoutes | Where-Object {
                    $_.DestinationPrefix -notmatch '^(169\.254\.|224\.|255\.|127\.|fe80:|ff00:|::1/)' -and
                    $_.DestinationPrefix -notmatch '/(32|128)$'
                }).Count -gt 0

                if ($isEgress -or $hasDefaultOrSplitRoute -or ($hasRoutableIp -and $hasNonLocalRoute)) {
                    $label = "$($a.Name) ($($a.InterfaceDescription))"
                    if (-not $activeVpnIfaces.Contains($label)) {
                        $activeVpnIfaces.Add($label)
                    }
                }
            }
        }
    } catch { }

    if ($EgressInterfaceType -eq 'vpn_or_tunnel' -and -not [string]::IsNullOrWhiteSpace($EgressInterfaceName)) {
        $alreadyListed = @($activeVpnIfaces | Where-Object { $_ -like "$EgressInterfaceName*" }).Count -gt 0
        if (-not $alreadyListed) {
            $activeVpnIfaces.Add($EgressInterfaceName)
        }
    }

    $runningServices = New-Object System.Collections.Generic.List[string]
    $vpnSvcPattern = '(?i)^(CloudflareWARP|SEVPNCLIENT|SEVPNSERVER|OpenVPNService.*|WireGuardTunnel.*|Tailscale|ZeroTierOneService|NordVPN.*|MullvadVPN|ProtonVPN.*|vpnagent|PanGPS|FortiClient.*|Hamachi.*)$'
    $qosSvcPattern = '(?i)^(cFos.*|GameFirst.*|Killer.*|SmartByte.*|Rivet.*|Dragon.*|AsusGameFirst.*|LANManager.*)$'
    $dispVpnPattern = '(?i)(Cloudflare WARP|SoftEther VPN|WireGuard|OpenVPN|Tailscale|ZeroTier|Mullvad|Proton VPN|NordVPN|AnyConnect|GlobalProtect)'
    $dispQosPattern = '(?i)(cFosSpeed|GameFirst|Killer Network|SmartByte|Rivet Networks)'
    try {
        $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })
        foreach ($sv in $svcs) {
            $isVpn = ($sv.Name -match $vpnSvcPattern -or $sv.DisplayName -match $dispVpnPattern)
            $isQos = ($sv.Name -match $qosSvcPattern -or $sv.DisplayName -match $dispQosPattern)
            if ($isVpn -or $isQos) {
                $runningServices.Add("$($sv.Name) ($($sv.DisplayName))")
            }
        }
    } catch { }

    # 3. WLAN AutoConfig (8002, 8003, 11004, 11006) & System driver resets (5002, 5005, 5007, 10400)
    # Compare last 24h vs prior 14d baseline (non-overlapping: [now-15d, now-24h) vs [now-24h, now])
    $nowUtc = [DateTime]::UtcNow
    $cutoff24hUtc = $nowUtc.AddHours(-24)
    $cutoff15dUtc = $nowUtc.AddDays(-15)
    $startLocal = $cutoff15dUtc.ToLocalTime()

    $counts24h = [ordered]@{
        '8002'               = 0
        '8003'               = 0
        '11004'              = 0
        '11006'              = 0
        system_driver_resets = 0
    }
    $counts14d = [ordered]@{
        '8002'               = 0
        '8003'               = 0
        '11004'              = 0
        '11006'              = 0
        system_driver_resets = 0
    }
    $rssi255Detected = $false
    $handshake0x48005Detected = $false
    $samplePool = New-Object System.Collections.Generic.List[object]

    try {
        $wlanRaw = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'Microsoft-Windows-WLAN-AutoConfig/Operational'
            Id        = 8002, 8003, 11004, 11006
            StartTime = $startLocal
        } -MaxEvents 500 -ErrorAction SilentlyContinue)

        foreach ($ev in $wlanRaw) {
            $evUtc = $ev.TimeCreated.ToUniversalTime()
            $idKey = [string]$ev.Id
            if ($evUtc -ge $cutoff24hUtc) {
                if ($counts24h.Contains($idKey)) { $counts24h[$idKey]++ }
            } else {
                if ($counts14d.Contains($idKey)) { $counts14d[$idKey]++ }
            }

            $reasonCode = $null
            $rssiVal = $null
            try {
                [xml]$evXml = $ev.ToXml()
                if ($evXml -and $evXml.Event -and $evXml.Event.EventData -and $evXml.Event.EventData.Data) {
                    foreach ($node in @($evXml.Event.EventData.Data)) {
                        $nName = if ($node.Attributes -and $node.Attributes['Name']) { [string]$node.Attributes['Name'].Value } else { '' }
                        $nVal = if ($node.InnerText) { $node.InnerText.Trim() } else { '' }
                        if (-not $reasonCode -and $nName -match '(?i)^(ReasonCode|Reason|FailureReason)$' -and -not [string]::IsNullOrWhiteSpace($nVal)) {
                            $reasonCode = $nVal
                        }
                        if ($null -eq $rssiVal -and $nName -match '(?i)^RSSI$' -and $nVal -match '^-?\d+$') {
                            $rssiVal = [int]$nVal
                        }
                    }
                }
            } catch { }

            $rawMsg = if ($ev.Message) { [string]$ev.Message } else { '' }
            if ($null -ne $rssiVal -and ([math]::Abs($rssiVal) -eq 255)) {
                $rssi255Detected = $true
            } elseif ($rawMsg -match '(?i)RSSI\s*[:=]\s*-?255\b') {
                $rssi255Detected = $true
            }
            if (($reasonCode -and ($reasonCode -match '(?i)0x0*48005\b' -or $reasonCode -eq '294917')) -or
                ($rawMsg -match '(?i)(0x0*48005|294917)')) {
                $handshake0x48005Detected = $true
            }

            if ($samplePool.Count -lt 25) {
                $cleanMsg = ((Protect-FreeText -Text $rawMsg) -replace '\s+', ' ').Trim()
                if ($cleanMsg.Length -gt 200) { $cleanMsg = $cleanMsg.Substring(0, 200) + '...' }
                $samplePool.Add([ordered]@{
                    time_created = $evUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:InvCulture)
                    log          = 'WLAN-AutoConfig'
                    id           = [int]$ev.Id
                    reason_code  = $reasonCode
                    rssi         = $rssiVal
                    message      = $cleanMsg
                })
            }
        }
    } catch { }

    try {
        $sysRaw = @(Get-WinEvent -FilterHashtable @{
            LogName   = 'System'
            Id        = 5002, 5005, 5007, 10400
            StartTime = $startLocal
        } -MaxEvents 200 -ErrorAction SilentlyContinue)

        $netProvPattern = '(?i)(ndis|rtw|netwtw|iwl|mtk|qca|bcmd|wlan|netadapter|rt640|e1d|realtek|intel.*wifi|mediatek|qualcomm|athr|bcmp)'
        foreach ($ev in $sysRaw) {
            $prov = if ($ev.ProviderName) { [string]$ev.ProviderName } else { '' }
            $rawMsg = if ($ev.Message) { [string]$ev.Message } else { '' }
            if ($prov -notmatch $netProvPattern -and $rawMsg -notmatch '(?i)(network\s+interface|wireless|wi-?fi|802\.11|wlan|ndis|resetting|adaptador\s+de\s+red)') {
                continue
            }
            $evUtc = $ev.TimeCreated.ToUniversalTime()
            if ($evUtc -ge $cutoff24hUtc) {
                $counts24h.system_driver_resets++
            } else {
                $counts14d.system_driver_resets++
            }
            if ($samplePool.Count -lt 30) {
                $cleanMsg = ((Protect-FreeText -Text $rawMsg) -replace '\s+', ' ').Trim()
                if ($cleanMsg.Length -gt 200) { $cleanMsg = $cleanMsg.Substring(0, 200) + '...' }
                $samplePool.Add([ordered]@{
                    time_created = $evUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:InvCulture)
                    log          = 'System'
                    id           = [int]$ev.Id
                    reason_code  = $null
                    rssi         = $null
                    message      = $cleanMsg
                })
            }
        }
    } catch { }

    $recentSamples = @($samplePool | Sort-Object -Property { $_.time_created } -Descending | Select-Object -First 10)

    return [ordered]@{
        ndis_third_party_filters = @($ndisFilters.ToArray())
        vpn_and_tunnel           = [ordered]@{
            active_vpn_detected         = [bool]($activeVpnIfaces.Count -gt 0 -or $EgressInterfaceType -eq 'vpn_or_tunnel')
            active_interfaces           = @($activeVpnIfaces.ToArray())
            running_vpn_or_qos_services = @($runningServices.ToArray())
        }
        wlan_events              = [ordered]@{
            window_recent_hours                = 24
            window_baseline_days               = 14
            counts_24h                         = $counts24h
            counts_14d_baseline                = $counts14d
            rssi_255_crash_detected            = $rssi255Detected
            handshake_timeout_0x48005_detected = $handshake0x48005Detected
            recent_samples                     = @($recentSamples)
        }
    }
}

# ============================================================================
# (6) Sequential Idle Latency, Gateway TCP Fallback & MTU Probe
# ============================================================================

function Invoke-SequentialPing {
    param(
        [string]$Target,
        [int]$Count = 20,
        [int]$TimeoutMs = 1000,
        [int]$IntervalMs = 100,
        [int]$MaxDurationSec = 0
    )

    if ([string]::IsNullOrWhiteSpace($Target)) {
        return ConvertTo-LatencyStats -RttSamples @() -SentCount 0
    }

    $effectiveMaxSec = if ($MaxDurationSec -gt 0) {
        $MaxDurationSec
    } else {
        [math]::Max(15, [int][math]::Ceiling($Count * 1.25))
    }

    $samples = New-Object System.Collections.Generic.List[double]
    $sent = 0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        for ($i = 0; $i -lt $Count; $i++) {
            if ($i -gt 0 -and $sw.Elapsed.TotalSeconds -ge $effectiveMaxSec) {
                break
            }
            $sent++
            try {
                $reply = $ping.Send($Target, $TimeoutMs)
                if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $samples.Add([double]$reply.RoundtripTime)
                }
            } catch { }
            if ($i -lt ($Count - 1) -and $IntervalMs -gt 0) {
                if ($sw.Elapsed.TotalSeconds -ge $effectiveMaxSec) {
                    break
                }
                Start-Sleep -Milliseconds $IntervalMs
            }
        }
    } finally {
        $sw.Stop()
        $ping.Dispose()
    }

    return ConvertTo-LatencyStats -RttSamples $samples.ToArray() -SentCount $sent
}

function Invoke-GatewayTcpFallback {
    param(
        [string]$GatewayIp,
        [int]$TimeoutMs = 1500
    )
    if ([string]::IsNullOrWhiteSpace($GatewayIp)) { return $null }

    foreach ($port in @(80, 443)) {
        $times = New-Object System.Collections.Generic.List[double]
        for ($i = 0; $i -lt 3; $i++) {
            $client = New-Object System.Net.Sockets.TcpClient
            try {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                $iar = $client.BeginConnect($GatewayIp, $port, $null, $null)
                $ok = $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
                if ($ok) {
                    $client.EndConnect($iar)
                    $sw.Stop()
                    $times.Add($sw.Elapsed.TotalMilliseconds)
                } else {
                    $sw.Stop()
                }
            } catch {
                # Do not count connect failure/refused as an open port
            } finally {
                $client.Close()
            }
            if ($i -eq 0 -and $times.Count -eq 0) { break }
            Start-Sleep -Milliseconds 100
        }
        if ($times.Count -gt 0) {
            $avg = ($times | Measure-Object -Average).Average
            return [math]::Round($avg, 2)
        }
    }
    return $null
}

function Invoke-MtuProbe {
    param(
        [string]$Target,
        [int]$BaselineGatewayReceived = 0
    )
    if ([string]::IsNullOrWhiteSpace($Target)) {
        return [ordered]@{
            target                     = $null
            payload_1400_loss_pct      = $null
            payload_1472_df_loss_pct   = $null
            fragmentation_or_phy_issue = $false
        }
    }

    $ping = New-Object System.Net.NetworkInformation.Ping
    $recv1400 = 0
    $recv1472 = 0
    $probes = 3
    try {
        $buf1400 = New-Object byte[] 1400
        $opts1400 = New-Object System.Net.NetworkInformation.PingOptions(64, $false)
        for ($i = 0; $i -lt $probes; $i++) {
            try {
                $rep = $ping.Send($Target, 1500, $buf1400, $opts1400)
                if ($rep.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $recv1400++ }
            } catch { }
            if ($i -lt ($probes - 1)) { Start-Sleep -Milliseconds 100 }
        }

        $buf1472 = New-Object byte[] 1472
        $opts1472 = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
        for ($i = 0; $i -lt $probes; $i++) {
            try {
                $rep = $ping.Send($Target, 1500, $buf1472, $opts1472)
                if ($rep.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $recv1472++ }
            } catch { }
            if ($i -lt ($probes - 1)) { Start-Sleep -Milliseconds 100 }
        }
    } finally {
        $ping.Dispose()
    }

    $loss1400 = [math]::Round((($probes - $recv1400) / [double]$probes) * 100.0, 2)
    $loss1472 = [math]::Round((($probes - $recv1472) / [double]$probes) * 100.0, 2)

    $fragOrPhy = $false
    if ($recv1400 -gt 0 -and $loss1472 -gt $loss1400) {
        $fragOrPhy = $true
    } elseif ($BaselineGatewayReceived -gt 0 -and ($loss1400 -ge 50.0 -or $loss1472 -ge 50.0)) {
        $fragOrPhy = $true
    }

    return [ordered]@{
        target                     = Protect-IpAddress -Ip $Target
        payload_1400_loss_pct      = $loss1400
        payload_1472_df_loss_pct   = $loss1472
        fragmentation_or_phy_issue = $fragOrPhy
    }
}

# ============================================================================
# (7) Uncached Random-Subdomain DNS Benchmark (Direct UDP RFC 1035 + Fallback)
# ============================================================================

function Measure-UncachedDnsUdpQuery {
    param(
        [string]$ServerIp,
        [string]$DomainName,
        [int]$TimeoutMs = 2500
    )

    $udp = $null
    try {
        $txBytes = New-Object byte[] 2
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($txBytes) } finally { $rng.Dispose() }

        $ms = New-Object System.IO.MemoryStream
        try {
            # RFC 1035 Header: ID(2), Flags=0x0100(RD), QDCOUNT=1, AN=0, NS=0, AR=0
            $header = [byte[]]@($txBytes[0], $txBytes[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
            $ms.Write($header, 0, $header.Length)
            foreach ($label in $DomainName.Split('.')) {
                $lb = [System.Text.Encoding]::ASCII.GetBytes($label)
                $ms.WriteByte([byte]$lb.Length)
                $ms.Write($lb, 0, $lb.Length)
            }
            $ms.WriteByte(0x00)
            # QTYPE = A (1), QCLASS = IN (1)
            $tail = [byte[]]@(0x00, 0x01, 0x00, 0x01)
            $ms.Write($tail, 0, $tail.Length)
            $queryPacket = $ms.ToArray()
        } finally {
            $ms.Dispose()
        }

        [System.Net.IPAddress]$ipObj = $null
        if (-not [System.Net.IPAddress]::TryParse($ServerIp, [ref]$ipObj)) {
            return $null
        }

        $udp = New-Object System.Net.Sockets.UdpClient($ipObj.AddressFamily)
        $udp.Client.SendTimeout = $TimeoutMs
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $remoteEp = New-Object System.Net.IPEndPoint($ipObj, 53)

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = $udp.Send($queryPacket, $queryPacket.Length, $remoteEp)
        $recvEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $resp = $udp.Receive([ref]$recvEp)
        $sw.Stop()

        if ($resp -and $resp.Length -ge 12 -and $resp[0] -eq $txBytes[0] -and $resp[1] -eq $txBytes[1]) {
            $isResponse = (($resp[2] -band 0x80) -ne 0)
            $rcode = ($resp[3] -band 0x0F)
            # Accept NOERROR (0) and authoritative NXDOMAIN (3) as valid uncached DNS responses
            if ($isResponse -and ($rcode -eq 0 -or $rcode -eq 3)) {
                return [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            }
        }
    } catch {
        return $null
    } finally {
        if ($udp) { $udp.Close() }
    }
    return $null
}

function Get-DnsLatencyAudit {
    param(
        [string]$InterfaceName,
        [string]$GatewayIp,
        [int]$QueriesPerServer = 3,
        [int]$MaxConsecutiveErrors = 2,
        [int]$MaxSecondsPerServer = 6,
        [bool]$WanUnreachable = $false
    )

    $configured = @()
    try {
        if ($InterfaceName) {
            $dnsInfo = Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($dnsInfo -and $dnsInfo.ServerAddresses) {
                $configured = @($dnsInfo.ServerAddresses)
            }
        }
    } catch { }

    $targets = New-Object System.Collections.Generic.List[object]
    $seenIps = New-Object 'System.Collections.Generic.HashSet[string]'

    if ($configured.Count -gt 0) {
        $sysIp = [string]$configured[0]
        $sysLabel = if ($GatewayIp -and $sysIp -eq $GatewayIp) { 'System/Gateway' } else { 'System DNS' }
        if ($seenIps.Add($sysIp)) {
            $targets.Add([ordered]@{ name = $sysLabel; ip = $sysIp })
        }
    }
    if ($seenIps.Add('1.1.1.1')) {
        $targets.Add([ordered]@{ name = 'Cloudflare'; ip = '1.1.1.1' })
    }
    if ($seenIps.Add('8.8.8.8')) {
        $targets.Add([ordered]@{ name = 'Google'; ip = '8.8.8.8' })
    }
    if ($GatewayIp -and $seenIps.Add($GatewayIp)) {
        $targets.Add([ordered]@{ name = 'Gateway'; ip = $GatewayIp })
    }

    $effectiveQueries = if ($WanUnreachable) { 1 } else { $QueriesPerServer }
    $resolvers = New-Object System.Collections.Generic.List[object]

    foreach ($t in $targets) {
        $times = New-Object System.Collections.Generic.List[double]
        $failures = 0
        $consecutiveErrors = 0
        $serverSw = [System.Diagnostics.Stopwatch]::StartNew()
        for ($q = 0; $q -lt $effectiveQueries; $q++) {
            $nonce = [guid]::NewGuid().ToString('N').Substring(0, 10)
            $randDomain = "wfa-$nonce.cloudflare.com"
            $ms = $null

            # Uncached random-subdomain DNS query (counting authoritative NXDOMAIN as valid uncached latency)
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $null = Resolve-DnsName -Name $randDomain -Type A -DnsOnly -NoHostsFile -QuickTimeout -Server $t.ip -ErrorAction Stop
                $sw.Stop()
                $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            } catch {
                $sw.Stop()
                if ($_.FullyQualifiedErrorId -match 'DNS_ERROR_RCODE_NAME_ERROR') {
                    $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
                }
            }

            if ($null -ne $ms) {
                $times.Add([double]$ms)
                $consecutiveErrors = 0
            } else {
                $failures++
                $consecutiveErrors++
            }
            if ($times.Count -eq 0 -and ($consecutiveErrors -ge $MaxConsecutiveErrors -or $serverSw.Elapsed.TotalSeconds -ge $MaxSecondsPerServer)) {
                break
            }
            if ($q -lt ($effectiveQueries - 1)) {
                Start-Sleep -Milliseconds 80
            }
        }
        $serverSw.Stop()

        if ($times.Count -gt 0) {
            $m = $times | Measure-Object -Minimum -Maximum -Average
            $resolvers.Add([ordered]@{
                name     = $t.name
                ip       = Protect-IpAddress -Ip $t.ip
                avg_ms   = [math]::Round($m.Average, 2)
                min_ms   = [math]::Round($m.Minimum, 2)
                max_ms   = [math]::Round($m.Maximum, 2)
                failures = $failures
            })
        } else {
            $resolvers.Add([ordered]@{
                name     = $t.name
                ip       = Protect-IpAddress -Ip $t.ip
                avg_ms   = $null
                min_ms   = $null
                max_ms   = $null
                failures = $failures
            })
        }
    }

    $arr = @($resolvers.ToArray())
    return [ordered]@{
        uncached_random_subdomain = $true
        resolvers                 = $arr
        results                   = $arr
    }
}

# ============================================================================
# (8) Sequential Duration-Bounded Load Test (curl.exe primary DL & UL)
#     with Parallel ICMP Probing ONLY During Active Transfer
# ============================================================================

function Start-BackgroundPingProbe {
    param([string]$Target)

    $state = [hashtable]::Synchronized(@{
        Stop    = $false
        Sent    = 0
        Samples = New-Object System.Collections.Generic.List[double]
    })

    if ([string]::IsNullOrWhiteSpace($Target)) {
        return [ordered]@{ PowerShell = $null; Handle = $null; State = $state }
    }

    $ps = [powershell]::Create()
    $null = $ps.AddScript({
        param($TargetIp, $SyncState)
        $p = New-Object System.Net.NetworkInformation.Ping
        try {
            while (-not $SyncState.Stop) {
                $SyncState.Sent++
                try {
                    $r = $p.Send($TargetIp, 1000)
                    if ($r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                        $SyncState.Samples.Add([double]$r.RoundtripTime)
                    }
                } catch { }
                Start-Sleep -Milliseconds 150
            }
        } finally {
            $p.Dispose()
        }
    }).AddArgument($Target).AddArgument($state)

    $handle = $ps.BeginInvoke()
    return [ordered]@{ PowerShell = $ps; Handle = $handle; State = $state }
}

function Stop-BackgroundPingProbe {
    param($Probe)
    if ($Probe -and $Probe.PowerShell) {
        $Probe.State.Stop = $true
        try {
            if ($Probe.Handle -and $Probe.Handle.AsyncWaitHandle) {
                $completed = $Probe.Handle.AsyncWaitHandle.WaitOne(3000)
                if (-not $completed) {
                    $Probe.PowerShell.Stop()
                }
            }
            $Probe.PowerShell.EndInvoke($Probe.Handle)
        } catch { }
        $Probe.PowerShell.Dispose()
    }
    return ConvertTo-LatencyStats -RttSamples $Probe.State.Samples.ToArray() -SentCount $Probe.State.Sent
}

function Enable-ModernTlsProtocols {
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        try {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 12288
        } catch { }
    } catch { }
}

function Invoke-CloudflareDownload {
    param(
        [string]$Url = '',
        [int64]$Bytes = 104857600,
        [int]$TargetDurationSec = 8,
        [int]$ConnectTimeoutSec = 8,
        [int]$MaxTimeSec = 30,
        [int]$StreamCount = 4
    )

    if ([string]::IsNullOrWhiteSpace($Url)) {
        $Url = "https://speed.cloudflare.com/__down?bytes=$Bytes"
    }
    $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'
    $referer = 'https://speed.cloudflare.com/'
    $hardCapSec = [math]::Min($MaxTimeSec, [math]::Max(($TargetDurationSec + 10), 25))
    $maxIterations = 24
    $streams = [math]::Max(1, [math]::Min(8, $StreamCount))

    # Primary engine: curl.exe
    $curlCmd = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($curlCmd) {
        $curlExePath = if ($curlCmd.PSObject.Properties['Source']) { [string]$curlCmd.Source } else { '' }
        $hasRealCurlExe = (-not [string]::IsNullOrWhiteSpace($curlExePath) -and (Test-Path -LiteralPath $curlExePath -PathType Leaf))

        if ($hasRealCurlExe) {
            # Multi-stream wall-clock bounded curl.exe engine saturates high-speed links and avoids
            # single-stream Windows Schannel HTTP/1.1 stalls while capping cleanly on slow links.
            $streamUrl = $Url
            if ($streamUrl -match '^https://speed\.cloudflare\.com/__down\?bytes=\d+$') {
                $streamUrl = 'https://speed.cloudflare.com/__down?bytes=25000000'
            }
            $safeUrl = $streamUrl -replace '"', '\"'
            [int64]$totalBytes = 0
            $lastError = $null
            $fatalHttpError = $false
            $totalSpawns = 0
            $maxSpawns = $maxIterations * $streams
            $activeWorkers = New-Object System.Collections.Generic.List[object]
            $overallSw = [System.Diagnostics.Stopwatch]::StartNew()

            $startDlWorker = {
                param([int]$remSec)
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $curlExePath
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $psi.Arguments = "-sS -L -o NUL -A `"$ua`" -H `"Referer: $referer`" --connect-timeout $ConnectTimeoutSec --max-time $remSec --speed-time 4 --speed-limit 1024 -w `"`n%{http_code}|%{size_download}|%{time_total}|%{speed_download}`" `"$safeUrl`""
                $proc = [System.Diagnostics.Process]::Start($psi)
                return [pscustomobject]@{
                    Proc = $proc
                    Out  = $proc.StandardOutput.ReadToEndAsync()
                    Err  = $proc.StandardError.ReadToEndAsync()
                }
            }

            $collectDlWorker = {
                param($w)
                $exitCode = 0
                $stdoutText = ''
                $stderrText = ''
                try { $exitCode = [int]$w.Proc.ExitCode } catch { $exitCode = 28 }
                try { $stdoutText = $w.Out.GetAwaiter().GetResult() } catch { }
                try { $stderrText = $w.Err.GetAwaiter().GetResult() } catch { }

                $outLines = @($stdoutText -split "`r?`n")
                $statsLine4 = $outLines | Where-Object { $_ -match '^\s*\d{3}\|\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1
                $statsLine3 = $outLines | Where-Object { $_ -match '^\s*\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1

                $chunkBytes = [int64]0
                $httpCode = 0
                if ($statsLine4) {
                    $parts = $statsLine4.Trim().Split('|')
                    $httpCode = [int]$parts[0]
                    [double]$pBytes = 0
                    if ([double]::TryParse(($parts[1] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pBytes)) { $chunkBytes = [int64]$pBytes }
                } elseif ($statsLine3) {
                    $parts = $statsLine3.Trim().Split('|')
                    [double]$pBytes = 0
                    if ([double]::TryParse(($parts[0] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pBytes)) { $chunkBytes = [int64]$pBytes }
                }

                $errMsg = $null
                $isFatal = $false
                if ($httpCode -ge 400) {
                    $errMsg = "HTTP $httpCode from download endpoint"
                    $isFatal = $true
                } elseif ($chunkBytes -le 0 -and $exitCode -ne 0) {
                    $cleanErr = if ($stderrText) { ($stderrText -replace '\s+', ' ').Trim() } else { '' }
                    $errMsg = if (-not [string]::IsNullOrWhiteSpace($cleanErr)) { $cleanErr } else { "curl.exe download failed (exit code $exitCode, HTTP $httpCode)" }
                }

                return [pscustomobject]@{
                    Bytes   = if ($httpCode -lt 400 -and ($exitCode -eq 0 -or $exitCode -eq 28)) { $chunkBytes } else { [int64]0 }
                    Error   = $errMsg
                    IsFatal = $isFatal
                }
            }

            try {
                for ($i = 0; $i -lt $streams; $i++) {
                    $activeWorkers.Add((& $startDlWorker $TargetDurationSec))
                    $totalSpawns++
                }

                while ($overallSw.Elapsed.TotalSeconds -lt $TargetDurationSec -and $activeWorkers.Count -gt 0) {
                    Start-Sleep -Milliseconds 50
                    for ($i = $activeWorkers.Count - 1; $i -ge 0; $i--) {
                        $w = $activeWorkers[$i]
                        if ($w.Proc.HasExited) {
                            $res = & $collectDlWorker $w
                            try { $w.Proc.Dispose() } catch { }
                            $activeWorkers.RemoveAt($i)

                            if ($res.Bytes -gt 0) { $totalBytes += $res.Bytes }
                            if ($res.Error) { $lastError = $res.Error }
                            if ($res.IsFatal) { $fatalHttpError = $true }

                            $elapsedNow = $overallSw.Elapsed.TotalSeconds
                            if (-not $fatalHttpError -and $elapsedNow -lt ($TargetDurationSec - 0.3) -and $elapsedNow -lt $hardCapSec -and $totalSpawns -lt $maxSpawns) {
                                $remSec = [int][math]::Max(2, [math]::Ceiling($TargetDurationSec - $elapsedNow))
                                $activeWorkers.Add((& $startDlWorker $remSec))
                                $totalSpawns++
                            }
                        }
                    }
                }

                # Allow in-flight workers to exit cleanly at --max-time to emit -w stats, then kill stragglers
                foreach ($w in $activeWorkers) {
                    if (-not $w.Proc.HasExited) { $null = $w.Proc.WaitForExit(1500) }
                    if (-not $w.Proc.HasExited) { try { $w.Proc.Kill() } catch { } }
                    $res = & $collectDlWorker $w
                    if ($res.Bytes -gt 0) { $totalBytes += $res.Bytes }
                    if ($res.Error -and -not $lastError) { $lastError = $res.Error }
                }
            } catch {
                $lastError = $_.Exception.Message
            } finally {
                foreach ($w in $activeWorkers) {
                    try { if (-not $w.Proc.HasExited) { $w.Proc.Kill() } } catch { }
                    try { $w.Proc.Dispose() } catch { }
                }
                $overallSw.Stop()
            }

            $wallSec = [math]::Max(0.05, $overallSw.Elapsed.TotalSeconds)
            if ($totalBytes -gt 0) {
                $mbps = [math]::Round((($totalBytes * 8.0) / $wallSec) / 1000000.0, 2)
                return [ordered]@{
                    tool            = 'curl.exe'
                    bytes           = $totalBytes
                    duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                    throughput_mbps = $mbps
                    error           = $null
                }
            }
            return [ordered]@{
                tool            = 'curl.exe'
                bytes           = 0
                duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                throughput_mbps = $null
                error           = if ($lastError) { $lastError } else { 'Download transferred 0 bytes' }
            }
        }

        # Fallback path for mocked curl.exe functions (e.g. unit test harness without .Source)
        [int64]$totalBytes = 0
        [double]$activeTransferSec = 0.0
        $lastError = $null
        $overallSw = [System.Diagnostics.Stopwatch]::StartNew()
        $prevEap = $ErrorActionPreference

        try {
            $ErrorActionPreference = 'Continue'
            for ($iter = 0; $iter -lt $maxIterations; $iter++) {
                $elapsed = $overallSw.Elapsed.TotalSeconds
                if ($iter -gt 0 -and $elapsed -ge $TargetDurationSec) { break }
                if ($elapsed -ge $hardCapSec) { break }

                $remBudget = [int][math]::Ceiling($hardCapSec - $elapsed)
                # Bound single chunk to TargetDurationSec + 2 so slow links finish cleanly near target duration
                $iterMaxTime = [math]::Max(3, [math]::Min($remBudget, ($TargetDurationSec + 2)))
                if ($iter -gt 0) {
                    $remTarget = [int][math]::Ceiling(($TargetDurationSec + 2) - $elapsed)
                    $iterMaxTime = [math]::Max(3, [math]::Min($remBudget, $remTarget))
                }

                $rawOut = @(& curl.exe -sS -L -o NUL `
                    -A $ua `
                    -H "Referer: $referer" `
                    --connect-timeout $ConnectTimeoutSec `
                    --max-time $iterMaxTime `
                    --speed-time 8 `
                    --speed-limit 1024 `
                    -w "`n%{http_code}|%{size_download}|%{time_total}|%{speed_download}" `
                    $Url 2>&1)
                $exitCode = $LASTEXITCODE
                $lines = @($rawOut | ForEach-Object { [string]$_ })
                $statsLine4 = $lines | Where-Object { $_ -match '^\s*\d{3}\|\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1
                $statsLine3 = $lines | Where-Object { $_ -match '^\s*\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1

                $chunkBytes = [int64]0
                $chunkSec = 0.0
                $httpCode = 0
                if ($statsLine4) {
                    $parts = $statsLine4.Trim().Split('|')
                    $httpCode = [int]$parts[0]
                    [double]$pBytes = 0; [double]$pSec = 0
                    if ([double]::TryParse(($parts[1] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pBytes)) { $chunkBytes = [int64]$pBytes }
                    if ([double]::TryParse(($parts[2] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pSec)) { $chunkSec = $pSec }
                } elseif ($statsLine3) {
                    $parts = $statsLine3.Trim().Split('|')
                    [double]$pBytes = 0; [double]$pSec = 0
                    if ([double]::TryParse(($parts[0] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pBytes)) { $chunkBytes = [int64]$pBytes }
                    if ([double]::TryParse(($parts[1] -replace ',', '.'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$pSec)) { $chunkSec = $pSec }
                }

                if ($httpCode -ge 400) {
                    $lastError = "HTTP $httpCode from download endpoint"
                    break
                }

                # Exit 0 (completed) or Exit 28 (duration cap reached with bytes transferred)
                if ($chunkBytes -gt 0 -and $chunkSec -gt 0 -and ($exitCode -eq 0 -or $exitCode -eq 28)) {
                    $totalBytes += $chunkBytes
                    $activeTransferSec += $chunkSec
                    if ($exitCode -eq 28) { break }
                } else {
                    $errLines = @($lines | Where-Object {
                        $_ -notmatch '^\s*\d{3}\|\d+\|[0-9.,]+\|[0-9.,]+\s*$' -and
                        $_ -notmatch '^\s*\d+\|[0-9.,]+\|[0-9.,]+\s*$' -and
                        -not [string]::IsNullOrWhiteSpace($_)
                    })
                    $lastError = if ($errLines.Count -gt 0) { ($errLines -join ' ').Trim() } else { "curl.exe download failed (exit code $exitCode, HTTP $httpCode)" }
                    break
                }
            }
        } catch {
            $lastError = $_.Exception.Message
        } finally {
            $overallSw.Stop()
            $ErrorActionPreference = $prevEap
        }

        if ($totalBytes -gt 0 -and $activeTransferSec -gt 0) {
            $mbps = [math]::Round((($totalBytes * 8.0) / $activeTransferSec) / 1000000.0, 2)
            return [ordered]@{
                tool            = 'curl.exe'
                bytes           = $totalBytes
                duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                throughput_mbps = $mbps
                error           = $lastError
            }
        }
        return [ordered]@{
            tool            = 'curl.exe'
            bytes           = 0
            duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
            throughput_mbps = $null
            error           = if ($lastError) { $lastError } else { 'Download transferred 0 bytes' }
        }
    }

    # Fallback: .NET HttpClient (ONLY when curl.exe is not installed)
    Enable-ModernTlsProtocols
    [int64]$totalRead = 0
    $overallSw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastError = $null
    try {
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
        $client = New-Object System.Net.Http.HttpClient
        $client.Timeout = [TimeSpan]::FromSeconds($hardCapSec)
        $client.DefaultRequestHeaders.Add('User-Agent', $ua)
        $client.DefaultRequestHeaders.Add('Referer', $referer)
        $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TargetDurationSec + 2))
        try {
            $buffer = New-Object byte[] 65536
            for ($iter = 0; $iter -lt $maxIterations; $iter++) {
                if ($overallSw.Elapsed.TotalSeconds -ge $TargetDurationSec) { break }
                $resp = $client.GetAsync($Url, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cts.Token).GetAwaiter().GetResult()
                $resp.EnsureSuccessStatusCode() | Out-Null
                $stream = $resp.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                [int64]$iterBytes = 0
                try {
                    while ($true) {
                        $read = $stream.ReadAsync($buffer, 0, $buffer.Length, $cts.Token).GetAwaiter().GetResult()
                        if ($read -le 0) { break }
                        $totalRead += $read
                        $iterBytes += $read
                        if ($overallSw.Elapsed.TotalSeconds -ge ($TargetDurationSec + 1)) { break }
                    }
                } catch [System.OperationCanceledException] {
                    break
                } finally {
                    $stream.Dispose()
                }
                if ($iterBytes -le 0) { break }
            }
        } finally {
            $cts.Dispose()
            $client.Dispose()
        }
    } catch {
        $lastError = $_.Exception.Message
    } finally {
        $overallSw.Stop()
    }

    if ($totalRead -gt 0) {
        $sec = [math]::Max($overallSw.Elapsed.TotalSeconds, 0.001)
        return [ordered]@{
            tool            = '.NET HttpClient'
            bytes           = $totalRead
            duration_sec    = [math]::Round($sec, 3)
            throughput_mbps = [math]::Round((($totalRead * 8.0) / $sec) / 1000000.0, 2)
            error           = $lastError
        }
    }
    return [ordered]@{
        tool            = '.NET HttpClient'
        bytes           = 0
        duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
        throughput_mbps = $null
        error           = if ($lastError) { $lastError } else { 'Download transferred 0 bytes' }
    }
}

function Invoke-CurlUploadChunk {
    param(
        [string]$CurlPath,
        [string]$Url,
        [byte[]]$Payload,
        [string]$UserAgent,
        [string]$Referer,
        [int]$ConnectTimeoutSec,
        [int]$MaxTimeSec
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $CurlPath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $safeUrl = $Url -replace '"', '\"'
    $psi.Arguments = "-sS -L -o NUL -X POST -H `"Content-Type: application/octet-stream`" -H `"Expect:`" -H `"Transfer-Encoding: chunked`" -A `"$UserAgent`" -H `"Referer: $Referer`" --connect-timeout $ConnectTimeoutSec --max-time $MaxTimeSec --speed-time 8 --speed-limit 1024 --data-binary @- -w `"`n%{http_code}|%{size_upload}|%{time_total}|%{speed_upload}`" `"$safeUrl`""

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        $null = $proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        # Stream payload in-memory to curl stdin (zero temp files on disk)
        try {
            $inStream = $proc.StandardInput.BaseStream
            $sliceSize = 1048576
            $offset = 0
            while ($offset -lt $Payload.Length -and -not $proc.HasExited) {
                $count = [math]::Min($sliceSize, $Payload.Length - $offset)
                $inStream.Write($Payload, $offset, $count)
                $offset += $count
            }
            $inStream.Flush()
        } catch {
            # Pipe may close early if curl exited/timed out
        } finally {
            try { $proc.StandardInput.Close() } catch { }
        }

        $exited = $proc.WaitForExit(($MaxTimeSec + 5) * 1000)
        if (-not $exited) {
            try { $proc.Kill() } catch { }
        }
        $exitCode = if ($exited) { $proc.ExitCode } else { 28 }
        $stdoutText = ''
        $stderrText = ''
        try { $stdoutText = $stdoutTask.GetAwaiter().GetResult() } catch { }
        try { $stderrText = $stderrTask.GetAwaiter().GetResult() } catch { }

        return [ordered]@{
            exit_code = $exitCode
            stdout    = $stdoutText
            stderr    = $stderrText
        }
    } finally {
        $proc.Dispose()
    }
}

function Invoke-CloudflareUpload {
    param(
        [string]$Url = 'https://speed.cloudflare.com/__up',
        [int]$Bytes = 8388608,
        [int]$TargetDurationSec = 8,
        [int]$ConnectTimeoutSec = 8,
        [int]$MaxTimeSec = 30,
        [int]$StreamCount = 4
    )

    $ua = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36'
    $referer = 'https://speed.cloudflare.com/'
    $hardCapSec = [math]::Min($MaxTimeSec, [math]::Max(($TargetDurationSec + 10), 25))
    $chunkSizeBytes = $Bytes # 8 MB default shared in-memory payload per stream chunk
    $maxIterations = 40
    $streams = [math]::Max(1, [math]::Min(8, $StreamCount))

    # Primary engine: curl.exe
    $curlCmd = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($curlCmd) {
        $curlExePath = if ($curlCmd.PSObject.Properties['Source']) { [string]$curlCmd.Source } else { '' }
        $hasRealCurlExe = (-not [string]::IsNullOrWhiteSpace($curlExePath) -and (Test-Path -LiteralPath $curlExePath -PathType Leaf))

        if ($hasRealCurlExe) {
            # Multi-stream chunked-POST curl.exe engine streams in-memory bytes immediately
            # via WriteAsync (zero temp files) and saturates high-speed uplinks cleanly.
            $payload = New-Object byte[] $chunkSizeBytes
            $safeUrl = $Url -replace '"', '\"'
            [int64]$totalBytes = 0
            $lastError = $null
            $fatalHttpError = $false
            $totalSpawns = 0
            $maxSpawns = $maxIterations * $streams
            $activeWorkers = New-Object System.Collections.Generic.List[object]
            $overallSw = [System.Diagnostics.Stopwatch]::StartNew()

            $startUlWorker = {
                param([int]$remSec)
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $curlExePath
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $psi.RedirectStandardInput = $true
                $psi.RedirectStandardOutput = $true
                $psi.RedirectStandardError = $true
                $psi.Arguments = "-sS -L -o NUL -X POST -H `"Content-Type: application/octet-stream`" -H `"Expect:`" -H `"Transfer-Encoding: chunked`" -A `"$ua`" -H `"Referer: $referer`" --connect-timeout $ConnectTimeoutSec --max-time $remSec --speed-time 4 --speed-limit 1024 --data-binary @- -w `"`n%{http_code}|%{size_upload}|%{time_total}|%{speed_upload}`" `"$safeUrl`""
                $proc = [System.Diagnostics.Process]::Start($psi)
                $outTask = $proc.StandardOutput.ReadToEndAsync()
                $errTask = $proc.StandardError.ReadToEndAsync()
                $writeTask = $proc.StandardInput.BaseStream.WriteAsync($payload, 0, $payload.Length)
                return [pscustomobject]@{
                    Proc   = $proc
                    Out    = $outTask
                    Err    = $errTask
                    Write  = $writeTask
                    Closed = $false
                }
            }

            $collectUlWorker = {
                param($w)
                $exitCode = 0
                $stdoutText = ''
                $stderrText = ''
                try { $exitCode = [int]$w.Proc.ExitCode } catch { $exitCode = 28 }
                try { $stdoutText = $w.Out.GetAwaiter().GetResult() } catch { }
                try { $stderrText = $w.Err.GetAwaiter().GetResult() } catch { }

                $outLines = @($stdoutText -split "`r?`n")
                $statsLine = $outLines | Where-Object { $_ -match '^\s*\d{3}\|\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1

                $chunkBytes = [int64]0
                $httpCode = 0
                if ($statsLine) {
                    $parts = $statsLine.Trim().Split('|')
                    $httpCode = [int]$parts[0]
                    $pBytes = Parse-InvariantDouble -Text $parts[1]
                    if ($null -ne $pBytes) { $chunkBytes = [int64]$pBytes }
                }

                $errMsg = $null
                $isFatal = $false
                if ($httpCode -ge 400) {
                    $errMsg = "HTTP $httpCode from upload endpoint"
                    $isFatal = $true
                } elseif ($chunkBytes -le 0 -and $exitCode -ne 0) {
                    $cleanErr = if ($stderrText) { ($stderrText -replace '\s+', ' ').Trim() } else { '' }
                    $errMsg = if (-not [string]::IsNullOrWhiteSpace($cleanErr)) { $cleanErr } else { "curl.exe upload failed (exit code $exitCode, HTTP $httpCode)" }
                }

                return [pscustomobject]@{
                    Bytes   = if ($httpCode -lt 400 -and ($exitCode -eq 0 -or $exitCode -eq 28)) { $chunkBytes } else { [int64]0 }
                    Error   = $errMsg
                    IsFatal = $isFatal
                }
            }

            try {
                for ($i = 0; $i -lt $streams; $i++) {
                    $activeWorkers.Add((& $startUlWorker $TargetDurationSec))
                    $totalSpawns++
                }

                while ($overallSw.Elapsed.TotalSeconds -lt $TargetDurationSec -and $activeWorkers.Count -gt 0) {
                    Start-Sleep -Milliseconds 50
                    for ($i = $activeWorkers.Count - 1; $i -ge 0; $i--) {
                        $w = $activeWorkers[$i]
                        if (-not $w.Closed -and $w.Write.IsCompleted) {
                            try { $w.Proc.StandardInput.Close() } catch { }
                            $w.Closed = $true
                        }
                        if ($w.Proc.HasExited) {
                            $res = & $collectUlWorker $w
                            try { $w.Proc.Dispose() } catch { }
                            $activeWorkers.RemoveAt($i)

                            if ($res.Bytes -gt 0) { $totalBytes += $res.Bytes }
                            if ($res.Error) { $lastError = $res.Error }
                            if ($res.IsFatal) { $fatalHttpError = $true }

                            $elapsedNow = $overallSw.Elapsed.TotalSeconds
                            if (-not $fatalHttpError -and $elapsedNow -lt ($TargetDurationSec - 0.5) -and $elapsedNow -lt $hardCapSec -and $totalSpawns -lt $maxSpawns) {
                                $remSec = [int][math]::Max(2, [math]::Ceiling($TargetDurationSec - $elapsedNow))
                                $activeWorkers.Add((& $startUlWorker $remSec))
                                $totalSpawns++
                            }
                        }
                    }
                }

                foreach ($w in $activeWorkers) {
                    if (-not $w.Closed) {
                        try { $w.Proc.StandardInput.Close() } catch { }
                        $w.Closed = $true
                    }
                    if (-not $w.Proc.HasExited) { $null = $w.Proc.WaitForExit(1500) }
                    if (-not $w.Proc.HasExited) { try { $w.Proc.Kill() } catch { } }
                    $res = & $collectUlWorker $w
                    if ($res.Bytes -gt 0) { $totalBytes += $res.Bytes }
                    if ($res.Error -and -not $lastError) { $lastError = $res.Error }
                }
            } catch {
                $lastError = $_.Exception.Message
            } finally {
                foreach ($w in $activeWorkers) {
                    try { if (-not $w.Closed) { $w.Proc.StandardInput.Close() } } catch { }
                    try { if (-not $w.Proc.HasExited) { $w.Proc.Kill() } } catch { }
                    try { $w.Proc.Dispose() } catch { }
                }
                $overallSw.Stop()
            }

            $wallSec = [math]::Max(0.05, $overallSw.Elapsed.TotalSeconds)
            if ($totalBytes -gt 0) {
                $mbps = [math]::Round((($totalBytes * 8.0) / $wallSec) / 1000000.0, 2)
                return [ordered]@{
                    tool            = 'curl.exe'
                    bytes           = $totalBytes
                    duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                    throughput_mbps = $mbps
                    error           = $null
                }
            }
            return [ordered]@{
                tool            = 'curl.exe'
                bytes           = 0
                duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                throughput_mbps = $null
                error           = if ($lastError) { $lastError } else { 'Upload transferred 0 bytes' }
            }
        }

        $payload = New-Object byte[] $chunkSizeBytes
        [int64]$totalBytes = 0
        [double]$activeTransferSec = 0.0
        $lastError = $null
        $overallSw = [System.Diagnostics.Stopwatch]::StartNew()

        try {
            for ($iter = 0; $iter -lt $maxIterations; $iter++) {
                $elapsed = $overallSw.Elapsed.TotalSeconds
                if ($iter -gt 0 -and $elapsed -ge $TargetDurationSec) { break }
                if ($elapsed -ge $hardCapSec) { break }

                $remBudget = [int][math]::Ceiling($hardCapSec - $elapsed)
                $iterMaxTime = [math]::Max(3, [math]::Min($remBudget, ($TargetDurationSec + 2)))
                if ($iter -gt 0) {
                    $remTarget = [int][math]::Ceiling(($TargetDurationSec + 2) - $elapsed)
                    $iterMaxTime = [math]::Max(3, [math]::Min($remBudget, $remTarget))
                }

                $res = Invoke-CurlUploadChunk `
                    -CurlPath $curlCmd.Source `
                    -Url $Url `
                    -Payload $payload `
                    -UserAgent $ua `
                    -Referer $referer `
                    -ConnectTimeoutSec $ConnectTimeoutSec `
                    -MaxTimeSec $iterMaxTime

                $exitCode = [int]$res.exit_code
                $outLines = @($res.stdout -split "`r?`n")
                $statsLine = $outLines | Where-Object { $_ -match '^\s*\d{3}\|\d+\|[0-9.,]+\|[0-9.,]+\s*$' } | Select-Object -Last 1

                $chunkBytes = [int64]0
                $chunkSec = 0.0
                $httpCode = 0
                if ($statsLine) {
                    $parts = $statsLine.Trim().Split('|')
                    $httpCode = [int]$parts[0]
                    $chunkBytes = [int64][double](Parse-InvariantDouble -Text $parts[1])
                    $pSec = Parse-InvariantDouble -Text $parts[2]
                    if ($null -ne $pSec) { $chunkSec = $pSec }
                }

                if ($httpCode -ge 400) {
                    $lastError = "HTTP $httpCode from upload endpoint"
                    break
                }

                if ($chunkBytes -gt 0 -and $chunkSec -gt 0 -and ($exitCode -eq 0 -or $exitCode -eq 28)) {
                    $totalBytes += $chunkBytes
                    $activeTransferSec += $chunkSec
                    if ($exitCode -eq 28) { break }
                } else {
                    $errText = if ($res.stderr) { ($res.stderr -replace '\s+', ' ').Trim() } else { '' }
                    $lastError = if (-not [string]::IsNullOrWhiteSpace($errText)) {
                        $errText
                    } else {
                        "curl.exe upload failed (exit code $exitCode, HTTP $httpCode)"
                    }
                    break
                }
            }
        } catch {
            $lastError = $_.Exception.Message
        } finally {
            $overallSw.Stop()
        }

        if ($totalBytes -gt 0 -and $activeTransferSec -gt 0) {
            $mbps = [math]::Round((($totalBytes * 8.0) / $activeTransferSec) / 1000000.0, 2)
            return [ordered]@{
                tool            = 'curl.exe'
                bytes           = $totalBytes
                duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
                throughput_mbps = $mbps
                error           = $lastError
            }
        }
        return [ordered]@{
            tool            = 'curl.exe'
            bytes           = 0
            duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
            throughput_mbps = $null
            error           = if ($lastError) { $lastError } else { 'Upload transferred 0 bytes' }
        }
    }

    # Fallback: .NET HttpClient (ONLY when curl.exe is not installed)
    Enable-ModernTlsProtocols
    [int64]$totalUploaded = 0
    $overallSw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastError = $null
    try {
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
        $payload = New-Object byte[] $chunkSizeBytes
        $client = New-Object System.Net.Http.HttpClient
        $client.Timeout = [TimeSpan]::FromSeconds($hardCapSec)
        $client.DefaultRequestHeaders.Add('User-Agent', $ua)
        $client.DefaultRequestHeaders.Add('Referer', $referer)
        $cts = New-Object System.Threading.CancellationTokenSource([TimeSpan]::FromSeconds($TargetDurationSec + 2))
        try {
            for ($iter = 0; $iter -lt $maxIterations; $iter++) {
                if ($overallSw.Elapsed.TotalSeconds -ge $TargetDurationSec) { break }
                $content = New-Object System.Net.Http.ByteArrayContent -ArgumentList (,$payload)
                $content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/octet-stream')
                try {
                    $resp = $client.PostAsync($Url, $content, $cts.Token).GetAwaiter().GetResult()
                    $resp.EnsureSuccessStatusCode() | Out-Null
                    $totalUploaded += $chunkSizeBytes
                } catch [System.OperationCanceledException] {
                    break
                } finally {
                    $content.Dispose()
                }
            }
        } finally {
            $cts.Dispose()
            $client.Dispose()
        }
    } catch {
        $lastError = $_.Exception.Message
    } finally {
        $overallSw.Stop()
    }

    if ($totalUploaded -gt 0) {
        $sec = [math]::Max($overallSw.Elapsed.TotalSeconds, 0.001)
        return [ordered]@{
            tool            = '.NET HttpClient'
            bytes           = $totalUploaded
            duration_sec    = [math]::Round($sec, 3)
            throughput_mbps = [math]::Round((($totalUploaded * 8.0) / $sec) / 1000000.0, 2)
            error           = $lastError
        }
    }
    return [ordered]@{
        tool            = '.NET HttpClient'
        bytes           = 0
        duration_sec    = [math]::Round($overallSw.Elapsed.TotalSeconds, 3)
        throughput_mbps = $null
        error           = if ($lastError) { $lastError } else { 'Upload transferred 0 bytes' }
    }
}

function Invoke-LoadAndBufferbloatAudit {
    param(
        [string]$GatewayIp,
        [string]$WanTarget,
        $BaselineGateway,
        $BaselineWan,
        [int]$TargetDurationSec = 8,
        [string]$DlUrl = 'https://speed.cloudflare.com/__down?bytes=100000000',
        [string]$UlUrl = 'https://speed.cloudflare.com/__up'
    )

    Write-AuditProgress "Phase 5/7: Running Download load test (${TargetDurationSec}s target) & bufferbloat probe..."
    $dlGwProbe = Start-BackgroundPingProbe -Target $GatewayIp
    $dlWanProbe = Start-BackgroundPingProbe -Target $WanTarget
    $dlTransfer = Invoke-CloudflareDownload -Url $DlUrl -TargetDurationSec $TargetDurationSec
    $dlGwStats = Stop-BackgroundPingProbe -Probe $dlGwProbe
    $dlWanStats = Stop-BackgroundPingProbe -Probe $dlWanProbe

    $skippedUlDueToDl = $false
    if ($dlTransfer.bytes -le 0 -and -not [string]::IsNullOrWhiteSpace([string]$dlTransfer.error)) {
        $skippedUlDueToDl = $true
        Write-AuditProgress 'Phase 6/7: Skipping Upload test because Download failed with 0 bytes.'
        $ulTransfer = [ordered]@{
            tool            = 'skipped'
            bytes           = 0
            duration_sec    = 0
            throughput_mbps = $null
            error           = "Skipped upload after download failure: $($dlTransfer.error)"
        }
        $ulGwStats = ConvertTo-LatencyStats -RttSamples @() -SentCount 0
        $ulWanStats = ConvertTo-LatencyStats -RttSamples @() -SentCount 0
    } else {
        # 2-second drain pause between Download and Upload phases
        Start-Sleep -Seconds 2

        Write-AuditProgress "Phase 6/7: Running Upload load test (${TargetDurationSec}s target) & bufferbloat probe..."
        $ulGwProbe = Start-BackgroundPingProbe -Target $GatewayIp
        $ulWanProbe = Start-BackgroundPingProbe -Target $WanTarget
        $ulTransfer = Invoke-CloudflareUpload -Url $UlUrl -TargetDurationSec $TargetDurationSec
        $ulGwStats = Stop-BackgroundPingProbe -Probe $ulGwProbe
        $ulWanStats = Stop-BackgroundPingProbe -Probe $ulWanProbe
    }

    $calcDelta = {
        param($loaded, $idle)
        if ($null -ne $loaded -and $null -ne $idle) {
            return [math]::Round(([double]$loaded - [double]$idle), 2)
        }
        return $null
    }

    return [ordered]@{
        skipped             = $false
        target_duration_sec = $TargetDurationSec
        tool                = "$($dlTransfer.tool) / $($ulTransfer.tool)"
        download            = [ordered]@{
            tool                 = $dlTransfer.tool
            bytes                = $dlTransfer.bytes
            duration_sec         = $dlTransfer.duration_sec
            throughput_mbps      = $dlTransfer.throughput_mbps
            error                = $dlTransfer.error
            gateway_ping         = $dlGwStats
            wan_ping             = $dlWanStats
            gateway_bloat_avg_ms = (& $calcDelta $dlGwStats.avg_ms $BaselineGateway.avg_ms)
            gateway_bloat_p95_ms = (& $calcDelta $dlGwStats.p95_ms $BaselineGateway.p95_ms)
            wan_bloat_avg_ms     = (& $calcDelta $dlWanStats.avg_ms $BaselineWan.avg_ms)
            wan_bloat_p95_ms     = (& $calcDelta $dlWanStats.p95_ms $BaselineWan.p95_ms)
        }
        upload              = [ordered]@{
            tool                            = $ulTransfer.tool
            skipped_due_to_download_failure = $skippedUlDueToDl
            bytes                           = $ulTransfer.bytes
            duration_sec                    = $ulTransfer.duration_sec
            throughput_mbps                 = $ulTransfer.throughput_mbps
            error                           = $ulTransfer.error
            gateway_ping                    = $ulGwStats
            wan_ping                        = $ulWanStats
            gateway_bloat_avg_ms            = (& $calcDelta $ulGwStats.avg_ms $BaselineGateway.avg_ms)
            gateway_bloat_p95_ms            = (& $calcDelta $ulGwStats.p95_ms $BaselineGateway.p95_ms)
            wan_bloat_avg_ms                = (& $calcDelta $ulWanStats.avg_ms $BaselineWan.avg_ms)
            wan_bloat_p95_ms                = (& $calcDelta $ulWanStats.p95_ms $BaselineWan.p95_ms)
        }
    }
}

# ============================================================================
# Markdown Renderer (v2.0.0)
# ============================================================================

function Format-ReportMarkdown {
    param(
        $Report,
        [string]$LoadSkipReason = ''
    )

    $sb = New-Object System.Text.StringBuilder
    $fmtVal = {
        param($v, $suffix = '')
        if ($null -eq $v -or "$v" -eq '') { 'N/A' } else { "$(Format-InvariantNumber $v)$suffix" }
    }
    $fmtPct = {
        param($v)
        if ($null -eq $v) { 'N/A' } else { "$(Format-InvariantNumber $v)%" }
    }

    [void]$sb.AppendLine('# Wi-Fi & Network Audit Report (Windows)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Generated (UTC):** $($Report.generated_at_utc)")
    [void]$sb.AppendLine("- **Schema / Script Version:** $($Report.schema_version) / $($Report.platform.script_version)")
    [void]$sb.AppendLine("- **Platform:** $($Report.platform.os) ($($Report.platform.os_version)) | Host: ``$($Report.platform.hostname)``")
    [void]$sb.AppendLine("- **Anonymized:** $($Report.anonymized)")
    [void]$sb.AppendLine('')

    # 1. Egress Routing
    $eg = $Report.egress_routing
    [void]$sb.AppendLine('## 1. Effective Egress Routing')
    [void]$sb.AppendLine('')
    if ($eg.warning) {
        [void]$sb.AppendLine("> **ALERT:** $($eg.warning)")
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine('| Metric | Value |')
    [void]$sb.AppendLine('| :--- | :--- |')
    [void]$sb.AppendLine("| Active Interface | $(& $fmtVal $eg.active_interface) ($($eg.interface_type)) |")
    [void]$sb.AppendLine("| Local IP / Gateway IP | ``$(& $fmtVal $eg.local_ip)`` / ``$(& $fmtVal $eg.gateway_ip)`` |")
    [void]$sb.AppendLine("| Link Speed | $(& $fmtVal $eg.link_speed_mbps ' Mbps') |")
    [void]$sb.AppendLine("| Matches Wi-Fi Adapter | $($eg.matches_wifi_adapter) |")
    [void]$sb.AppendLine('')

    # 2. Active Wi-Fi Link
    $w = $Report.wifi_link
    [void]$sb.AppendLine('## 2. Active Wi-Fi Link')
    [void]$sb.AppendLine('')
    if ($w.cipher_warning) {
        [void]$sb.AppendLine("> **CRITICAL CIPHER ALERT:** $($w.cipher_warning)")
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine('| Metric | Value |')
    [void]$sb.AppendLine('| :--- | :--- |')
    [void]$sb.AppendLine("| Interface / Adapter | $(& $fmtVal $w.interface_name) / $(& $fmtVal $w.description) |")
    [void]$sb.AppendLine("| State | $(& $fmtVal $w.state) |")
    [void]$sb.AppendLine("| SSID / BSSID | $(& $fmtVal $w.ssid) / ``$(& $fmtVal $w.bssid)`` |")
    $cwStr = if ($null -ne $w.channel_width_mhz) { ", $($w.channel_width_mhz) MHz" } else { '' }
    [void]$sb.AppendLine("| Band / Channel | $(& $fmtVal $w.band) / Ch $(& $fmtVal $w.channel)$cwStr (DFS: $($w.is_dfs)) |")
    [void]$sb.AppendLine("| Radio / PHY | $(& $fmtVal $w.radio_type) |")
    [void]$sb.AppendLine("| Authentication / Cipher | $(& $fmtVal $w.authentication) / $(& $fmtVal $w.cipher) |")
    [void]$sb.AppendLine("| Signal / RSSI | $(& $fmtVal $w.signal_percent '%') / $(& $fmtVal $w.rssi_dbm ' dBm') |")
    [void]$sb.AppendLine("| Link Rate (RX / TX) | $(& $fmtVal $w.receive_rate_mbps ' Mbps') / $(& $fmtVal $w.transmit_rate_mbps ' Mbps') |")
    $err = $w.interface_errors
    [void]$sb.AppendLine("| Interface Errors (RX/TX) | $(& $fmtVal $err.rx_errors) / $(& $fmtVal $err.tx_errors) (Discards: $(& $fmtVal $err.rx_discards)/$(& $fmtVal $err.tx_discards)) |")
    $bg = $w.background_traffic_delta
    [void]$sb.AppendLine("| Background Traffic ($($bg.sample_sec)s) | RX $(& $fmtVal $bg.rx_kbps ' kbps') / TX $(& $fmtVal $bg.tx_kbps ' kbps') |")
    [void]$sb.AppendLine('')

    # 3. RF Spectrum & OBSS
    $rf = $Report.rf_scan
    [void]$sb.AppendLine('## 3. RF Spectrum, Active Scan & 5 GHz OBSS (80 MHz)')
    [void]$sb.AppendLine('')
    if ($rf.low_scan_warning) {
        [void]$sb.AppendLine("> **WARNING:** $($rf.low_scan_warning)")
        [void]$sb.AppendLine('')
    }
    if ($rf.obss_5ghz_80mhz.obss_warning) {
        [void]$sb.AppendLine("> **OBSS WARNING:** $($rf.obss_5ghz_80mhz.obss_warning)")
        [void]$sb.AppendLine('')
    }
    [void]$sb.AppendLine("- **Active Scan Triggered:** $($rf.active_scan_triggered) | **Total BSSIDs:** $($rf.total_bssids) | **Competitors:** $($rf.competitor_bssids) | **List Truncated:** $($rf.networks_truncated)")
    [void]$sb.AppendLine("- **2.4 GHz competing APs:** Ch1=$($rf.band_2_4ghz.ch1), Ch6=$($rf.band_2_4ghz.ch6), Ch11=$($rf.band_2_4ghz.ch11), Other=$($rf.band_2_4ghz.other) (Total: $($rf.band_2_4ghz.total))")
    [void]$sb.AppendLine("- **5 GHz competing APs:** Non-DFS 36-48=$($rf.band_5ghz.non_dfs_36_48), DFS 52-144=$($rf.band_5ghz.dfs_52_144), Upper 149+=$($rf.band_5ghz.upper_149_plus) (Total: $($rf.band_5ghz.total))")
    [void]$sb.AppendLine("- **6 GHz competing APs:** Total=$($rf.band_6ghz.total)")
    $obss = $rf.obss_5ghz_80mhz
    [void]$sb.AppendLine("- **5 GHz 80 MHz OBSS:** Own block: ``$(& $fmtVal $obss.own_block)`` | Recommended cleanest block: ``$(& $fmtVal $obss.recommended_cleanest_block)`` | Stronger/equal competitors in own block: $(@($obss.stronger_or_equal_competitors_in_own_block).Count)")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| 5 GHz 80 MHz Block | Competing BSSIDs | Max Signal | Peak Channel Utilization |')
    [void]$sb.AppendLine('| :--- | :---: | :---: | :---: |')
    foreach ($blkKey in $obss.blocks.Keys) {
        $bInfo = $obss.blocks[$blkKey]
        $mark = if ($obss.own_block -eq $blkKey) { ' (own)' } else { '' }
        [void]$sb.AppendLine("| ``$blkKey``$mark | $($bInfo.bssid_count) | $(& $fmtPct $bInfo.max_signal_percent) | $(& $fmtPct $bInfo.max_channel_utilization_pct) |")
    }
    [void]$sb.AppendLine('')

    # 4. Adapter Hardware & Power Management
    $hw = $Report.adapter_hardware
    $pm = $hw.power_management
    $of = $hw.offloads
    $bt = $hw.combo_bluetooth
    $usb = $hw.usb_details
    [void]$sb.AppendLine('## 4. Adapter Hardware, Power Management & Offloads')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Metric | Value |')
    [void]$sb.AppendLine('| :--- | :--- |')
    [void]$sb.AppendLine("| Bus Type / Hardware ID | $($hw.bus_type) / ``$(& $fmtVal $hw.hardware_id)`` |")
    [void]$sb.AppendLine("| Driver Version / Date | $(& $fmtVal $hw.driver_version) / $(& $fmtVal $hw.driver_date) |")
    [void]$sb.AppendLine("| Driver Provider / Installed | $(& $fmtVal $hw.driver_provider) / $(& $fmtVal $hw.driver_installed_at) |")
    [void]$sb.AppendLine("| Wireless Power Saving (AC / DC) | $($pm.wireless_power_saving_ac) / $($pm.wireless_power_saving_dc) |")
    [void]$sb.AppendLine("| PCIe ASPM (AC) / Fast Startup | $($pm.pcie_aspm_ac) / $(& $fmtVal $pm.fast_startup_enabled) |")
    [void]$sb.AppendLine("| USB Selective Suspend (AC / DC) | $($pm.usb_selective_suspend_ac) / $($pm.usb_selective_suspend_dc) |")
    [void]$sb.AppendLine("| PnPCapabilities / Registry Keys | $(& $fmtVal $pm.pnp_capabilities) / LpsEn=$(& $fmtVal $pm.registry_power_keys.LpsEn), IpsEn=$(& $fmtVal $pm.registry_power_keys.IpsEn), LpsWowEn=$(& $fmtVal $pm.registry_power_keys.LpsWowEn), L1Support=$(& $fmtVal $pm.registry_power_keys.L1Support) |")
    [void]$sb.AppendLine("| Offloads (RSC v4/v6, LSOv2 v4) | RSCv4=$(& $fmtVal $of.rsc_ipv4), RSCv6=$(& $fmtVal $of.rsc_ipv6), LSOv2=$(& $fmtVal $of.lso_v2_ipv4) |")
    [void]$sb.AppendLine("| Combo Bluetooth | Present=$($bt.present) ($(& $fmtVal $bt.name), v$(& $fmtVal $bt.driver_version), $(& $fmtVal $bt.driver_date)) |")
    if ($usb.applicable) {
        [void]$sb.AppendLine("| USB Bus Speed / USB3 Hub / Bottleneck | $($usb.bus_speed) / $(& $fmtVal $usb.is_usb3_capable_hub) / $($usb.bottleneck_detected) |")
    } else {
        [void]$sb.AppendLine('| USB Details | Not applicable (non-USB adapter) |')
    }
    [void]$sb.AppendLine('')

    # 5. System Filters, VPN & WLAN Events
    $sf = $Report.system_and_filters
    $vt = $sf.vpn_and_tunnel
    $ev = $sf.wlan_events
    [void]$sb.AppendLine('## 5. System Filters, VPN / QoS & WLAN Events (24h vs 14d)')
    [void]$sb.AppendLine('')
    $ndisStr = if (@($sf.ndis_third_party_filters).Count -gt 0) { (@($sf.ndis_third_party_filters) -join ', ') } else { 'None' }
    $vpnIfStr = if (@($vt.active_interfaces).Count -gt 0) { (@($vt.active_interfaces) -join ', ') } else { 'None' }
    $svcStr = if (@($vt.running_vpn_or_qos_services).Count -gt 0) { (@($vt.running_vpn_or_qos_services) -join ', ') } else { 'None' }
    [void]$sb.AppendLine("- **Third-Party NDIS Filters:** $ndisStr")
    [void]$sb.AppendLine("- **Active VPN Detected:** $($vt.active_vpn_detected) | **Active VPN Interfaces:** $vpnIfStr")
    [void]$sb.AppendLine("- **Running VPN / QoS Services:** $svcStr")
    [void]$sb.AppendLine("- **Critical Event Flags:** RSSI=255 Crash=$($ev.rssi_255_crash_detected) | Handshake Timeout 0x48005=$($ev.handshake_timeout_0x48005_detected)")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Event Type | Last 24h | Prior 14d Baseline |')
    [void]$sb.AppendLine('| :--- | :---: | :---: |')
    [void]$sb.AppendLine("| WLAN 8002 (Connection Failure) | $($ev.counts_24h['8002']) | $($ev.counts_14d_baseline['8002']) |")
    [void]$sb.AppendLine("| WLAN 8003 (Disconnect) | $($ev.counts_24h['8003']) | $($ev.counts_14d_baseline['8003']) |")
    [void]$sb.AppendLine("| WLAN 11004 (Security Stop) | $($ev.counts_24h['11004']) | $($ev.counts_14d_baseline['11004']) |")
    [void]$sb.AppendLine("| WLAN 11006 (Security Failure) | $($ev.counts_24h['11006']) | $($ev.counts_14d_baseline['11006']) |")
    [void]$sb.AppendLine("| System Driver Resets (5002/5005/5007/10400) | $($ev.counts_24h.system_driver_resets) | $($ev.counts_14d_baseline.system_driver_resets) |")
    [void]$sb.AppendLine('')

    # 6. Idle Baseline Latency & MTU Probe
    $bl = $Report.baseline_latency
    $mt = $Report.mtu_probe
    [void]$sb.AppendLine('## 6. Idle Baseline Latency & MTU Probe')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Target | Sent / Recv | Loss % | Min (ms) | Avg (ms) | P95 (ms) | Max (ms) | Jitter (ms) |')
    [void]$sb.AppendLine('| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |')
    [void]$sb.AppendLine("| Gateway (``$(& $fmtVal $bl.gateway.target)``) | $($bl.gateway.sent)/$($bl.gateway.received) | $(& $fmtPct $bl.gateway.loss_pct) | $(& $fmtVal $bl.gateway.min_ms) | $(& $fmtVal $bl.gateway.avg_ms) | $(& $fmtVal $bl.gateway.p95_ms) | $(& $fmtVal $bl.gateway.max_ms) | $(& $fmtVal $bl.gateway.jitter_ms) |")
    [void]$sb.AppendLine("| WAN (``$(& $fmtVal $bl.wan.target)``) | $($bl.wan.sent)/$($bl.wan.received) | $(& $fmtPct $bl.wan.loss_pct) | $(& $fmtVal $bl.wan.min_ms) | $(& $fmtVal $bl.wan.avg_ms) | $(& $fmtVal $bl.wan.p95_ms) | $(& $fmtVal $bl.wan.max_ms) | $(& $fmtVal $bl.wan.jitter_ms) |")
    if ($null -ne $bl.gateway.tcp_fallback_ms) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("- **Gateway TCP Fallback RTT (ICMP blocked):** $(& $fmtVal $bl.gateway.tcp_fallback_ms ' ms')")
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **MTU Probe (``$(& $fmtVal $mt.target)``):** 1400 B loss=$(& $fmtPct $mt.payload_1400_loss_pct) | 1472 B DF loss=$(& $fmtPct $mt.payload_1472_df_loss_pct) | Fragmentation/PHY issue=$($mt.fragmentation_or_phy_issue)")
    [void]$sb.AppendLine('')

    # 7. Uncached DNS Benchmark
    $dn = $Report.dns_benchmark
    [void]$sb.AppendLine('## 7. Uncached DNS Benchmark (Random Subdomain)')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Resolver | Server | Min (ms) | Avg (ms) | Max (ms) | Failures |')
    [void]$sb.AppendLine('| :--- | :--- | :---: | :---: | :---: | :---: |')
    foreach ($r in $dn.resolvers) {
        [void]$sb.AppendLine("| $($r.name) | ``$($r.ip)`` | $(& $fmtVal $r.min_ms) | $(& $fmtVal $r.avg_ms) | $(& $fmtVal $r.max_ms) | $($r.failures) |")
    }
    [void]$sb.AppendLine('')

    # 8. Load Test & Bufferbloat
    $lt = $Report.load_test
    [void]$sb.AppendLine("## 8. Load Test & Bufferbloat (Sequential DL -> 2s Drain -> UL, Target: $($lt.target_duration_sec)s)")
    [void]$sb.AppendLine('')
    if ($lt.skipped) {
        if (-not [string]::IsNullOrWhiteSpace($LoadSkipReason)) {
            [void]$sb.AppendLine("_Skipped ($LoadSkipReason)._")
        } else {
            [void]$sb.AppendLine('_Skipped (`-SkipLoadTest`)._')
        }
    } else {
        $dl = $lt.download
        $ul = $lt.upload
        [void]$sb.AppendLine('| Phase | Tool | Throughput | Duration | Gateway Avg / P95 (Delta) | WAN Avg / P95 (Delta) | GW Loss | WAN Loss |')
        [void]$sb.AppendLine('| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |')
        $dlGwDelta = "$(Format-SignedDelta $dl.gateway_bloat_avg_ms) / $(Format-SignedDelta $dl.gateway_bloat_p95_ms)"
        $dlWanDelta = "$(Format-SignedDelta $dl.wan_bloat_avg_ms) / $(Format-SignedDelta $dl.wan_bloat_p95_ms)"
        $ulGwDelta = "$(Format-SignedDelta $ul.gateway_bloat_avg_ms) / $(Format-SignedDelta $ul.gateway_bloat_p95_ms)"
        $ulWanDelta = "$(Format-SignedDelta $ul.wan_bloat_avg_ms) / $(Format-SignedDelta $ul.wan_bloat_p95_ms)"
        [void]$sb.AppendLine("| Download | $($dl.tool) | $(& $fmtVal $dl.throughput_mbps ' Mbps') | $(& $fmtVal $dl.duration_sec ' s') | $(& $fmtVal $dl.gateway_ping.avg_ms) / $(& $fmtVal $dl.gateway_ping.p95_ms) ms ($dlGwDelta) | $(& $fmtVal $dl.wan_ping.avg_ms) / $(& $fmtVal $dl.wan_ping.p95_ms) ms ($dlWanDelta) | $(& $fmtPct $dl.gateway_ping.loss_pct) | $(& $fmtPct $dl.wan_ping.loss_pct) |")
        [void]$sb.AppendLine("| Upload | $($ul.tool) | $(& $fmtVal $ul.throughput_mbps ' Mbps') | $(& $fmtVal $ul.duration_sec ' s') | $(& $fmtVal $ul.gateway_ping.avg_ms) / $(& $fmtVal $ul.gateway_ping.p95_ms) ms ($ulGwDelta) | $(& $fmtVal $ul.wan_ping.avg_ms) / $(& $fmtVal $ul.wan_ping.p95_ms) ms ($ulWanDelta) | $(& $fmtPct $ul.gateway_ping.loss_pct) | $(& $fmtPct $ul.wan_ping.loss_pct) |")

        # Invariant #6: Always show literal download.error / upload.error when non-null
        if (-not [string]::IsNullOrWhiteSpace([string]$dl.error)) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("- **Download Error:** Error: $($dl.error)")
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$ul.error)) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("- **Upload Error:** Error: $($ul.error)")
        }
    }

    return $sb.ToString()
}

# ============================================================================
# Main Execution (STRICTLY SEQUENTIAL)
# ============================================================================

Write-AuditProgress 'Phase 1/7: Collecting Wi-Fi link, background traffic delta, and active egress routing...'
$wifiLink = Get-WifiLinkAudit
$egressRouting = Get-EgressRoutingAudit -WifiInterfaceName $wifiLink.interface_name -WifiState $wifiLink.state

Write-AuditProgress 'Phase 2/7: Triggering RF scan (WlanScan) and analyzing 5 GHz OBSS / 6 GHz spectrum...'
$rfScan = Get-RfScanAudit `
    -OwnSsid $wifiLink.raw_ssid `
    -OwnBssid $wifiLink.raw_bssid `
    -OwnBand $wifiLink.band `
    -OwnChannel $wifiLink.channel `
    -OwnSignalPercent $wifiLink.signal_percent

# Cross-check link cipher against own AP BSSID advertised cipher (if available)
if ($rfScan.own_bssid_cipher -and $wifiLink.cipher) {
    $linkCipherNorm = ([string]$wifiLink.cipher).Trim().ToUpperInvariant()
    $apCipherNorm = ([string]$rfScan.own_bssid_cipher).Trim().ToUpperInvariant()
    if ($linkCipherNorm -ne $apCipherNorm) {
        $mismatchMsg = "CRITICAL: Cipher mismatch between Wi-Fi link ($($wifiLink.cipher)) and AP beacon ($($rfScan.own_bssid_cipher)). Verify router WPA2-AES (CCMP) / WPA3 configuration."
        if ($wifiLink.cipher_warning) {
            $wifiLink.cipher_warning = "$($wifiLink.cipher_warning) $mismatchMsg"
        } else {
            $wifiLink.cipher_warning = $mismatchMsg
        }
    }
}

Write-AuditProgress 'Phase 3/7: Inspecting adapter hardware, power management, NDIS filters, VPN/QoS, and WLAN events...'
$adapterHardware = Get-AdapterHardwareAudit -InterfaceName $wifiLink.interface_name -AdapterDescription $wifiLink.description
$systemAndFilters = Get-SystemAndFiltersAudit -InterfaceName $wifiLink.interface_name -EgressInterfaceName $egressRouting.active_interface -EgressInterfaceType $egressRouting.interface_type

$gatewayIpRaw = $egressRouting.raw_gateway_ip
$wanTarget = '1.1.1.1'

Write-AuditProgress "Phase 4/7: Running idle baseline pings ($PingCount probes), MTU probe, and uncached DNS benchmark..."
$gwBaselineStats = Invoke-SequentialPing -Target $gatewayIpRaw -Count $PingCount
$gwTcpFallbackMs = $null
if ($gatewayIpRaw -and $gwBaselineStats.sent -gt 0 -and $gwBaselineStats.received -eq 0) {
    $gwTcpFallbackMs = Invoke-GatewayTcpFallback -GatewayIp $gatewayIpRaw
}

$wanBaselineStats = Invoke-SequentialPing -Target $wanTarget -Count $PingCount
$wanIcmpUnreachable = ($wanBaselineStats.sent -gt 0 -and $wanBaselineStats.received -eq 0)

$mtuProbe = Invoke-MtuProbe -Target $gatewayIpRaw -BaselineGatewayReceived $gwBaselineStats.received

$dnsIface = if ($egressRouting.active_interface) { $egressRouting.active_interface } else { $wifiLink.interface_name }
$dnsRawAudit = Get-DnsLatencyAudit -InterfaceName $dnsIface -GatewayIp $gatewayIpRaw -WanUnreachable $wanIcmpUnreachable
$dnsBenchmark = [ordered]@{
    uncached_random_subdomain = $dnsRawAudit.uncached_random_subdomain
    resolvers                 = $dnsRawAudit.resolvers
}
$anyDnsOk = (@($dnsBenchmark.resolvers | Where-Object { $null -ne $_.avg_ms })).Count -gt 0

$loadSkipReason = ''
if ($SkipLoadTest) {
    Write-AuditProgress 'Phase 5-6/7: Skipping load test (-SkipLoadTest).'
    $loadTest = [ordered]@{
        skipped             = $true
        target_duration_sec = $LoadDurationSec
        download            = $null
        upload              = $null
    }
} elseif ($wanIcmpUnreachable -and -not $anyDnsOk) {
    $loadSkipReason = "WAN unreachable during baseline (100% ICMP loss to $wanTarget and 0 DNS responses)"
    Write-AuditProgress "Phase 5-6/7: Skipping load test ($loadSkipReason)."
    $loadTest = [ordered]@{
        skipped             = $true
        target_duration_sec = $LoadDurationSec
        download            = $null
        upload              = $null
    }
} else {
    $loadRaw = Invoke-LoadAndBufferbloatAudit `
        -GatewayIp $gatewayIpRaw `
        -WanTarget $wanTarget `
        -BaselineGateway $gwBaselineStats `
        -BaselineWan $wanBaselineStats `
        -TargetDurationSec $LoadDurationSec `
        -DlUrl $DownloadUrl `
        -UlUrl $UploadUrl
    $loadTest = [ordered]@{
        skipped             = $loadRaw.skipped
        target_duration_sec = $loadRaw.target_duration_sec
        download            = $loadRaw.download
        upload              = $loadRaw.upload
    }
}

Write-AuditProgress 'Phase 7/7: Rendering v2.0.0 report...'

# Resolve OS version string cleanly
$osVersionStr = [System.Environment]::OSVersion.VersionString
try {
    $osCim = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($osCim) {
        $osVersionStr = "$($osCim.Caption.Trim()) ($($osCim.Version), Build $($osCim.BuildNumber))"
    }
} catch { }

$hostnameOut = if ($Anonymize) { '[REDACTED_HOST]' } else { $env:COMPUTERNAME }

# Strip internal helper keys before serialization so output strictly matches schema v2.0.0
$egressClean = [ordered]@{
    active_interface     = $egressRouting.active_interface
    interface_type       = $egressRouting.interface_type
    local_ip             = $egressRouting.local_ip
    gateway_ip           = $egressRouting.gateway_ip
    link_speed_mbps      = $egressRouting.link_speed_mbps
    matches_wifi_adapter = $egressRouting.matches_wifi_adapter
    warning              = $egressRouting.warning
}

$wifiLinkClean = [ordered]@{
    interface_name           = $wifiLink.interface_name
    description              = $wifiLink.description
    state                    = $wifiLink.state
    ssid                     = $wifiLink.ssid
    bssid                    = $wifiLink.bssid
    band                     = $wifiLink.band
    channel                  = $wifiLink.channel
    channel_width_mhz        = $wifiLink.channel_width_mhz
    is_dfs                   = $wifiLink.is_dfs
    radio_type               = $wifiLink.radio_type
    authentication           = $wifiLink.authentication
    cipher                   = $wifiLink.cipher
    cipher_warning           = $wifiLink.cipher_warning
    signal_percent           = $wifiLink.signal_percent
    rssi_dbm                 = $wifiLink.rssi_dbm
    receive_rate_mbps        = $wifiLink.receive_rate_mbps
    transmit_rate_mbps       = $wifiLink.transmit_rate_mbps
    interface_errors         = $wifiLink.interface_errors
    background_traffic_delta = $wifiLink.background_traffic_delta
}

$rfScanClean = [ordered]@{
    active_scan_triggered = $rfScan.active_scan_triggered
    total_bssids          = $rfScan.total_bssids
    competitor_bssids     = $rfScan.competitor_bssids
    networks_truncated    = $rfScan.networks_truncated
    low_scan_warning      = $rfScan.low_scan_warning
    band_2_4ghz           = $rfScan.band_2_4ghz
    band_5ghz             = $rfScan.band_5ghz
    band_6ghz             = $rfScan.band_6ghz
    obss_5ghz_80mhz       = $rfScan.obss_5ghz_80mhz
    networks              = $rfScan.networks
}

$gwBaselineFull = [ordered]@{
    target          = Protect-IpAddress -Ip $gatewayIpRaw
    sent            = $gwBaselineStats.sent
    received        = $gwBaselineStats.received
    loss_pct        = $gwBaselineStats.loss_pct
    min_ms          = $gwBaselineStats.min_ms
    avg_ms          = $gwBaselineStats.avg_ms
    p95_ms          = $gwBaselineStats.p95_ms
    max_ms          = $gwBaselineStats.max_ms
    jitter_ms       = $gwBaselineStats.jitter_ms
    tcp_fallback_ms = $gwTcpFallbackMs
}

$wanBaselineFull = [ordered]@{
    target    = $wanTarget
    sent      = $wanBaselineStats.sent
    received  = $wanBaselineStats.received
    loss_pct  = $wanBaselineStats.loss_pct
    min_ms    = $wanBaselineStats.min_ms
    avg_ms    = $wanBaselineStats.avg_ms
    p95_ms    = $wanBaselineStats.p95_ms
    max_ms    = $wanBaselineStats.max_ms
    jitter_ms = $wanBaselineStats.jitter_ms
}

$report = [ordered]@{
    schema_version     = $script:SchemaVersion
    generated_at_utc   = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $script:InvCulture)
    anonymized         = [bool]$Anonymize
    platform           = [ordered]@{
        os             = 'Windows'
        os_version     = $osVersionStr
        hostname       = $hostnameOut
        script_version = $script:ScriptVersion
    }
    egress_routing     = $egressClean
    wifi_link          = $wifiLinkClean
    rf_scan            = $rfScanClean
    adapter_hardware   = $adapterHardware
    system_and_filters = $systemAndFilters
    baseline_latency   = [ordered]@{
        ping_count = $PingCount
        gateway    = $gwBaselineFull
        wan        = $wanBaselineFull
    }
    mtu_probe          = $mtuProbe
    dns_benchmark      = $dnsBenchmark
    load_test          = $loadTest
}

$outputText = if ($Format -eq 'Json') {
    Format-CompactJson -InputObject $report -Depth 10
} else {
    Format-ReportMarkdown -Report $report -LoadSkipReason $loadSkipReason
}

if (-not [string]::IsNullOrWhiteSpace($OutFile)) {
    $resolvedOutPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    $parentDir = Split-Path -Parent $resolvedOutPath
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($resolvedOutPath, $outputText + "`n", $utf8NoBom)
} else {
    $outputText
}
