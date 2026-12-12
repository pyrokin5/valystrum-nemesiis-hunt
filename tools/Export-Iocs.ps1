<#
.SYNOPSIS
    Exports the IP, domain and file-hash indicators of data/indicators.json for other tools: Microsoft Defender for
    Endpoint custom indicators (CSV import), a STIX 2.1 bundle, and plain lists.
.DESCRIPTION
    Only ipv4, domain and sha256 records are exported. The other types (HTTP headers, User-Agents, command markers,
    Run values, GUIDs) are behaviour the hunt script checks in context; they are not values a blocklist can match.
    Retired records and records whose expires date has been reached are left out as well.

    Defender: one CSV per indicator type, because the portal imports per tab (Settings > Endpoints > Indicators), and at
    most 500 rows per file, the portal's limit per import. The action is Audit (an alert, no block) unless -Action Block
    is given. Block becomes BlockAndRemediate for file hashes: file indicators support Allow, Audit and
    BlockAndRemediate, network indicators do not support BlockAndRemediate. A tenant holds at most 15,000 indicators.

    STIX 2.1: one indicator per record. IDs are name-based (UUIDv5 in a namespace of this project), so exporting again
    updates the same objects instead of adding copies. created = first_seen, modified = last_verified,
    valid_from = first_seen, valid_until = expires.

    The tool reads the catalogue and writes files in -OutDir; it makes no network connection. Run tools/Sync-Iocs.ps1
    first if the catalogue was edited: it validates the values.
.EXAMPLE
    .\tools\Export-Iocs.ps1 -OutDir C:\IR\iocs
    .\tools\Export-Iocs.ps1 -OutDir C:\IR\iocs -Format Defender -Action Block
#>
[CmdletBinding()]
param(
    [string]$Catalogue,
    [string]$OutDir = (Get-Location).Path,
    [ValidateSet('Defender', 'Stix', 'Text')][string[]]$Format = @('Defender', 'Stix', 'Text'),
    [ValidateSet('Audit', 'Block')][string]$Action = 'Audit',
    # Records whose expires date is on or before this day are left out (default: today)
    [datetime]$AsOf = [datetime]::UtcNow.Date
)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }
$Inv = [Globalization.CultureInfo]::InvariantCulture
$Namespace = '12807498-7927-4700-be58-fe96007da30b'   # this project's UUIDv5 namespace: never change it, or every STIX ID changes
$Kinds = [ordered]@{
    ipv4   = @{ Defender = 'IpAddress'; Pattern = "[ipv4-addr:value = '{0}']"; List = 'NemesIIS-IPv4.txt'; Block = 'Block' }
    domain = @{ Defender = 'DomainName'; Pattern = "[domain-name:value = '{0}']"; List = 'NemesIIS-Domains.txt'; Block = 'Block' }
    sha256 = @{ Defender = 'FileSha256'; Pattern = "[file:hashes.'SHA-256' = '{0}']"; List = 'NemesIIS-SHA256.txt'; Block = 'BlockAndRemediate' }
}

# PowerShell 7 returns [datetime] for date strings, Windows PowerShell 5.1 returns the string
function ConvertTo-Day($Value) {
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-dd', $Inv) }
    [string]$Value
}

# RFC 4122 version 5 (SHA-1, name-based) UUID
function New-NameUuid([string]$Namespace, [string]$Name) {
    $ns = ([guid]$Namespace).ToByteArray()
    [Array]::Reverse($ns, 0, 4); [Array]::Reverse($ns, 4, 2); [Array]::Reverse($ns, 6, 2)   # .NET keeps the first three fields little-endian
    $sha = [Security.Cryptography.SHA1]::Create()
    $h = $sha.ComputeHash([byte[]]($ns + [Text.Encoding]::UTF8.GetBytes($Name)))
    $h[6] = ($h[6] -band 0x0F) -bor 0x50
    $h[8] = ($h[8] -band 0x3F) -bor 0x80
    $hex = -join ($h[0..15] | ForEach-Object { $_.ToString('x2') })
    '{0}-{1}-{2}-{3}-{4}' -f $hex.Substring(0, 8), $hex.Substring(8, 4), $hex.Substring(12, 4), $hex.Substring(16, 4), $hex.Substring(20, 12)
}

$asOfDay = $AsOf.ToString('yyyy-MM-dd', $Inv)
$records = @((ConvertFrom-Json ([IO.File]::ReadAllText($Catalogue))) | ForEach-Object { $_ } | Where-Object {
        $Kinds.Contains([string]$_.type) -and $_.review_status -ne 'Retired' -and
        -not ($_.PSObject.Properties['expires'] -and $_.expires -and (ConvertTo-Day $_.expires) -le $asOfDay)
    })
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$utf8 = New-Object Text.UTF8Encoding($false)
$written = New-Object System.Collections.Generic.List[string]

if ($Format -contains 'Defender') {
    $severity = @{ High = 'High'; Moderate = 'Medium'; Low = 'Low' }
    foreach ($type in $Kinds.Keys) {
        $k = $Kinds[$type]
        $rows = @($records | Where-Object { $_.type -eq $type } | ForEach-Object {
                $exp = if ($_.PSObject.Properties['expires'] -and $_.expires) { (ConvertTo-Day $_.expires) + 'T00:00:00.0Z' } else { '' }
                [pscustomobject][ordered]@{
                    indicatorType      = $k.Defender
                    indicatorValue     = $_.value
                    action             = $(if ($Action -eq 'Block') { $k.Block } else { 'Audit' })
                    title              = "NemesIIS ($($_.cve)): $($_.category -replace '_', ' ')"
                    description        = "$($_.description). Source: $($_.source_name) $($_.source_url). Confidence: $($_.confidence). Catalogue id: $($_.id)."
                    expirationTime     = $exp
                    severity           = $severity[[string]$_.confidence]
                    recommendedActions = 'Check the server with Valystrum NemesIIS Hunt: https://github.com/valystrum/Valystrum-NemesIIS-Hunt'
                    rbacGroups         = ''
                    category           = ''
                    mitretechniques    = ''
                    GenerateAlert      = 'True'
                }
            })
        for ($i = 0; $i -lt $rows.Count; $i += 500) {
            $path = Join-Path $OutDir ('NemesIIS-Defender-{0}-{1:d3}.csv' -f $k.Defender, ($i / 500 + 1))
            [IO.File]::WriteAllLines($path, [string[]]@($rows[$i..([Math]::Min($i + 499, $rows.Count - 1))] | ConvertTo-Csv -NoTypeInformation), $utf8)
            $written.Add($path)
        }
    }
}

if ($Format -contains 'Stix') {
    $stamp = { param($day) "${day}T00:00:00.000Z" }
    $identity = [ordered]@{
        type = 'identity'; spec_version = '2.1'; id = 'identity--' + (New-NameUuid $Namespace 'identity:valystrum-nemesiis-hunt')
        created = '2026-12-12T00:00:00.000Z'; modified = '2026-12-12T00:00:00.000Z'; name = 'Valystrum NemesIIS Hunt indicator catalogue'
    }
    $confidence = @{ High = 85; Moderate = 50; Low = 15 }   # STIX 2.1 Appendix A, None/Low/Med/High scale
    $objects = @($identity) + @($records | ForEach-Object {
            $first = ConvertTo-Day $_.first_seen
            $last = ConvertTo-Day $_.last_verified
            $value = ([string]$_.value).Replace('\', '\\').Replace("'", "\'")
            $o = [ordered]@{
                type = 'indicator'; spec_version = '2.1'; id = 'indicator--' + (New-NameUuid $Namespace "indicator:$($_.type):$($_.value)")
                created_by_ref = $identity.id; created = (& $stamp $first); modified = (& $stamp $(if ($last -gt $first) { $last } else { $first }))
                name = [string]$_.description
                description = "$($_.description). Source: $($_.source_name). Catalogue id: $($_.id)."
                indicator_types = @('malicious-activity'); pattern = $Kinds[[string]$_.type].Pattern -f $value
                pattern_type = 'stix'; pattern_version = '2.1'; valid_from = (& $stamp $first)
            }
            if ($_.PSObject.Properties['expires'] -and $_.expires -and (ConvertTo-Day $_.expires) -gt $first) { $o.valid_until = & $stamp (ConvertTo-Day $_.expires) }
            $o.confidence = $confidence[[string]$_.confidence]
            $o.labels = @([string]$_.category)
            $o.external_references = @([ordered]@{ source_name = 'cve'; external_id = [string]$_.cve }, [ordered]@{ source_name = [string]$_.source_name; url = [string]$_.source_url })
            $o
        })
    $bundle = [ordered]@{ type = 'bundle'; id = 'bundle--' + (New-NameUuid $Namespace ('bundle:' + (($objects | ForEach-Object { $_.id + '@' + $_.modified }) -join ','))); objects = $objects }
    $path = Join-Path $OutDir 'NemesIIS-STIX21.json'
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $bundle -Depth 6), $utf8)
    $written.Add($path)
}

if ($Format -contains 'Text') {
    foreach ($type in $Kinds.Keys) {
        $path = Join-Path $OutDir $Kinds[$type].List
        [IO.File]::WriteAllLines($path, [string[]]@($records | Where-Object { $_.type -eq $type } | ForEach-Object { [string]$_.value } | Sort-Object -Unique), $utf8)
        $written.Add($path)
    }
}

$counts = ($Kinds.Keys | ForEach-Object { $t = $_; "$(@($records | Where-Object { $_.type -eq $t }).Count) $t" }) -join ', '
Write-Output "Export-Iocs: $($records.Count) indicator(s) ($counts) as of $asOfDay, $($written.Count) file(s) in $OutDir"
