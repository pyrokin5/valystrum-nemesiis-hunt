<#
.SYNOPSIS
    Merges hunt reports collected from many servers into one findings file and one table with a row per report.
.DESCRIPTION
    Reads every Valystrum-NemesIIS-Hunt_*.csv under -Path (folders are searched recursively). When a .jsonl with the
    same name lies next to a CSV (the hunt ran with -JsonLines), its summary line gives the verdict, exit code, gaps
    and partial columns; without it the verdict comes from the CSV counts, and a report without High, Medium or
    Exposure findings gets the verdict "Unknown (no .jsonl)", because coverage gaps are only in the summary.

    NemesIIS-Fleet-Hosts.csv: Host, Verdict, ExitCode, High, Medium, Exposure, Gaps, Partial, Attempts, AttemptsOnly,
    OutcomeUnknown, Mode, ToolVersion, CatalogueAsOf, RunStartUTC, OldCopy, ReportFile. The four attempt columns come
    from the summary of 2.10.0 and later; an older summary gives "unknown", a report without .jsonl leaves them empty.
    OldCopy is Yes when the report comes from an older script version
    or older indicator lists than the newest seen in the set, or from a version before 2.5.0 (no version column).
    NemesIIS-Fleet-Findings.csv: every finding row of every report, with a ReportFile column.

    The tool only reads the reports and writes the two files in -OutDir. Treat the output as confidential, like the reports.
.EXAMPLE
    .\tools\Merge-HuntReports.ps1 -Path \\fileserver\hunt-reports -OutDir C:\IR\fleet
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Path,
    [string]$OutDir = (Get-Location).Path
)

$ErrorActionPreference = 'Stop'

# Excel runs a cell that starts with = + - or @ as a formula; the reports already guard this, merged copies of older ones may not.
function Get-SafeCsvText([string]$Text) { if ($Text -match '^\s*[=+\-@]') { "'" + $Text } else { $Text } }
function ConvertTo-HuntVersion([string]$Text) { $v = $null; if ([version]::TryParse($Text, [ref]$v)) { $v } else { [version]'0.0' } }
# A summary field: '' without a summary, 'unknown' when the summary is from a version that did not write it.
function Get-SummaryField($Summary, [string]$Name) {
    if (-not $Summary) { '' } elseif ($Summary.PSObject.Properties[$Name]) { $Summary.$Name } else { 'unknown' }
}

$csvFiles = @(foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) { Get-ChildItem -LiteralPath $p -Recurse -File -Filter 'Valystrum-NemesIIS-Hunt_*.csv' }
        elseif (Test-Path -LiteralPath $p -PathType Leaf) { Get-Item -LiteralPath $p }
        else { throw "Not found: $p" }
    }) | Sort-Object FullName -Unique
if (-not $csvFiles) { throw "No Valystrum-NemesIIS-Hunt_*.csv report found in: $($Path -join ', ')" }

$findings = New-Object System.Collections.Generic.List[object]
$hosts = foreach ($f in $csvFiles) {
    $rows = @(Import-Csv -LiteralPath $f.FullName -Encoding UTF8)
    foreach ($r in $rows) { $r | Add-Member -NotePropertyName ReportFile -NotePropertyValue $f.Name; $findings.Add($r) }
    $first = $rows | Select-Object -First 1
    $exposure = @($rows | Where-Object { $_.EvidenceType -eq 'Exposure' -and $_.Severity -ne 'Info' }).Count
    $high = @($rows | Where-Object { $_.EvidenceType -ne 'Exposure' -and $_.Severity -eq 'High' }).Count
    $medium = @($rows | Where-Object { $_.EvidenceType -ne 'Exposure' -and $_.Severity -eq 'Medium' }).Count
    $jsonl = [IO.Path]::ChangeExtension($f.FullName, '.jsonl')
    $sum = if (Test-Path -LiteralPath $jsonl) {
        Get-Content -LiteralPath $jsonl -Encoding UTF8 | Where-Object { $_ -match '"RecordType":\s*"Summary"' } | Select-Object -Last 1 | ConvertFrom-Json
    }
    $verdict = if ($sum) { $sum.verdict } elseif ($high) { 'High' } elseif ($medium) { 'Medium' } elseif ($exposure) { 'Exposure' } else { 'Unknown (no .jsonl)' }
    $hostName = if ($first -and $first.Host) { $first.Host } elseif ($f.Name -match '^Valystrum-NemesIIS-Hunt_(.+)_\d{8}-\d{6}\.csv$') { $Matches[1] } else { '' }
    [pscustomobject][ordered]@{
        Host = $hostName; Verdict = $verdict
        ExitCode = $(if ($sum) { $sum.exitCode } else { '' }); High = $high; Medium = $medium; Exposure = $exposure
        Gaps = $(if ($sum) { $sum.gaps } else { '' }); Partial = $(if ($sum) { $sum.partial } else { '' })
        Attempts = (Get-SummaryField $sum 'attempts'); AttemptsOnly = (Get-SummaryField $sum 'attemptsOnly')
        OutcomeUnknown = (Get-SummaryField $sum 'outcomeUnknown'); Mode = (Get-SummaryField $sum 'mode')
        ToolVersion = $(if ($first) { [string]$first.ToolVersion } else { '' }); CatalogueAsOf = $(if ($first) { [string]$first.CatalogueAsOf } else { '' })
        RunStartUTC = $(if ($first) { [string]$first.RunStartUTC } else { '' }); OldCopy = ''; ReportFile = $f.Name
    }
}
$hosts = @($hosts | Sort-Object Host, RunStartUTC)
$newestVersion = $hosts | ForEach-Object { ConvertTo-HuntVersion $_.ToolVersion } | Sort-Object -Descending | Select-Object -First 1
$newestAsOf = $hosts | ForEach-Object { $_.CatalogueAsOf } | Sort-Object -Descending | Select-Object -First 1
foreach ($h in $hosts) {
    $old = -not $h.ToolVersion -or (ConvertTo-HuntVersion $h.ToolVersion) -lt $newestVersion -or $h.CatalogueAsOf -lt $newestAsOf
    $h.OldCopy = $(if ($old) { 'Yes' } else { 'No' })
}

$columns = New-Object System.Collections.Generic.List[string]
foreach ($r in $findings) { foreach ($n in $r.PSObject.Properties.Name) { if (-not $columns.Contains($n)) { $columns.Add($n) } } }
$columns.Remove('ReportFile') | Out-Null; $columns.Add('ReportFile')
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$hostsCsv = Join-Path $OutDir 'NemesIIS-Fleet-Hosts.csv'
$findingsCsv = Join-Path $OutDir 'NemesIIS-Fleet-Findings.csv'
$hosts | Export-Csv -LiteralPath $hostsCsv -NoTypeInformation -Encoding UTF8
$findings | Select-Object -Property @($columns) | ForEach-Object {
    foreach ($p in $_.PSObject.Properties) { if ($p.Value -is [string]) { $p.Value = Get-SafeCsvText $p.Value } }
    $_
} | Export-Csv -LiteralPath $findingsCsv -NoTypeInformation -Encoding UTF8

$oldCount = @($hosts | Where-Object { $_.OldCopy -eq 'Yes' }).Count
$byVerdict = ($hosts | Group-Object Verdict | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
Write-Output "Merge-HuntReports: $($hosts.Count) report(s) from $(@($hosts.Host | Sort-Object -Unique).Count) host(s); $oldCount from an older copy of the script or its indicator lists."
Write-Output "Verdicts: $byVerdict"
Write-Output "Hosts: $hostsCsv"
Write-Output "Findings: $findingsCsv"
