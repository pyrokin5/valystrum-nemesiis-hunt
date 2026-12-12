<#
.SYNOPSIS
    Writes the release notes of a version: its CHANGELOG.md section, then a line with the catalogue size and the test count.
.DESCRIPTION
    Used by .github/workflows/release.yml. The "### " headings of the section become "## ". Stops with an error when
    CHANGELOG.md has no "## [X.Y.Z]" section for the version.
.EXAMPLE
    .\tools\New-ReleaseNotes.ps1 -Version 2.6.0 -TestCount 950
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [Parameter(Mandatory)][int]$TestCount,
    [string]$Changelog,
    [string]$Catalogue
)

$ErrorActionPreference = 'Stop'
if (-not $Changelog) { $Changelog = Join-Path $PSScriptRoot '..\CHANGELOG.md' }
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }

$text = [IO.File]::ReadAllText($Changelog).Replace("`r`n", "`n")
$m = [regex]::Match($text, '(?ms)^## \[' + [regex]::Escape($Version) + '\][^\n]*\n(.*?)(?=^## \[|\z)')
if (-not $m.Success -or -not $m.Groups[1].Value.Trim()) { throw "CHANGELOG.md has no section for $Version" }
$body = ($m.Groups[1].Value.Trim() -replace '(?m)^### ', '## ')

# Order and names as in earlier release notes; a type that is not listed here is named as it is.
$labels = [ordered]@{
    ipv4 = 'IPv4', 'IPv4'; sha256 = 'SHA-256', 'SHA-256'; domain = 'domain', 'domains'; http_header = 'HTTP header', 'HTTP headers'
    user_agent = 'User-Agent', 'User-Agents'; registry_value = 'Run value', 'Run values'; command_marker = 'command marker', 'command markers'
    url_path = 'URL path', 'URL paths'; guid = 'GUID', 'GUIDs'
}
$records = @((ConvertFrom-Json ([IO.File]::ReadAllText($Catalogue))) | ForEach-Object { $_ })
$groups = @{}; foreach ($r in $records) { $groups[[string]$r.type] = 1 + [int]$groups[[string]$r.type] }
$order = @($labels.Keys | Where-Object { $groups.ContainsKey($_) }) + @($groups.Keys | Where-Object { -not $labels.Contains($_) } | Sort-Object)
$parts = foreach ($t in $order) {
    $n = $groups[$t]
    $name = if ($labels.Contains($t)) { $labels[$t][[int]($n -ne 1)] } else { $t -replace '_', ' ' }
    "$n $name"
}
"$body`n`nCatalogue now $($records.Count) records ($($parts -join ', ')). $TestCount tests on Windows PowerShell 5.1 and PowerShell 7.`n"
