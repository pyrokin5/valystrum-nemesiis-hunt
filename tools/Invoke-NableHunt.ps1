<#
.SYNOPSIS
    N-able (N-sight) launcher: runs a copy of the hunt script that is already on the server and passes its result on.
.DESCRIPTION
    N-able accepts scripts of at most 65,535 characters, so the hunt script itself is too large to upload. Put
    Valystrum-NemesIIS-Hunt.ps1 on the server first (a file share, a software deployment), then add this launcher as
    the script check or task.

    It runs the hunt with -ExitCode -SummaryOnly -JsonLines, so the output is the one-line JSON summary (verdict and
    counts first). N-able reserves exit codes 1 to 999 and suggests codes above 1000, so the hunt's codes come back as:
    0 no indicators, 1001 Medium, 1002 High, 1003 no indicators but a coverage gap, 1004 exposed (unpatched).
    1010 means the hunt script was not found at -HuntScript.
.EXAMPLE
    Arguments in N-able: -HuntScript C:\ProgramData\Valystrum\Valystrum-NemesIIS-Hunt.ps1 -MaxMinutes 20
#>
param(
    [string]$HuntScript = "$env:ProgramData\Valystrum\Valystrum-NemesIIS-Hunt.ps1",
    [string]$OutDir = "$env:ProgramData\Valystrum\Reports",
    [int]$MaxMinutes = 0
)

function ConvertTo-NableExitCode([int]$Code) { if ($Code -ge 1 -and $Code -le 999) { $Code + 1000 } else { $Code } }

if (-not (Test-Path -LiteralPath $HuntScript -PathType Leaf)) {
    Write-Output "Valystrum NemesIIS Hunt not found: $HuntScript"
    exit 1010
}
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $ps -NoProfile -ExecutionPolicy Bypass -File $HuntScript -ExitCode -SummaryOnly -JsonLines -OutDir $OutDir -MaxMinutes $MaxMinutes
exit (ConvertTo-NableExitCode $LASTEXITCODE)
