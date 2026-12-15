# Running the hunt on many servers

The script is one self-contained file of more than 200 KB. It needs no module and no network, writes its reports to
`-OutDir` and prints one JSON summary line as the last line of standard output. These switches are made for fleet tools:

| Switch | Use |
|---|---|
| `-SummaryOnly` | Standard output is only the summary line: no console report, no warnings. For tools that keep little output |
| `-ExitCode` | Exit code 0 to 4 (see the README) |
| `-RemediationsExitCode` | Exit code 1 for any finding, else 0, for Intune Remediations |
| `-JsonLines` | A `.jsonl` report next to the CSV, ending with the summary line; `tools/Merge-HuntReports.ps1` reads it |
| `-MaxMinutes` | Stop starting new steps before the tool's time limit, and still write the report |
| `-OutDir` | A fixed folder, for example `C:\ProgramData\Valystrum\Reports`, so the reports are easy to collect |

The facts below come from each vendor's documentation (see the "Deployment tools" table in
[SOURCES.md](SOURCES.md)). Check them against the version you run.

## Pick a channel

| Channel | Limit that matters | How |
|---|---|---|
| Intune platform script | Scripts must be under 200 KB, so this script cannot be uploaded | Use a Win32 app or Remediations |
| Intune Win32 app | Up to 30 GB per app | [Intune Win32 app](#intune-win32-app) |
| Intune Remediations | Output up to 2,048 characters; only exit code 1 means "issue detected" | [Remediations](#intune-remediations) |
| ConfigMgr Run Scripts | Times out after one hour; output cut to 4 KB; parameter values cannot contain `'` | [ConfigMgr](#configmgr-run-scripts) |
| Defender Live Response | `run` in the portal: 30 minutes; API RunScript: 10 minutes | [Live Response](#defender-live-response) |
| Velociraptor | 600-second default timeout | [Velociraptor](#velociraptor) |
| N-able N-sight | Scripts up to 65,535 characters; exit codes 1-999 reserved | [N-able](#n-able-n-sight) |
| Azure Arc Run Command | Output in the instance view: the last 4 KB | [Azure Arc](#azure-arc-run-command) |
| PowerShell remoting | `Invoke-Command -FilePath` does not pass the exit code on | [Remoting](#powershell-remoting) |

Several channels work best with the script already on the server and a short launcher that runs it. This launcher
is used below; change the switches for your tool:

```powershell
# Runs the copy of the hunt on this server and passes its summary line and exit code on
$hunt = "$env:ProgramData\Valystrum\Valystrum-NemesIIS-Hunt.ps1"
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $hunt -SummaryOnly -ExitCode -JsonLines -OutDir "$env:ProgramData\Valystrum\Reports"
exit $LASTEXITCODE
```

If a tool starts 32-bit PowerShell, the hunt starts itself again in 64-bit PowerShell with the same parameters and
passes the exit code on.

## Intune Win32 app

1. Put `Valystrum-NemesIIS-Hunt.ps1` alone in a folder and build the package with the Microsoft Win32 Content Prep Tool:
   `IntuneWinAppUtil.exe -c <folder> -s Valystrum-NemesIIS-Hunt.ps1 -o <output folder>`.
2. Install command:
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Valystrum-NemesIIS-Hunt.ps1 -JsonLines -OutDir C:\ProgramData\Valystrum\Reports`.
   Leave out `-ExitCode`: Intune reads the exit code as the result of the installation.
3. Install behavior: System. Detection rule: the folder `C:\ProgramData\Valystrum\Reports` exists.
4. Collect the reports from that folder and merge them (see [Merge the reports](#merge-the-reports)).

To keep only the script on the servers for the launcher above, use a Win32 app whose install command copies it to
`C:\ProgramData\Valystrum\`.

## Intune Remediations

Remediations runs its remediation script only when the detection script exits with 1, and keeps up to 2,048 characters
of output. Use the launcher as the detection script with `-RemediationsExitCode` instead of `-ExitCode`: any finding,
exposure or coverage gap then gives 1, and the summary line still holds the detailed `exitCode`. Set "Run script in
64-bit PowerShell" to Yes. With "Enforce script signature check" on, save the script as UTF-8 without BOM.

## ConfigMgr Run Scripts

Run Scripts passes string and integer parameters, and a value cannot contain a single quote. Use the launcher, which
sets the switches itself. The output is cut to 4 KB and JSON output can be shown structured, so `-SummaryOnly` gives a
readable result. A script that has not finished within one hour times out: add `-MaxMinutes 50` to the launcher.

## Defender Live Response

Upload `Valystrum-NemesIIS-Hunt.ps1` to the live response library (tick "script parameters" to describe them), then
`run` it with `-JsonLines -SummaryOnly -MaxMinutes 25` from the portal (`run` may take 30 minutes) or `-MaxMinutes 8`
through the API (RunScript times out after 10 minutes). Fetch the report with `getfile`.

## Velociraptor

Velociraptor stops a query after 600 seconds by default. Use `-MaxMinutes 8`, or raise the timeout of the artifact.

## N-able N-sight

N-able takes scripts of at most 65,535 characters and reserves exit codes 1 to 999. Put the hunt on the server first,
then add [`tools/Invoke-NableHunt.ps1`](../tools/Invoke-NableHunt.ps1) as the script. It runs the copy with
`-ExitCode -SummaryOnly -JsonLines` and returns 0, or 1001 to 1004 for the hunt's codes 1 to 4 (1010: the copy was not
found). N-able keeps up to 1,000 characters of output and shows up to 255; the summary line starts with the verdict and
the counts.

```text
Arguments: -HuntScript C:\ProgramData\Valystrum\Valystrum-NemesIIS-Hunt.ps1 -MaxMinutes 20
```

## Azure Arc Run Command

`New-AzConnectedMachineRunCommand` runs a script on an Arc-enabled server, from `-SourceScript` (the launcher text) or
`-ScriptLocalPath`. The instance view keeps only the last 4 KB of output, which is where the summary line is; send the
full output to a storage blob with `-OutputBlobUri` if you need it. Set a timeout (`timeoutInSeconds`; the Microsoft
example uses 3600) and `-MaxMinutes` a little under it.

## PowerShell remoting

`Invoke-Command -FilePath` runs the script on many servers, but does not pass the exit code on; use the summary line or
the reports. For long runs, start the hunt in disconnected sessions and collect the output later:

```powershell
$params = @{
    ComputerName          = Get-Content .\servers.txt
    InDisconnectedSession = $true
    FilePath              = '.\Valystrum-NemesIIS-Hunt.ps1'
    ArgumentList          = '2026-12-08', 'C:\ProgramData\Valystrum\Reports'   # -Since and -OutDir
    SessionOption         = @{ IdleTimeout = [timespan]::FromHours(2) }
}
Invoke-Command @params
# Later:
Get-PSSession -ComputerName (Get-Content .\servers.txt) | Receive-PSSession
```

## Merge the reports

Copy the reports (`Valystrum-NemesIIS-Hunt_*.csv` and, with `-JsonLines`, the `.jsonl` files) to one folder, then:

```powershell
.\tools\Merge-HuntReports.ps1 -Path \\fileserver\hunt-reports -OutDir C:\IR\fleet
```

`NemesIIS-Fleet-Hosts.csv` has a row per report: host, verdict, exit code, counts, gaps, script version and the date of
its indicator lists, and from 2.10.0 on the attempt columns: `AttemptsOnly` (every finding is an exploitation attempt)
and `OutcomeUnknown` (attempts reached the server while it was unpatched, or when that is not known). Sort on these to
find the servers with more than attempts, and the attempted servers whose outcome still needs a look. `OldCopy` is Yes for a report from an older script version, or with older indicator lists, than the
newest in the set. `NemesIIS-Fleet-Findings.csv` holds every finding row with the name of its report. Without the
`.jsonl` file the verdict comes from the CSV counts, and a report with no High, Medium or exposure finding shows
"Unknown (no .jsonl)", because coverage gaps are only in the summary. Treat both files as confidential.
