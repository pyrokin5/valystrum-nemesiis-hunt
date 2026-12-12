@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Console output with colours is intended for an interactive hunt
        'PSAvoidUsingWriteHost',
        # Helper names describe what they return; no state is changed
        'PSUseShouldProcessForStateChangingFunctions',
        'PSUseSingularNouns'
    )
    # The script and the tools must run on Windows PowerShell 5.1 (Windows Server 2016 and 2019 profiles shipped with PSScriptAnalyzer)
    Rules        = @{
        PSUseCompatibleSyntax   = @{ Enable = $true; TargetVersions = @('5.1') }
        PSUseCompatibleCommands = @{
            Enable         = $true
            TargetProfiles = @(
                'win-8_x64_10.0.14393.0_5.1.14393.2791_x64_4.0.30319.42000_framework',
                'win-8_x64_10.0.17763.0_5.1.17763.316_x64_4.0.30319.42000_framework'
            )
        }
    }
}
