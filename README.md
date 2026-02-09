# Intune Remediation Reporter

PowerShell tools to analyze and report on Intune script execution history by correlating local logs with Microsoft Graph API data.

## Scripts

### Report-IntuneScriptsLocalExecutions.ps1
Analyzes local Intune Management Extension logs and generates execution reports.

**What it does:**
- Scans local Intune logs for script execution events
- Queries Microsoft Graph for Platform Scripts and Remediation Scripts
- Matches log entries with script definitions
- Generates HTML report and CSV export with execution history

**Outputs:**
- `logs/remediation-report.html` - Interactive visual report
- `logs/remediation-timeline.csv` - Raw execution data

### Test-IntuneScriptsConfig.ps1
Tests and displays current Intune script configuration.

**What it does:**
- Connects to Microsoft Graph
- Lists all Platform Scripts (Devices > Scripts)
- Lists all Remediation Scripts (Devices > Remediations)
- Shows script assignments and metadata

## Prerequisites

### Required
- **Windows device** managed by Intune
- **PowerShell 5.1** or later
- **Microsoft Graph API permissions**: `DeviceManagementConfiguration.Read.All`

### PowerShell Modules (auto-installed)
- `Microsoft.Graph.Authentication`
- `Microsoft.Graph.Beta.DeviceManagement`

## Usage

### Report-IntuneScriptsLocalExecutions.ps1

```powershell
# Run with default 90-day lookback
.\Report-IntuneScriptsLocalExecutions.ps1

# Specify custom time range
.\Report-IntuneScriptsLocalExecutions.ps1 -Days 30

# Look back 6 months
.\Report-IntuneScriptsLocalExecutions.ps1 -Days 180
```

**Parameters:**
- `-Days` (optional): Number of days to look back in logs. Default: 90

### Test-IntuneScriptsConfig.ps1

```powershell
# Run the configuration test
.\Test-IntuneScriptsConfig.ps1
```

No parameters required. Simply displays current script configuration.

## First Run

1. Script will automatically install required PowerShell modules if missing
2. Browser window opens for Microsoft Graph authentication
3. Sign in with an account that has Intune read permissions
4. Script analyzes logs and generates reports in the `logs/` folder

## Notes

- Scripts are **read-only** and make no configuration changes
- Generic and tenant-agnostic - works with any Intune environment
- Output files in `logs/` folder contain tenant-specific data (not tracked in git)
- Tested on Windows 11 (Build 26200)
