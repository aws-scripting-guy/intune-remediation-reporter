# Intune Remediation Reporter

PowerShell tools to analyze and report on Intune script execution history by correlating local logs with Microsoft Graph API data.

## Scripts

### Test-IntuneScriptsConfig.ps1
Tests current Intune script configuration and local execution presence.

**What it tests:**
- Microsoft Graph connection and required scopes
- Platform Scripts (Devices > Scripts) inventory
- Remediation Scripts (Devices > Remediations) inventory
- Script assignments and metadata
- Local execution history presence in Intune Management Extension logs (last 90 days)
- Correlation of configured scripts with locally executed GUIDs

**Outputs:**
- Console-only summary (no files written)
- Lists of scripts with assignment counts
- Local execution summary with executed vs configured scripts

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

## Prerequisites

### Required
- **Windows device** managed by Intune
- **PowerShell 5.1** or later
- **Microsoft Graph API permissions**: `DeviceManagementConfiguration.Read.All`

### Microsoft Graph (Delegated Permissions)
- Microsoft Graph PowerShell uses **delegated permissions**.
- Ensure there is an **Entra ID app registration** (Microsoft Graph PowerShell) with delegated permission `DeviceManagementConfiguration.Read.All`.
- Admin consent must be granted in Entra ID if required by your tenant policy.
- Sign in with a user account that has Intune read permissions.

### Local Admin Requirements
- **Local administrator** is required to read Intune Management Extension logs in:
	`C:\ProgramData\Microsoft\IntuneManagementExtension\Logs`
- If you do not have local admin, log access and local execution correlation may be incomplete or fail.

### PowerShell Modules (auto-installed)
- `Microsoft.Graph.Authentication`
- `Microsoft.Graph.Beta.DeviceManagement`

## Usage

### Test-IntuneScriptsConfig.ps1

```powershell
# Run the configuration test
.\Test-IntuneScriptsConfig.ps1
```

No parameters required. Simply displays current script configuration.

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

## First Run

1. Script will automatically install required PowerShell modules if missing
2. Browser window opens for Microsoft Graph authentication
3. Sign in with an account that has Intune read permissions
4. Run PowerShell **as Administrator** to ensure log access
5. Script analyzes logs and generates reports in the `logs/` folder

## Notes

- Scripts are **read-only** and make no configuration changes
- Generic and tenant-agnostic - works with any Intune environment
- Output files in `logs/` folder contain tenant-specific data (not tracked in git)
- Tested on Windows 11 (Build 26200)
- Tested with Intune Management Extension version 1.97.107.0
