#Requires -Modules Microsoft.Graph.Authentication

<#
.SYNOPSIS
    Correlates Intune device logs to identify when remediations run.

.DESCRIPTION
    This script analyzes local Intune Management Extension logs to extract 
    detection and remediation script executions, then correlates them with 
    actual remediation policies from Intune.

.PARAMETER Days
    Number of days to look back in logs. Default is 90 days.

.EXAMPLE
    .\Intune-ReportRemediations.ps1
    Analyzes logs from the last 90 days (default)

.EXAMPLE
    .\Intune-ReportRemediations.ps1 -Days 30
    Analyzes logs from the last 30 days

.EXAMPLE
    .\Intune-ReportRemediations.ps1 -Days 180
    Analyzes logs from the last 180 days

.NOTES
    Requires: Microsoft.Graph.Beta.DeviceManagement module
    Required Permissions: DeviceManagementConfiguration.Read.All
#>

param(
    [Parameter(Mandatory=$false)]
    [int]$Days = 90
)

# Check and install required modules
$requiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Beta.DeviceManagement'
)

foreach ($moduleName in $requiredModules) {
    Write-Host "Checking for module: $moduleName" -ForegroundColor Cyan
    
    if (-not (Get-Module -ListAvailable -Name $moduleName)) {
        Write-Host "Module $moduleName not found. Installing..." -ForegroundColor Yellow
        try {
            Install-Module -Name $moduleName -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
            Write-Host "Module $moduleName installed successfully." -ForegroundColor Green
        }
        catch {
            Write-Error "Failed to install module $moduleName : $_"
            exit 1
        }
    }
    else {
        Write-Host "Module $moduleName is already installed." -ForegroundColor Green
    }
    
    # Import the module
    try {
        Import-Module $moduleName -ErrorAction Stop
    }
    catch {
        Write-Error "Failed to import module $moduleName : $_"
        exit 1
    }
}

# Connect to Microsoft Graph
Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
try {
    # Check if already connected
    $context = Get-MgContext
    if ($context) {
        Write-Host "Already connected as: $($context.Account)" -ForegroundColor Green
        # Check if we have the required scope
        if ($context.Scopes -notcontains "DeviceManagementConfiguration.Read.All") {
            Write-Host "Reconnecting with required scope..." -ForegroundColor Yellow
            Connect-MgGraph -Scopes "DeviceManagementConfiguration.Read.All" -ErrorAction Stop -NoWelcome
        }
    }
    else {
        Connect-MgGraph -Scopes "DeviceManagementConfiguration.Read.All" -ErrorAction Stop -NoWelcome
        Write-Host "Connected successfully." -ForegroundColor Green
    }
}
catch {
    Write-Error "Failed to connect to Microsoft Graph: $_"
    exit 1
}

# Define log path
$logPath = "$env:ProgramData\Microsoft\IntuneManagementExtension\Logs"

# Check if log path exists
if (-not (Test-Path $logPath)) {
    Write-Error "Intune log path not found: $logPath"
    Write-Host "This script must be run on a device managed by Intune." -ForegroundColor Yellow
    exit 1
}

Write-Host "Scanning logs in: $logPath" -ForegroundColor Cyan

# Focus on the most relevant log files
$logFiles = @(
    "HealthScripts.log"
    "AgentExecutor.log"
    "IntuneManagementExtension.log"
)

$logs = foreach ($file in $logFiles) {
    $path = Join-Path $logPath $file
    if (Test-Path $path) {
        Get-Item $path
    }
}

if ($logs.Count -eq 0) {
    Write-Warning "No relevant log files found in $logPath"
    exit 0
}

Write-Host "Found $($logs.Count) relevant log file(s). Analyzing..." -ForegroundColor Cyan

# Calculate date filter
$daysAgo = (Get-Date).AddDays(-$Days)
Write-Host "Filtering logs from: $($daysAgo.ToString('MM-dd-yyyy')) (last $Days days)" -ForegroundColor Cyan

# Extract timestamp + GUID + action
$entries = Select-String -Path $logs.FullName `
    -Pattern "cmd line for running powershell.*detect\.ps1|cmd line for running powershell.*remediate\.ps1|Powershell exit code is" `
    -ErrorAction SilentlyContinue |
    ForEach-Object {
        # Extract timestamp from XML-style log format: time="HH:MM:SS.mmm" date="MM-DD-YYYY"
        $timestamp = "Unknown"
        $time = $null
        $date = $null
        
        if ($_.Line -match 'time="([^"]+)"') {
            $time = $Matches[1] -replace '\..*$', ''  # Remove microseconds, keep HH:MM:SS
        }
        
        if ($_.Line -match 'date="([^"]+)"') {
            $date = $Matches[1]
        }
        
        if ($time -and $date) {
            $timestamp = "$date $time"
            
            # Parse and filter by date
            try {
                $logDate = [DateTime]::ParseExact($date, "M-d-yyyy", $null)
                if ($logDate -lt $daysAgo) {
                    return  # Skip entries older than specified days
                }
            }
            catch {
                # Try alternate format
                try {
                    $logDate = [DateTime]::ParseExact($date, "MM-dd-yyyy", $null)
                    if ($logDate -lt $daysAgo) {
                        return  # Skip entries older than specified days
                    }
                }
                catch {
                    # If date parsing fails, include the entry
                }
            }
        }
        else {
            return  # Skip entries without valid timestamp
        }
        
        # Extract GUID from the log message (look for patterns like {GUID} or GUID_GUID.ps1)
        $guid = $null
        
        # Try to extract from file path pattern (GUID_GUID.ps1)
        if ($_.Line -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.ps1') {
            $guid = $Matches[1]
        }
        # Try standard GUID pattern
        elseif ($_.Line -match '\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?') {
            $guid = $Matches[1]
        }
        
        # Determine action
        $action = if ($_.Line -match "cmd line for running powershell.*detect\.ps1") { 
            "DetectionStart" 
        }
        elseif ($_.Line -match "cmd line for running powershell.*remediate\.ps1") { 
            "RemediationStart" 
        }
        elseif ($_.Line -match "Powershell exit code is") { 
            "ExitCode" 
        }
        else {
            return  # Skip irrelevant entries
        }
        
        # Extract exit code
        $exit = if ($action -eq "ExitCode" -and $_.Line -match "Powershell exit code is\s+(-?\d+)") {
            [int]$Matches[1]
        } else {
            $null
        }

        [PSCustomObject]@{
            Timestamp = $timestamp
            GUID = $guid
            Action = $action
            ExitCode = $exit
            Line = $_.Line
        }
    }

# Filter out null entries
$entries = $entries | Where-Object { $_ -ne $null }

Write-Host "Found $($entries.Count) remediation-related log entries (last $Days days)." -ForegroundColor Cyan

if ($entries.Count -eq 0) {
    Write-Warning "No remediation-related log entries found."
    Disconnect-MgGraph | Out-Null
    exit 0
}

# Pull all remediation (Health Script) definitions from Intune
Write-Host "Fetching remediation scripts from Intune..." -ForegroundColor Cyan
Write-Host "(This may take a moment - please wait)" -ForegroundColor Yellow

$prs = $null
$success = $false

# Try with -All first
try {
    Write-Host "Attempting to retrieve all remediation scripts..." -ForegroundColor Cyan
    $prs = Get-MgBetaDeviceManagementDeviceHealthScript -All -ErrorAction Stop
    $success = $true
    Write-Host "Retrieved $($prs.Count) remediation script(s)." -ForegroundColor Green
}
catch {
    Write-Warning "Failed with -All parameter: $($_.Exception.Message)"
    Write-Host "Trying alternative method with pagination..." -ForegroundColor Yellow
    
    # Fallback: Try with -Top parameter
    try {
        $prs = Get-MgBetaDeviceManagementDeviceHealthScript -Top 999 -ErrorAction Stop
        $success = $true
        Write-Host "Retrieved $($prs.Count) remediation script(s) using pagination." -ForegroundColor Yellow
    }
    catch {
        Write-Warning "Pagination also failed: $($_.Exception.Message)"
        Write-Host "Trying to retrieve without parameters..." -ForegroundColor Yellow
        
        # Last resort: Try without any parameters (default page)
        try {
            $prs = Get-MgBetaDeviceManagementDeviceHealthScript -ErrorAction Stop
            $success = $true
            Write-Host "Retrieved $($prs.Count) remediation script(s) (may be incomplete)." -ForegroundColor Yellow
        }
        catch {
            Write-Error "Failed to retrieve remediation scripts: $($_.Exception.Message)"
            Write-Host "Tip: Check your network connection and Graph API permissions." -ForegroundColor Yellow
            Disconnect-MgGraph | Out-Null
            exit 1
        }
    }
}

if (-not $success -or $null -eq $prs) {
    Write-Error "Unable to retrieve any remediation scripts from Intune."
    Disconnect-MgGraph | Out-Null
    exit 1
}

# Pull all platform scripts (PowerShell scripts) from Intune
Write-Host "Fetching platform scripts from Intune..." -ForegroundColor Cyan
Write-Host "Using cmdlet: Get-MgBetaDeviceManagementScript" -ForegroundColor Yellow
$platformScriptsAll = $null
try {
    $platformScriptsAll = Get-MgBetaDeviceManagementScript -All -ErrorAction Stop
    if ($null -eq $platformScriptsAll) {
        Write-Host "Retrieved 0 platform script(s) (null response)." -ForegroundColor Yellow
        $platformScriptsAll = @()
    }
    elseif ($platformScriptsAll.Count -eq 0) {
        Write-Host "Retrieved 0 platform script(s) (empty array)." -ForegroundColor Yellow
    }
    else {
        Write-Host "Retrieved $($platformScriptsAll.Count) platform script(s)." -ForegroundColor Green
        # Show first few script names for verification
        Write-Host "Sample scripts:" -ForegroundColor Cyan
        $platformScriptsAll | Select-Object -First 3 | ForEach-Object {
            Write-Host "  - $($_.DisplayName) (ID: $($_.Id))" -ForegroundColor Gray
        }
    }
}
catch {
    Write-Warning "Failed to retrieve platform scripts: $($_.Exception.Message)"
    Write-Warning "Full error: $($_.Exception.ToString())"
    Write-Host "Tip: Platform Scripts require 'DeviceManagementConfiguration.Read.All' or 'DeviceManagementManagedDevices.Read.All' permission" -ForegroundColor Yellow
    $platformScriptsAll = @()
}

# Get unique GUIDs from log entries to identify scripts with execution history
$executedGUIDs = $entries | Where-Object { $_.GUID } | Select-Object -ExpandProperty GUID -Unique
Write-Host "Found $($executedGUIDs.Count) unique script(s) with execution history on this device." -ForegroundColor Cyan

# Filter remediation scripts and platform scripts
$remediationScripts = $prs
$platformScripts = $platformScriptsAll

# Separate scripts with and without execution history
$remediationScriptsExecuted = $remediationScripts | Where-Object { $executedGUIDs -contains $_.Id }
$remediationScriptsNotExecuted = $remediationScripts | Where-Object { $executedGUIDs -notcontains $_.Id }
$platformScriptsExecuted = $platformScripts | Where-Object { $executedGUIDs -contains $_.Id }
$platformScriptsNotExecuted = $platformScripts | Where-Object { $executedGUIDs -notcontains $_.Id }

# Store the days parameter for use in HTML report
$reportDays = $Days

# Combined list for matching log entries
$allScripts = $remediationScripts + $platformScripts

# Display the remediation policies
Write-Host "\nAll Scripts from Intune:" -ForegroundColor Green
Write-Host "\nPlatform Scripts ($($platformScripts.Count)):" -ForegroundColor Cyan
if ($platformScripts.Count -gt 0) {
    Write-Host "  With Execution History: $($platformScriptsExecuted.Count)" -ForegroundColor Green
    if ($platformScriptsExecuted.Count -gt 0) {
        $platformScriptsExecuted | Select-Object DisplayName, Id, Description | Format-Table -AutoSize
    }
    Write-Host "  No Execution History (last $Days days): $($platformScriptsNotExecuted.Count)" -ForegroundColor Yellow
    if ($platformScriptsNotExecuted.Count -gt 0) {
        $platformScriptsNotExecuted | Select-Object DisplayName, Id, Description | Format-Table -AutoSize
    }
}
else {
    Write-Host "No platform scripts found in Intune." -ForegroundColor Yellow
}

Write-Host "\nRemediation Scripts ($($remediationScripts.Count)):" -ForegroundColor Cyan
if ($remediationScripts.Count -gt 0) {
    Write-Host "  With Execution History: $($remediationScriptsExecuted.Count)" -ForegroundColor Green
    if ($remediationScriptsExecuted.Count -gt 0) {
        $remediationScriptsExecuted | Select-Object DisplayName, Id, Description | Format-Table -AutoSize
    }
    Write-Host "  No Execution History (last $Days days): $($remediationScriptsNotExecuted.Count)" -ForegroundColor Yellow
    if ($remediationScriptsNotExecuted.Count -gt 0) {
        $remediationScriptsNotExecuted | Select-Object DisplayName, Id, Description | Format-Table -AutoSize
    }
}
else {
    Write-Host "No remediation scripts found in Intune." -ForegroundColor Yellow
}

# Map GUIDs to remediation names and consolidate by execution runs
# Group entries into remediation runs (Detection → Remediation → Verification)
$timeline = @()
$sortedEntries = $entries | Sort-Object Timestamp

$runId = 0
$currentRunGuid = $null
$lastAction = $null

for ($i = 0; $i -lt $sortedEntries.Count; $i++) {
    $e = $sortedEntries[$i]
    
    # Skip if already processed (marked as null)
    if ($null -eq $e) { continue }
    
    # Process detection starts and remediation starts
    if ($e.Action -in @("DetectionStart", "RemediationStart")) {
        # Try to match by GUID (Id) from both remediation and platform scripts
        $match = if ($e.GUID) {
            $allScripts | Where-Object { $_.Id -eq $e.GUID }
        } else {
            $null
        }
        
        $remediationName = if ($match) { $match.DisplayName } else { "Unknown" }
        $exitCode = $null
        
        # Look for the next exit code entry with matching or no GUID
        for ($j = $i + 1; $j -lt [Math]::Min($i + 15, $sortedEntries.Count); $j++) {
            $nextEntry = $sortedEntries[$j]
            if ($null -ne $nextEntry -and $nextEntry.Action -eq "ExitCode") {
                # Validate GUID match: exit codes usually don't have GUIDs, or they should match
                $guidMatches = ($null -eq $nextEntry.GUID) -or 
                               ($null -eq $e.GUID) -or 
                               ($nextEntry.GUID -eq $e.GUID)
                
                if ($guidMatches) {
                    $exitCode = $nextEntry.ExitCode
                    # Mark this exit code as processed
                    $sortedEntries[$j] = $null
                    break
                }
            }
            # Stop if we hit another detection/remediation start
            if ($null -ne $nextEntry -and $nextEntry.Action -in @("DetectionStart", "RemediationStart")) {
                break
            }
        }
        
        # Assign run IDs based on the workflow pattern:
        # A new run starts when:
        # 1. It's a DetectionStart with exit code 1 (non-compliant)
        # 2. AND it's not preceded by a RemediationStart (not a verification step)
        # 3. OR the GUID changed (different policy)
        
        if ($e.Action -eq "DetectionStart" -and $exitCode -eq 1) {
            # Start new run if: different GUID, or last action wasn't RemediationStart
            if ($currentRunGuid -ne $e.GUID -or $lastAction -ne "RemediationStart") {
                $runId++
                $currentRunGuid = $e.GUID
            }
        }
        
        $lastAction = $e.Action
        
        # Determine script type
        $scriptType = if ($match) {
            if ($match.PSObject.TypeNames -contains 'Microsoft.Graph.Beta.PowerShell.Models.MicrosoftGraphDeviceManagementScript') { 
                'Platform Script' 
            }
            elseif ($match.PSObject.TypeNames -contains 'Microsoft.Graph.Beta.PowerShell.Models.MicrosoftGraphDeviceHealthScript') { 
                'Remediation Script' 
            }
            else { 'Unknown' }
        } else { 'Unknown' }
        
        $timeline += [PSCustomObject]@{
            Timestamp = $e.Timestamp
            RemediationName = $remediationName
            GUID = if ($e.GUID) { $e.GUID } else { "N/A" }
            Action = $e.Action
            ExitCode = $exitCode
            RunId = $runId
            ScriptType = $scriptType
        }
    }
}

# Display results with better formatting
Write-Host "`n" -NoNewline
Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "                         REMEDIATION EXECUTION TIMELINE                         " -ForegroundColor Cyan
Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""

$timeline | Format-Table @{
    Label = "Timestamp"
    Expression = { $_.Timestamp }
    Width = 20
}, @{
    Label = "Remediation Name"
    Expression = { $_.RemediationName }
    Width = 35
}, @{
    Label = "Action"
    Expression = { $_.Action }
    Width = 18
}, @{
    Label = "Exit Code"
    Expression = { 
        if ($null -ne $_.ExitCode) {
            if ($_.ExitCode -eq 0) { "[OK] $($_.ExitCode)" } else { "[ERR] $($_.ExitCode)" }
        } else { "-" }
    }
    Width = 10
} -AutoSize

Write-Host "═══════════════════════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "Total Events: $($timeline.Count)" -ForegroundColor Green
Write-Host ""

# Export to CSV
$outputFile = Join-Path $PSScriptRoot "logs\remediation-timeline.csv"
$outputDir = Split-Path $outputFile -Parent
if (-not (Test-Path $outputDir)) {
    New-Item -Path $outputDir -ItemType Directory -Force | Out-Null
}

$timeline | Export-Csv -Path $outputFile -NoTypeInformation
Write-Host "CSV exported to: $outputFile" -ForegroundColor Green

# Generate HTML Report
$htmlFile = Join-Path $PSScriptRoot "logs\remediation-report.html"

# Group timeline by remediation name
$groupedTimeline = $timeline | Group-Object RemediationName

$htmlContent = @"
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Intune Remediation Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            min-height: 100vh;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
            text-shadow: 2px 2px 4px rgba(0,0,0,0.2);
        }
        .header p {
            font-size: 1.1em;
            opacity: 0.95;
        }
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            padding: 30px;
            background: #f8f9fa;
            border-bottom: 2px solid #e9ecef;
        }
        .summary-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            text-align: center;
            transition: transform 0.2s;
        }
        .summary-card:hover {
            transform: translateY(-5px);
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        }
        .summary-card h3 {
            color: #667eea;
            font-size: 2em;
            margin-bottom: 10px;
        }
        .summary-card p {
            color: #6c757d;
            font-size: 0.9em;
        }
        .content {
            padding: 30px;
        }
        .policy-section {
            margin-bottom: 20px;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            overflow: hidden;
            background: white;
        }
        .policy-header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 15px 20px;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            transition: background 0.3s;
        }
        .policy-header:hover {
            background: linear-gradient(135deg, #5568d3 0%, #6a3f8f 100%);
        }
        .policy-header h2 {
            font-size: 1.3em;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .policy-header .badge {
            background: rgba(255,255,255,0.2);
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.85em;
        }
        .policy-content {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.3s ease;
        }
        .policy-content.active {
            max-height: 2000px;
        }
        .policy-info {
            padding: 20px;
            background: #f8f9fa;
            border-bottom: 1px solid #dee2e6;
        }
        .policy-info p {
            margin: 5px 0;
            color: #495057;
        }
        .policy-info strong {
            color: #212529;
        }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        thead {
            background: #495057;
            color: white;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #dee2e6;
        }
        th {
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.85em;
            letter-spacing: 0.5px;
        }
        tbody tr:hover {
            background: #f8f9fa;
        }
        .exit-code {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 4px;
            font-weight: bold;
            font-size: 0.9em;
        }
        .exit-code.success {
            background: #d4edda;
            color: #155724;
        }
        .exit-code.failure {
            background: #f8d7da;
            color: #721c24;
        }
        .exit-code.unknown {
            background: #e2e3e5;
            color: #383d41;
        }
        .action-badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 0.85em;
            font-weight: 500;
        }
        .action-detection {
            background: #cfe2ff;
            color: #084298;
        }
        .action-remediation {
            background: #e7d6ff;
            color: #6f42c1;
        }
        .run-group {
            border-left: 4px solid #667eea;
            background: #f8f9ff;
        }
        .run-header {
            background: #e7eaff;
            padding: 8px 12px;
            font-weight: 600;
            color: #495057;
            border-bottom: 1px solid #d0d5ff;
        }
        .run-status {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 0.8em;
            margin-left: 10px;
        }
        .run-status.success {
            background: #d4edda;
            color: #155724;
        }
        .run-status.failure {
            background: #f8d7da;
            color: #721c24;
        }
        .run-status.incomplete {
            background: #fff3cd;
            color: #856404;
        }
        .footer {
            text-align: center;
            padding: 20px;
            background: #f8f9fa;
            color: #6c757d;
            font-size: 0.9em;
            border-top: 2px solid #e9ecef;
        }
        .chevron {
            transition: transform 0.3s;
        }
        .chevron.active {
            transform: rotate(180deg);
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Intune Remediation Report</h1>
            <p>Generated on $(Get-Date -Format "MMMM dd, yyyy 'at' HH:mm:ss")</p>
        </div>
        
        <div class="summary">
            <div class="summary-card">
                <h3>$($platformScripts.Count)</h3>
                <p>Platform Scripts</p>
            </div>
            <div class="summary-card">
                <h3>$($remediationScripts.Count)</h3>
                <p>Remediation Scripts</p>
            </div>
            <div class="summary-card">
                <h3>$(($platformScriptsExecuted.Count + $remediationScriptsExecuted.Count))</h3>
                <p>Scripts with Executions</p>
            </div>
        </div>
        
        <div class="content">
            <h2 style="margin-bottom: 20px; color: #495057; border-bottom: 2px solid #667eea; padding-bottom: 10px;">All Scripts from Intune</h2>
            <p style="margin-bottom: 20px; color: #6c757d; font-style: italic;">Showing all scripts configured in Intune. Scripts with execution history in the last $reportDays days are marked with a checkmark.</p>
            
            <h3 style="margin: 20px 0 10px 0; color: #6f42c1;">Platform Scripts ($($platformScripts.Count))</h3>
"@

if ($platformScripts.Count -gt 0) {
    foreach ($script in ($platformScripts | Sort-Object DisplayName)) {
        $scriptDesc = if ($script.Description) { $script.Description } else { "No description available" }
        $hasExecution = $executedGUIDs -contains $script.Id
        $executionBadge = if ($hasExecution) { '<span style="background: #d4edda; color: #155724; padding: 3px 8px; border-radius: 12px; font-size: 0.75em; margin-left: 10px;">&#10003; Executed</span>' } else { '<span style="background: #fff3cd; color: #856404; padding: 3px 8px; border-radius: 12px; font-size: 0.75em; margin-left: 10px;">No Execution History</span>' }
        
        $htmlContent += @"

            <div style="background: #f8f9fa; padding: 15px; margin-bottom: 10px; border-radius: 6px; border-left: 4px solid #6f42c1;">
                <p style="margin: 0; font-weight: 600; color: #212529;">$($script.DisplayName)$executionBadge</p>
                <p style="margin: 5px 0 0 0; font-size: 0.85em; color: #6c757d;">ID: $($script.Id)</p>
                <p style="margin: 5px 0 0 0; font-size: 0.9em; color: #495057;">$scriptDesc</p>
            </div>
"@
    }
}
else {
    $htmlContent += @"

            <p style="color: #6c757d; font-style: italic;">No platform scripts found in Intune.</p>
"@
}

$htmlContent += @"

            <h3 style="margin: 30px 0 10px 0; color: #084298;">Remediation Scripts ($($remediationScripts.Count))</h3>
"@

if ($remediationScripts.Count -gt 0) {
    foreach ($script in ($remediationScripts | Sort-Object DisplayName)) {
        $scriptDesc = if ($script.Description) { $script.Description } else { "No description available" }
        $runAsAccount = if ($script.RunAsAccount -eq 'system') { "System" } else { "User" }
        $hasExecution = $executedGUIDs -contains $script.Id
        $executionBadge = if ($hasExecution) { '<span style="background: #d4edda; color: #155724; padding: 3px 8px; border-radius: 12px; font-size: 0.75em; margin-left: 10px;">&#10003; Executed</span>' } else { '<span style="background: #fff3cd; color: #856404; padding: 3px 8px; border-radius: 12px; font-size: 0.75em; margin-left: 10px;">No Execution History</span>' }
        
        $htmlContent += @"

            <div style="background: #f8f9fa; padding: 15px; margin-bottom: 10px; border-radius: 6px; border-left: 4px solid #084298;">
                <p style="margin: 0; font-weight: 600; color: #212529;">$($script.DisplayName)$executionBadge</p>
                <p style="margin: 5px 0 0 0; font-size: 0.85em; color: #6c757d;">ID: $($script.Id) | Run As: $runAsAccount</p>
                <p style="margin: 5px 0 0 0; font-size: 0.9em; color: #495057;">$scriptDesc</p>
            </div>
"@
    }
}
else {
    $htmlContent += @"

            <p style="color: #6c757d; font-style: italic;">No remediation scripts found in Intune.</p>
"@
}

$htmlContent += @"

            <h2 style="margin: 40px 0 20px 0; color: #495057; border-bottom: 2px solid #667eea; padding-bottom: 10px;">Execution Timeline</h2>
"@

if ($timeline.Count -eq 0) {
    $htmlContent += @"

            <p style="color: #6c757d; font-style: italic;">No script executions found in the logs.</p>
        </div>
"@
}
else {
    $htmlContent += @"

"@

foreach ($group in $groupedTimeline | Sort-Object Name) {
    $policy = $allScripts | Where-Object { $_.DisplayName -eq $group.Name }
    $execCount = $group.Count
    $detectionCount = ($group.Group | Where-Object { $_.Action -eq 'DetectionStart' }).Count
    $remediationCount = ($group.Group | Where-Object { $_.Action -eq 'RemediationStart' }).Count
    
    # Calculate success rate based on remediation runs
    # Group by RunId and check if the run was successful (remediation exit code = 0)
    $runs = $group.Group | Group-Object RunId
    $completedRuns = $runs | Where-Object {
        $runGroup = $_.Group
        $remediation = $runGroup | Where-Object { $_.Action -eq 'RemediationStart' }
        $remediation -and $null -ne $remediation.ExitCode
    }
    $successfulRuns = $completedRuns | Where-Object {
        $runGroup = $_.Group
        $remediation = $runGroup | Where-Object { $_.Action -eq 'RemediationStart' }
        $remediation.ExitCode -eq 0
    }
    $totalRuns = $runs.Count
    $successRate = if ($completedRuns.Count -gt 0) { [math]::Round(($successfulRuns.Count / $completedRuns.Count) * 100, 1) } else { 0 }
    
    # Get last execution
    $lastExecution = ($group.Group | Sort-Object Timestamp -Descending | Select-Object -First 1).Timestamp
    
    # Get script type from first entry
    $scriptType = ($group.Group | Select-Object -First 1).ScriptType
    
    $htmlContent += @"

            <div class="policy-section">
                <div class="policy-header" onclick="toggleSection(this)">
                    <h2>
                        <span>$($group.Name)</span>
                    </h2>
                    <div style="display: flex; align-items: center; gap: 10px;">
                        <span class="badge">$execCount executions</span>
                        <span class="chevron">&#9660;</span>
                    </div>
                </div>
                <div class="policy-content">
"@

    if ($policy) {
        $policyDesc = if ($policy.Description) { $policy.Description } else { "No description available" }
        $runAsAccount = if ($policy.RunAsAccount -eq 'system') { "System" } else { "User" }
        $enforceSignature = if ($policy.EnforceSignatureCheck) { "Yes" } else { "No" }
        $runAs32Bit = if ($policy.RunAs32Bit) { "Yes" } else { "No" }
        
        $htmlContent += @"

                    <div class="policy-info">
                        <p><strong>Policy ID:</strong> $($policy.Id)</p>
                        <p><strong>Type:</strong> $scriptType</p>
                        <p><strong>Description:</strong> $policyDesc</p>
                        <p><strong>Total Runs:</strong> $totalRuns | <strong>Completed Runs:</strong> $($completedRuns.Count) | <strong>Successful Runs:</strong> $($successfulRuns.Count)</p>
                        <p><strong>Success Rate:</strong> $successRate% (based on completed remediation runs)</p>
                        <p><strong>Last Execution:</strong> $lastExecution</p>
                        <p><strong>Run As:</strong> $runAsAccount | <strong>Enforce Signature:</strong> $enforceSignature | <strong>Run As 32-bit:</strong> $runAs32Bit</p>
                    </div>
"@
    }
    else {
        $htmlContent += @"

                    <div class="policy-info">
                        <p><strong>Policy not found in Intune</strong></p>
                        <p><strong>Type:</strong> $scriptType</p>
                        <p><strong>Total Runs:</strong> $totalRuns | <strong>Completed Runs:</strong> $($completedRuns.Count) | <strong>Successful Runs:</strong> $($successfulRuns.Count)</p>
                        <p><strong>Success Rate:</strong> $successRate% (based on completed remediation runs)</p>
                        <p><strong>Last Execution:</strong> $lastExecution</p>
                    </div>
"@
    }

    # Group by RunId to show runs together
    $runGroups = $group.Group | Sort-Object RunId, Timestamp | Group-Object RunId
    
    foreach ($run in $runGroups) {
        # Determine run status
        $runItems = $run.Group | Sort-Object Timestamp
        $remediation = $runItems | Where-Object { $_.Action -eq 'RemediationStart' }
        $runStatus = if ($remediation -and $null -ne $remediation.ExitCode) {
            if ($remediation.ExitCode -eq 0) { 'success' } else { 'failure' }
        } else { 'incomplete' }
        $runStatusText = if ($runStatus -eq 'success') { 'Successful' } elseif ($runStatus -eq 'failure') { 'Failed' } else { 'Incomplete' }
        
        $firstTimestamp = ($runItems | Select-Object -First 1).Timestamp
        
        $htmlContent += @"

                    <div class="run-header">
                        Run #$($run.Name) - Started: $firstTimestamp
                        <span class="run-status $runStatus">$runStatusText</span>
                    </div>
                    <table>
                        <thead>
                            <tr>
                                <th>Step</th>
                                <th>Timestamp</th>
                                <th>Action</th>
                                <th>Exit Code</th>
                            </tr>
                        </thead>
                        <tbody class="run-group">
"@

        $stepNum = 1
        foreach ($item in $runItems) {
            $actionClass = if ($item.Action -eq 'DetectionStart') { 'action-detection' } else { 'action-remediation' }
            $exitCodeClass = if ($null -eq $item.ExitCode) { 'unknown' } elseif ($item.ExitCode -eq 0) { 'success' } else { 'failure' }
            $exitCodeText = if ($null -eq $item.ExitCode) { '-' } else { $item.ExitCode }
            
            $htmlContent += @"

                            <tr>
                                <td>$stepNum</td>
                                <td>$($item.Timestamp)</td>
                                <td><span class="action-badge $actionClass">$($item.Action)</span></td>
                                <td><span class="exit-code $exitCodeClass">$exitCodeText</span></td>
                            </tr>
"@
            $stepNum++
        }

        $htmlContent += @"

                        </tbody>
                    </table>
"@
    }

    $htmlContent += @"

                </div>
            </div>
"@
}
}

$htmlContent += @"

        </div>
        
        <div class="footer">
            <p>Device: $env:COMPUTERNAME | User: $env:USERNAME | Report Path: $htmlFile</p>
        </div>
    </div>
    
    <script>
        function toggleSection(header) {
            const content = header.nextElementSibling;
            const chevron = header.querySelector('.chevron');
            
            content.classList.toggle('active');
            chevron.classList.toggle('active');
        }
    </script>
</body>
</html>
"@

$htmlContent | Out-File -FilePath $htmlFile -Encoding UTF8
Write-Host "HTML report generated: $htmlFile" -ForegroundColor Green

# Disconnect from Microsoft Graph
Disconnect-MgGraph | Out-Null
Write-Host "`nDisconnected from Microsoft Graph." -ForegroundColor Cyan
Write-Host ""