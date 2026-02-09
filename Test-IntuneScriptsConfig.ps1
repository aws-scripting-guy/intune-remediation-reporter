#Requires -Modules Microsoft.Graph.Authentication

<#
.SYNOPSIS
    Test script to verify Intune script configuration and assignments.

.DESCRIPTION
    Checks Platform Scripts and Remediation Scripts from Intune,
    shows assignment status, and correlates with local execution history.
#>

Write-Host ""
Write-Host "===============================================================================" -ForegroundColor Cyan
Write-Host "                    INTUNE SCRIPTS CONFIGURATION TEST                           " -ForegroundColor Cyan
Write-Host "===============================================================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Yellow
try {
    $context = Get-MgContext
    if (-not $context) {
        Connect-MgGraph -Scopes "DeviceManagementConfiguration.Read.All" -NoWelcome
    }
    else {
        Write-Host "[OK] Already connected as: $($context.Account)" -ForegroundColor Green
    }
}
catch {
    Write-Error "Failed to connect: $_"
    exit 1
}

Write-Host ""
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host "  GRAPH API CONNECTION                                                          " -ForegroundColor DarkCyan
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ""

$ctx = Get-MgContext
if ($ctx) {
    Write-Host "  Connected Session:" -ForegroundColor White
    Write-Host "    Account:        $($ctx.Account)" -ForegroundColor Cyan
    Write-Host "    Tenant ID:      $($ctx.TenantId)" -ForegroundColor DarkGray
    Write-Host "    Auth Type:      $($ctx.AuthType)" -ForegroundColor DarkGray
    Write-Host "    Environment:    $($ctx.Environment)" -ForegroundColor DarkGray
    Write-Host ""
    
    Write-Host "  Permissions (Scopes):" -ForegroundColor White
    if ($ctx.Scopes -and $ctx.Scopes.Count -gt 0) {
        foreach ($scope in ($ctx.Scopes | Sort-Object)) {
            Write-Host "    * $scope" -ForegroundColor Green
        }
    }
    else {
        Write-Host "    * No scopes available" -ForegroundColor DarkGray
    }
}
else {
    Write-Host "  [WARN] No active Graph context found" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host "  PLATFORM SCRIPTS (Devices > Scripts)                                         " -ForegroundColor Magenta
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ""

$platformScripts = $null
try {
    Write-Host "Querying: Get-MgBetaDeviceManagementScript -All" -ForegroundColor Gray
    $platformScripts = Get-MgBetaDeviceManagementScript -All -ErrorAction Stop
    
    if ($platformScripts.Count -gt 0) {
        Write-Host "[OK] Found $($platformScripts.Count) Platform Script(s)" -ForegroundColor Green
        Write-Host ""
        
        foreach ($script in ($platformScripts | Sort-Object DisplayName)) {
            Write-Host "  * $($script.DisplayName)" -ForegroundColor White
            Write-Host "    ID: $($script.Id)" -ForegroundColor DarkGray
            Write-Host "    Description: $(if ($script.Description) { $script.Description } else { 'None' })" -ForegroundColor DarkGray
            Write-Host "    Run As: $(if ($script.RunAsAccount -eq 'system') { 'System' } else { 'User' })" -ForegroundColor DarkGray
            Write-Host "    File: $($script.FileName)" -ForegroundColor DarkGray
            
            # Check for assignments
            try {
                $assignments = Get-MgBetaDeviceManagementScriptAssignment -DeviceManagementScriptId $script.Id -ErrorAction SilentlyContinue
                if ($assignments) {
                    Write-Host "    Assignments: $($assignments.Count) group(s)" -ForegroundColor Cyan
                }
                else {
                    Write-Host "    Assignments: Not assigned" -ForegroundColor Yellow
                }
            }
            catch {
                Write-Host "    Assignments: Unable to retrieve" -ForegroundColor DarkYellow
            }
            
            Write-Host ""
        }
    }
    else {
        Write-Host "[WARN] No Platform Scripts found in Intune" -ForegroundColor Yellow
        Write-Host "  This could mean:" -ForegroundColor DarkGray
        Write-Host "  * No scripts configured under Devices > Scripts" -ForegroundColor DarkGray
    }
}
catch {
    Write-Host "[ERROR] Failed to retrieve Platform Scripts" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor DarkRed
}

Write-Host ""
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host "  REMEDIATION SCRIPTS (Devices > Remediations)                                 " -ForegroundColor Blue
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ""

$remediationScripts = $null
try {
    Write-Host "Querying: Get-MgBetaDeviceManagementDeviceHealthScript -All" -ForegroundColor Gray
    $remediationScripts = Get-MgBetaDeviceManagementDeviceHealthScript -All -ErrorAction Stop
    
    if ($remediationScripts.Count -gt 0) {
        Write-Host "[OK] Found $($remediationScripts.Count) Remediation Script(s)" -ForegroundColor Green
        Write-Host ""
        
        foreach ($script in ($remediationScripts | Sort-Object DisplayName)) {
            Write-Host "  * $($script.DisplayName)" -ForegroundColor White
            Write-Host "    ID: $($script.Id)" -ForegroundColor DarkGray
            Write-Host "    Description: $(if ($script.Description) { $script.Description } else { 'None' })" -ForegroundColor DarkGray
            Write-Host "    Run As: $(if ($script.RunAsAccount -eq 'system') { 'System' } else { 'User' })" -ForegroundColor DarkGray
            Write-Host "    Publisher: $(if ($script.Publisher) { $script.Publisher } else { 'N/A' })" -ForegroundColor DarkGray
            
            # Check for assignments
            try {
                $assignments = Get-MgBetaDeviceManagementDeviceHealthScriptAssignment -DeviceHealthScriptId $script.Id -ErrorAction SilentlyContinue
                if ($assignments) {
                    Write-Host "    Assignments: $($assignments.Count) group(s)" -ForegroundColor Cyan
                }
                else {
                    Write-Host "    Assignments: Not assigned" -ForegroundColor Yellow
                }
            }
            catch {
                Write-Host "    Assignments: Unable to retrieve" -ForegroundColor DarkYellow
            }
            
            Write-Host ""
        }
    }
    else {
        Write-Host "[WARN] No Remediation Scripts found in Intune" -ForegroundColor Yellow
        Write-Host "  This could mean:" -ForegroundColor DarkGray
        Write-Host "  * No scripts configured under Devices > Remediations" -ForegroundColor DarkGray
    }
}
catch {
    Write-Host "[ERROR] Failed to retrieve Remediation Scripts" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor DarkRed
}

Write-Host ""
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host "  LOCAL EXECUTION HISTORY (Last 90 Days)                                       " -ForegroundColor Green
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ""

# Check local logs
$logPath = "$env:ProgramData\Microsoft\IntuneManagementExtension\Logs"

if (Test-Path $logPath) {
    Write-Host "Scanning logs: $logPath" -ForegroundColor Gray
    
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
    
    if ($logs.Count -gt 0) {
        Write-Host "[OK] Found $($logs.Count) log file(s)" -ForegroundColor Green
        Write-Host ""
        
        # Quick scan for script executions
        $ninetyDaysAgo = (Get-Date).AddDays(-90)
        $entries = Select-String -Path $logs.FullName `
            -Pattern "cmd line for running powershell.*detect\.ps1|cmd line for running powershell.*remediate\.ps1" `
            -ErrorAction SilentlyContinue |
            ForEach-Object {
                if ($_.Line -match 'time="([^"]+)"') { $time = $Matches[1] -replace '\..*$', '' }
                if ($_.Line -match 'date="([^"]+)"') { $date = $Matches[1] }
                
                if ($time -and $date) {
                    try {
                        $logDate = [DateTime]::ParseExact($date, "M-d-yyyy", $null)
                        if ($logDate -ge $ninetyDaysAgo) {
                            if ($_.Line -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
                                $Matches[1]
                            }
                        }
                    }
                    catch {
                        # Silently ignore date parsing errors
                    }
                }
            }
        
        $executedGUIDs = $entries | Select-Object -Unique
        
        Write-Host "Script Executions Found: $($executedGUIDs.Count) unique script(s)" -ForegroundColor Cyan
        Write-Host ""
        
        # Correlate with Intune scripts
        $allScripts = @()
        if ($platformScripts) {
            $allScripts += $platformScripts | ForEach-Object {
                [PSCustomObject]@{
                    Type = "Platform"
                    DisplayName = $_.DisplayName
                    Id = $_.Id
                }
            }
        }
        if ($remediationScripts) {
            $allScripts += $remediationScripts | ForEach-Object {
                [PSCustomObject]@{
                    Type = "Remediation"
                    DisplayName = $_.DisplayName
                    Id = $_.Id
                }
            }
        }
        
        if ($allScripts.Count -gt 0) {
            foreach ($script in ($allScripts | Sort-Object Type, DisplayName)) {
                $executed = $executedGUIDs -contains $script.Id
                $icon = if ($executed) { "[X]" } else { "[ ]" }
                $color = if ($executed) { "Green" } else { "DarkGray" }
                
                Write-Host "  $icon [$($script.Type)] $($script.DisplayName)" -ForegroundColor $color
            }
        }
    }
    else {
        Write-Host "[WARN] No relevant log files found" -ForegroundColor Yellow
    }
}
else {
    Write-Host "[WARN] Log path not found: $logPath" -ForegroundColor Yellow
    Write-Host "  This device may not be Intune-managed or logs are not accessible" -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host "  SUMMARY                                                                       " -ForegroundColor White
Write-Host "-------------------------------------------------------------------------------" -ForegroundColor Gray
Write-Host ""

$platformCount = if ($platformScripts) { $platformScripts.Count } else { 0 }
$remediationCount = if ($remediationScripts) { $remediationScripts.Count } else { 0 }
$executedCount = if ($executedGUIDs) { $executedGUIDs.Count } else { 0 }

Write-Host "  Platform Scripts:     $platformCount" -ForegroundColor $(if ($platformCount -gt 0) { "Cyan" } else { "DarkGray" })
Write-Host "  Remediation Scripts:  $remediationCount" -ForegroundColor $(if ($remediationCount -gt 0) { "Cyan" } else { "DarkGray" })
Write-Host "  Total in Intune:      $($platformCount + $remediationCount)" -ForegroundColor White
Write-Host "  Executed Locally:     $executedCount" -ForegroundColor $(if ($executedCount -gt 0) { "Green" } else { "DarkGray" })

Write-Host ""
Write-Host "===============================================================================" -ForegroundColor Cyan
Write-Host ""

Disconnect-MgGraph | Out-Null
Write-Host "[OK] Disconnected from Microsoft Graph" -ForegroundColor Green
Write-Host ""

