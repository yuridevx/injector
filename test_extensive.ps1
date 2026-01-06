$ErrorActionPreference = "Stop"

$binDir = Resolve-Path "release"
$targetAppPath = Join-Path $binDir "TargetApp.exe"
$injectorPath = Join-Path $binDir "Injector.exe"
$payloadPath = Join-Path $binDir "Payload.dll"
$logFile = "payload_log.txt"

function Run-Test {
    param (
        [string]$Description,
        [int]$PidToInject,
        [string]$DllPath,
        [bool]$ExpectSuccess,
        [string]$ExpectedErrorRegex
    )

    Write-Host "----------------------------------------------------------------"
    Write-Host "Running Test: $Description"
    Write-Host "  PID: $PidToInject"
    Write-Host "  DLL: $DllPath"

    $p = Start-Process -FilePath $injectorPath -ArgumentList "$PidToInject", "$DllPath" -PassThru -NoNewWindow -Wait -RedirectStandardOutput "test_stdout.txt" -RedirectStandardError "test_stderr.txt"
    
    $stdout = Get-Content "test_stdout.txt" -ErrorAction SilentlyContinue
    $stderr = Get-Content "test_stderr.txt" -ErrorAction SilentlyContinue
    $output = "$stdout`n$stderr"

    Write-Host "  Exit Code: $($p.ExitCode)"
    
    if ($ExpectSuccess) {
        if ($p.ExitCode -eq 0) {
            Write-Host "  [PASS] Injection succeeded as expected."
        } else {
            Write-Host "  [FAIL] Injection failed (Exit Code $($p.ExitCode)). Output:"
            Write-Host $output
            return $false
        }
    } else {
        if ($p.ExitCode -ne 0) {
            Write-Host "  [PASS] Injection failed as expected."
            if ($ExpectedErrorRegex -and ($output -match $ExpectedErrorRegex)) {
                 Write-Host "  [PASS] Error message matches regex: '$ExpectedErrorRegex'"
            } elseif ($ExpectedErrorRegex) {
                 Write-Host "  [FAIL] Error message did NOT match regex: '$ExpectedErrorRegex'"
                 Write-Host "  Actual Output:"
                 Write-Host $output
                 return $false
            }
        } else {
            Write-Host "  [FAIL] Injection SUCCEEDED but was expected to FAIL."
            return $false
        }
    }
    return $true
}

# --- Setup ---
if (Test-Path $logFile) { Remove-Item $logFile }

# Create Dummy Files
$missingDll = "missing_file.dll"
if (Test-Path $missingDll) { Remove-Item $missingDll }

$textPe = "dummy.txt"
Set-Content -Path $textPe -Value "This is not a PE file."

# Start Target
Write-Host "Starting TargetApp..."
$targetProcess = Start-Process -FilePath $targetAppPath -PassThru -NoNewWindow -WorkingDirectory $PWD
Start-Sleep -Seconds 1
$targetPid = $targetProcess.Id
Write-Host "TargetApp PID: $targetPid"

$allPassed = $true
$tempLogFile = "C:\Windows\Temp\payload_log.txt"

# --- Tests ---

# 1. Baseline Success
if (-not (Run-Test -Description "Baseline Injection" -PidToInject $targetPid -DllPath $payloadPath -ExpectSuccess $true)) { $allPassed = $false }

# 2. File Not Found
if (-not (Run-Test -Description "Missing DLL" -PidToInject $targetPid -DllPath $missingDll -ExpectSuccess $false -ExpectedErrorRegex "File Open Error")) { $allPassed = $false }

# 3. Invalid PE
if (-not (Run-Test -Description "Invalid PE (Text File)" -PidToInject $targetPid -DllPath $textPe -ExpectSuccess $false -ExpectedErrorRegex "Invalid PE Header")) { $allPassed = $false }

# 4. Invalid PID
# Note: Using a PID that likely doesn't exist. 
if (-not (Run-Test -Description "Invalid PID" -PidToInject 99999999 -DllPath $payloadPath -ExpectSuccess $false -ExpectedErrorRegex "Invalid Process")) { $allPassed = $false }

# 5. Stability / Re-injection
Write-Host "----------------------------------------------------------------"
Write-Host "Running Test: Stability (5x Re-injection)"
for ($i=1; $i -le 5; $i++) {
    Write-Host "  Iteration $i..."
    if (-not (Run-Test -Description "Re-injection #$i" -PidToInject $targetPid -DllPath $payloadPath -ExpectSuccess $true)) { 
        $allPassed = $false 
        break
    }
    Start-Sleep -Milliseconds 500
}

# Check Liveness
if (Get-Process -Id $targetPid -ErrorAction SilentlyContinue) {
    Write-Host "  [PASS] Target process is still alive."
} else {
    Write-Host "  [FAIL] Target process died."
    $allPassed = $false
}

# Check Log File
$foundLog = $false
$logContent = ""
if (Test-Path $logFile) {
    Write-Host "  [INFO] Found local log file: $logFile"
    $logContent = Get-Content $logFile
    $foundLog = $true
} elseif (Test-Path $tempLogFile) {
    Write-Host "  [INFO] Found temp log file: $tempLogFile"
    $logContent = Get-Content $tempLogFile
    $foundLog = $true
}

if ($foundLog) {
    $count = ($logContent | Select-String "\[DllMain\] Process Attach").Count
    Write-Host "  Log file entries: $count"
    # We expect at least 6 injections (1 baseline + 5 stress)
    if ($count -ge 6) {
        Write-Host "  [PASS] Log file confirms multiple injections."
    } else {
        Write-Host "  [WARN] Log file count mismatch. Expected >= 6, got $count"
    }
} else {
    Write-Host "  [FAIL] Log file not found in $logFile or $tempLogFile"
    $allPassed = $false
}

# --- Teardown ---
Stop-Process -Id $targetPid -Force
Remove-Item $textPe
Remove-Item "test_stdout.txt"
Remove-Item "test_stderr.txt"
if (Test-Path $missingDll) { Remove-Item $missingDll }
if (Test-Path $tempLogFile) { Remove-Item $tempLogFile -ErrorAction SilentlyContinue }
if (Test-Path $logFile) { Remove-Item $logFile -ErrorAction SilentlyContinue }

Write-Host "----------------------------------------------------------------"
if ($allPassed) {
    Write-Host "OVERALL RESULT: PASS"
} else {
    Write-Host "OVERALL RESULT: FAIL"
}
