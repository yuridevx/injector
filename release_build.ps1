$BuildDir = "build"
$ReleaseDir = "release"

Write-Host "Starting Release Build..."

# 1. Clean and Create Build Directory
if (Test-Path $BuildDir) {
    Write-Host "Cleaning build directory..."
    Remove-Item -Path $BuildDir -Recurse -Force
}
New-Item -Path $BuildDir -ItemType Directory -Force | Out-Null

# 2. Configure with CMake (Release)
Write-Host "Configuring CMake..."
Push-Location $BuildDir
cmake .. -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) {
    Write-Error "CMake Configuration Failed!"
    Pop-Location
    exit 1
}

# 3. Build
Write-Host "Building project..."
cmake --build . --config Release
if ($LASTEXITCODE -ne 0) {
    Write-Error "Build Failed!"
    Pop-Location
    exit 1
}
Pop-Location

# 4. Create Release Directory
if (Test-Path $ReleaseDir) {
    Write-Host "Cleaning release directory..."
    Remove-Item -Path $ReleaseDir -Recurse -Force
}
New-Item -Path $ReleaseDir -ItemType Directory -Force | Out-Null

# 5. Copy Artifacts
# Binaries are expected in build/bin/Release (MSVC default for Release config)
$BinDir = Join-Path $BuildDir "bin/Release"

# Fallback check if it's just in bin (e.g. Ninja generator)
if (-not (Test-Path $BinDir)) {
    $BinDir = Join-Path $BuildDir "bin"
}

if (Test-Path $BinDir) {
    Write-Host "Copying artifacts from $BinDir to $ReleaseDir..."

    $artifacts = @("TargetApp.exe", "Injector.exe", "Payload.dll", "ManualMapLib.lib")

    foreach ($art in $artifacts) {
        $src = Join-Path $BinDir $art
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination $ReleaseDir
            Write-Host " - Copied $art"
        } else {
            Write-Warning "Artifact not found: $src"
        }
    }

    # Copy headers for static linking
    $includeDir = Join-Path $ReleaseDir "include"
    New-Item -Path $includeDir -ItemType Directory -Force | Out-Null
    Copy-Item -Path "ManualMapLib/ManualMapper.h" -Destination $includeDir
    Write-Host " - Copied ManualMapper.h to include/"
} else {
    Write-Error "Binary directory not found: $BinDir"
    exit 1
}

Write-Host "Release Build Complete."

# 6. Generate run.ps1 script
$AbsReleaseDir = (Resolve-Path $ReleaseDir).Path
$RunScript = @"
`$InjectorPath = "$AbsReleaseDir\Injector.exe"
`$TargetPath = "$AbsReleaseDir\TargetApp.exe"
`$PayloadPath = "$AbsReleaseDir\Payload.dll"

& `$InjectorPath `$TargetPath `$PayloadPath
"@

$RunScriptPath = Join-Path $ReleaseDir "run.ps1"
Set-Content -Path $RunScriptPath -Value $RunScript
Write-Host " - Generated run.ps1"
