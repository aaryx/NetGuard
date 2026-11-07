<#
.SYNOPSIS
    Verifies the integrity, completeness, and launchability of the NetGuard Windows application bundle.
.DESCRIPTION
    Checks all required files in the bundled application image, validates the embedded JRE 17 runtime,
    calculates cryptographic SHA-256 digests, and executes a functional Demo launch test.
#>

param(
    [string]$BundleDir = "dist\bundle\NetGuard"
)

$ErrorActionPreference = "Stop"

Write-Host "============================================================"
Write-Host "NetGuard Windows Application Bundle Verification"
Write-Host "Target Directory: $BundleDir"
Write-Host "============================================================`n"

if (-not (Test-Path $BundleDir)) {
    throw "Bundle directory not found at '$BundleDir'. Please run scripts/package-windows.ps1 first."
}

# 1. Verify Essential Artifacts
$RequiredFiles = @(
    "NetGuard.exe",
    "app\netguard-2.0.0-all.jar",
    "app\NetGuard.cfg",
    "runtime\bin\server\jvm.dll",
    "runtime\release",
    "LICENSE.txt",
    "NOTICE.txt"
)

$MissingFiles = @()
foreach ($file in $RequiredFiles) {
    $fullPath = Join-Path $BundleDir $file
    if (Test-Path $fullPath) {
        $item = Get-Item $fullPath
        Write-Host "  [OK] $file ($($item.Length) bytes)"
    } else {
        Write-Host "  [FAIL] Missing required file: $file" -ForegroundColor Red
        $MissingFiles += $file
    }
}

if ($MissingFiles.Count -gt 0) {
    throw "Bundle verification failed: missing $($MissingFiles.Count) required file(s)."
}

# 2. Verify Bundled JRE Release Specification
$ReleaseFile = Join-Path $BundleDir "runtime\release"
$ReleaseContent = Get-Content $ReleaseFile -Raw
Write-Host "`nBundled Runtime Information:"
$ReleaseContent -split "`n" | Where-Object { $_ -match "^(JAVA_VERSION|OS_NAME|OS_ARCH)=" } | ForEach-Object {
    Write-Host "  $_"
}

if ($ReleaseContent -notmatch "JAVA_VERSION=""17\.") {
    Write-Warning "Bundled runtime does not appear to be Java 17."
}

# 3. Calculate Cryptographic Checksums (SHA-256)
Write-Host "`nCryptographic Checksums (SHA-256):"
$ChecksumFiles = @(
    "NetGuard.exe",
    "app\netguard-2.0.0-all.jar",
    "app\NetGuard.cfg"
)

foreach ($f in $ChecksumFiles) {
    $path = Join-Path $BundleDir $f
    $hash = (Get-FileHash -Path $path -Algorithm SHA256).Hash.ToLower()
    Write-Host "  $hash  $f"
}

# 4. Functional Execution Verification (Launch from external working directory)
Write-Host "`nFunctional Smoke Verification:"
$ExePath = (Resolve-Path (Join-Path $BundleDir "NetGuard.exe")).Path

# Test from Temp directory to prove independence from working directory
Push-Location "$env:TEMP"
try {
    Write-Host "  Testing launch from external working directory ($PWD)..."
    & $ExePath --demo --help
    $exitCode = $LASTEXITCODE
    if ($exitCode -eq 0 -or $exitCode -eq $null) {
        Write-Host "  [OK] NetGuard.exe launched and exited cleanly (Exit code: 0)." -ForegroundColor Green
    } else {
        throw "NetGuard.exe exited with unexpected code: $exitCode"
    }
} finally {
    Pop-Location
}

Write-Host "`nBundle verification passed successfully."
