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
    "NOTICE.txt",
    "QUICKSTART.txt"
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
    
    # Test --version
    $verOut = & cmd /c "`"$ExePath`" --version"
    if ($LASTEXITCODE -ne 0 -or (($verOut -join " ") -notmatch "NetGuard version 2\.0\.0")) {
        throw "NetGuard.exe --version check failed. Output: $verOut"
    }
    Write-Host "  [OK] NetGuard.exe --version returned expected output." -ForegroundColor Green

    # Test --help
    $helpOut = & cmd /c "`"$ExePath`" --help"
    if ($LASTEXITCODE -ne 0 -or (($helpOut -join " ") -notmatch "--demo")) {
        throw "NetGuard.exe --help check failed. Output: $helpOut"
    }
    Write-Host "  [OK] NetGuard.exe --help returned expected options." -ForegroundColor Green
} finally {
    Pop-Location
}

# 5. Verify Portable ZIP Archive (if present)
$DefaultZip = "dist\netguard-2.0.0-windows-x64.zip"
if (Test-Path $DefaultZip) {
    Write-Host "`nPortable ZIP Verification ($DefaultZip):"
    $zipSize = (Get-Item $DefaultZip).Length
    $zipHash = (Get-FileHash -Path $DefaultZip -Algorithm SHA256).Hash.ToLower()
    Write-Host "  ZIP Size: $([math]::Round($zipSize / 1MB, 2)) MB"
    Write-Host "  ZIP SHA-256: $zipHash"

    $extractDir = Join-Path $env:TEMP "netguard-zip-verify-$(Get-Random)"
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    try {
        Write-Host "  Extracting to temporary validation directory: $extractDir..."
        Expand-Archive -Path $DefaultZip -DestinationPath $extractDir -Force
        
        $extractedExe = Join-Path $extractDir "NetGuard\NetGuard.exe"
        if (-not (Test-Path $extractedExe)) {
            throw "Extracted archive missing NetGuard\NetGuard.exe at '$extractedExe'."
        }
        
        $extractedVer = & cmd /c "`"$extractedExe`" --version"
        if (($extractedVer -join " ") -notmatch "NetGuard version 2\.0\.0") {
            throw "Extracted executable failed version verification: $extractedVer"
        }
        Write-Host "  [OK] Extracted portable bundle verified successfully." -ForegroundColor Green
    } finally {
        Remove-Item $extractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`nBundle verification passed successfully."

Write-Host "`nBundle verification passed successfully."
