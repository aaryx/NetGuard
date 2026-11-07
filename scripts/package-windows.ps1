<#
.SYNOPSIS
    Builds a reproducible standalone Windows application image using JDK 17 jpackage.
.DESCRIPTION
    Creates a self-contained NetGuard desktop application directory under dist/bundle/NetGuard
    containing the native PE launcher (NetGuard.exe), the bundled Java 17 runtime,
    all required JavaFX native libraries, application resources, and license notices.
#>

param(
    [string]$JavaHome = $env:JAVA_HOME,
    [string]$OutputDir = "dist\bundle",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

# 1. Resolve JDK 17
if (-not $JavaHome -or -not (Test-Path "$JavaHome\bin\jpackage.exe")) {
    if (Test-Path "D:\tools\jdk-17\bin\jpackage.exe") {
        $JavaHome = "D:\tools\jdk-17"
    } else {
        throw "Could not locate JDK 17 with jpackage.exe. Please set JAVA_HOME to a valid JDK 17 installation."
    }
}

$JPackage = "$JavaHome\bin\jpackage.exe"
Write-Host "Using jpackage from: $JPackage"

# 2. Build packaged shaded JAR if requested or missing
$ShadedJar = "target\netguard-2.0.0-all.jar"
if (-not $SkipBuild -or -not (Test-Path $ShadedJar)) {
    Write-Host "Compiling and packaging shaded JAR with Maven..."
    $env:JAVA_HOME = $JavaHome
    $env:PATH = "$JavaHome\bin;$env:PATH"
    
    $MvnCmd = if (Test-Path ".\mvnw.cmd") { ".\mvnw.cmd" } elseif (Test-Path "D:\tools\apache-maven-3.9.9\bin\mvn.cmd") { "D:\tools\apache-maven-3.9.9\bin\mvn.cmd" } else { "mvn" }
    & $MvnCmd clean package -DskipTests --batch-mode
    if ($LASTEXITCODE -ne 0) {
        throw "Maven packaging failed with exit code $LASTEXITCODE."
    }
}

if (-not (Test-Path $ShadedJar)) {
    throw "Target shaded JAR not found at $ShadedJar."
}

# 3. Prepare jpackage input directory
$InputDir = "target\jpackage-input"
if (Test-Path $InputDir) { Remove-Item -Recurse -Force $InputDir }
New-Item -ItemType Directory -Path $InputDir -Force | Out-Null
Copy-Item $ShadedJar "$InputDir\netguard-2.0.0-all.jar" -Force

# 4. Prepare output directory
if (Test-Path $OutputDir) {
    Write-Host "Cleaning existing output directory: $OutputDir"
    Remove-Item -Recurse -Force $OutputDir
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# 5. Execute jpackage to produce app-image
Write-Host "Generating Windows application image with jpackage..."
& $JPackage --type app-image `
    --name "NetGuard" `
    --app-version "2.0.0" `
    --vendor "NetGuard Project" `
    --copyright "Copyright (C) 2026 NetGuard Authors" `
    --description "Local Network Packet Sniffer & Defensive Security Analyzer" `
    --input $InputDir `
    --main-jar "netguard-2.0.0-all.jar" `
    --main-class "com.netguard.Launcher" `
    --dest $OutputDir `
    --java-options "-Dnetguard.packaged=true" `
    --java-options "-Djna.library.path=C:\Windows\System32\Npcap;C:\Windows\System32"

if ($LASTEXITCODE -ne 0) {
    throw "jpackage failed with exit code $LASTEXITCODE."
}

# 6. Copy license and essential notices into bundle
$AppDir = "$OutputDir\NetGuard"
if (Test-Path "LICENSE") {
    Copy-Item "LICENSE" "$AppDir\LICENSE.txt" -Force
}

$NoticeContent = @"
NetGuard 2.0 - Local Network Packet Sniffer & Defensive Security Analyzer
Copyright (C) 2026 NetGuard Authors

This software is distributed under the Apache License, Version 2.0.
See LICENSE.txt for details.

THIRD-PARTY COMPONENTS INCLUDED IN THIS BUNDLE:
- Eclipse Temurin OpenJDK 17 (GPLv2 + Classpath Exception)
- OpenJFX / JavaFX 21 (GPLv2 + Classpath Exception)
- Pcap4J 1.8.2 (Apache 2.0)
- JNA 5.3.1 (Apache 2.0 / LGPL 2.1)
- SQLite JDBC 3.45.2.0 (Apache 2.0)
- Apache PDFBox 3.0.2 (Apache 2.0)
- SLF4J 2.0.16 (MIT) & Logback 1.5.16 (EPL 1.0 / LGPL 2.1)

PREREQUISITE NOTICE FOR LIVE NETWORK MONITORING:
- Standalone Demo Mode runs out-of-the-box in pure Java without native drivers.
- Live network packet capture on Windows requires Npcap (https://npcap.com) installed
  in WinPcap API-compatible mode and appropriate administrative permissions.
- In accordance with defensive privacy guarantees, Npcap is NOT bundled or silently installed.
"@
Set-Content -Path "$AppDir\NOTICE.txt" -Value $NoticeContent -Encoding UTF8

# 7. Generate QUICKSTART.txt
$QuickstartContent = @"
================================================================================
NetGuard 2.0 - Standalone Portable Windows Distribution
================================================================================

NetGuard is a local network packet sniffer, protocol analyzer, and defensive
security investigation workbench.

This standalone distribution bundles an embedded Eclipse Temurin JRE 17 runtime.
NO pre-installed Java is required on your computer.

--------------------------------------------------------------------------------
1. QUICK START
--------------------------------------------------------------------------------

A. Standalone Demo Mode (Zero Prerequisites / Offline Evaluation):
   - Double-click 'NetGuard.exe' and click 'Demo Mode', OR run from PowerShell/cmd:
     .\NetGuard.exe --demo
   - Replays the built-in 47-packet synthetic capture fixture directly in pure Java.
   - Evaluates all 11 security detectors, TLS/DNS trackers, and sanitized PCAP export
     without needing administrator privileges or network capture drivers.

B. Live Network Capture Mode:
   - PREREQUISITE: Install Npcap (version 1.70+ recommended) from https://npcap.com/
     During installation, select: "Install Npcap in WinPcap API-compatible Mode".
   - Launch 'NetGuard.exe' as Administrator (or ensure your user is in the npcap group).
   - Read and accept the ethical monitoring consent dialog.
   - Select your physical/Wi-Fi adapter from the interface dropdown and click 'Start Capture'.

C. Command-Line Options:
   - .\NetGuard.exe --help             Display usage information and exit
   - .\NetGuard.exe --version          Print version information and exit
   - .\NetGuard.exe --demo             Launch directly into Demo Mode
   - .\NetGuard.exe --data-dir <path>  Override application data directory (default: ~/.netguard)

--------------------------------------------------------------------------------
2. DATA STORAGE & PRIVACY
--------------------------------------------------------------------------------
- Database & Settings: Stored in '%USERPROFILE%\.netguard\netguard.db' by default.
  The application does NOT write to the installation directory, allowing it to run
  from read-only locations such as 'C:\Program Files\NetGuard'.
- In-Transit Credential Protection: Cleartext passwords and authentication tokens
  are automatically masked (****) in all UI tables, hex views, and exported reports.
- Zero Cloud Telemetry: NetGuard performs 100% local analysis. No packet data or
  telemetry is ever sent over the network.

--------------------------------------------------------------------------------
3. WINDOWS DEFENDER SMARTSCREEN & SECURITY
--------------------------------------------------------------------------------
When launching on fresh Windows installations, Windows Defender SmartScreen may
show "Windows protected your PC" because NetGuard is an open-source research project
without an expensive commercial Authenticode EV code-signing certificate.

To verify authenticity before running:
1. Open PowerShell and calculate the SHA-256 hash of the application jar:
   Get-FileHash app\netguard-2.0.0-all.jar -Algorithm SHA256
2. Compare with the official release checksums published in the NetGuard repository:
   https://github.com/aaryx/NetGuard/blob/main/dist/CHECKSUMS.txt
3. Click "More info" -> "Run anyway".

--------------------------------------------------------------------------------
4. LICENSE & NOTICES
--------------------------------------------------------------------------------
- NetGuard is released under the Apache License, Version 2.0.
- See LICENSE.txt and NOTICE.txt for complete licensing and attribution information.
================================================================================
"@
Set-Content -Path "$AppDir\QUICKSTART.txt" -Value $QuickstartContent -Encoding UTF8

# 8. Create versioned portable distribution ZIP archive
$ZipPath = "dist\netguard-2.0.0-windows-x64.zip"
if (Test-Path $ZipPath) {
    Remove-Item $ZipPath -Force
}
Write-Host "`nGenerating portable distribution ZIP archive: $ZipPath..."
Compress-Archive -Path $AppDir -DestinationPath $ZipPath -CompressionLevel Optimal
$zipItem = Get-Item $ZipPath
$zipHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLower()

Write-Host "`nWindows application image successfully generated at: $AppDir"
Write-Host "Executable: $AppDir\NetGuard.exe"
Write-Host "Portable ZIP: $ZipPath ($([math]::Round($zipItem.Length / 1MB, 2)) MB)"
Write-Host "ZIP SHA-256: $zipHash"
