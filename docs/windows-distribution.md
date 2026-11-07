# NetGuard Windows Application Distribution Guide

This document describes the standalone Windows application bundle, its architecture, build automation, verification process, user execution guidelines, and portable ZIP distribution.

---

## 1. Overview

NetGuard 2.0 provides a self-contained, standalone Windows application distribution created via the Java `jpackage` tool. 

### Key Characteristics
- **Zero JRE Dependency**: Bundles a minimal, fully isolated Eclipse Temurin JDK 17 JRE runtime. End users do not need to install Java on their systems.
- **Native Windows Executable**: Launches directly via `NetGuard.exe` (a native Windows PE executable launcher).
- **Relocatable & Portable**: Can run from any folder, USB drive, or path (including paths with spaces).
- **Portable Distribution Archive**: Packaged as `dist/netguard-2.0.0-windows-x64.zip` containing the full application image, license notices, and `QUICKSTART.txt`.
- **Configurable Application Data Directory**: State and the SQLite database (`netguard.db`) default to `%USERPROFILE%\.netguard\`, but can be overridden via CLI option (`--data-dir <path>`), environment variable (`NETGUARD_DATA_DIR`), or Java system property (`-Dnetguard.data.dir=<path>`). This ensures the bundle runs cleanly even if installed in read-only directories like `C:\Program Files\NetGuard` or when run in isolated testing environments.

---

## 2. Bundle Structure

The packaged application is structured as follows:

```
dist/bundle/NetGuard/
├── NetGuard.exe                  # Native 64-bit Windows launcher (~449 KB)
├── LICENSE.txt                   # Apache License 2.0
├── NOTICE.txt                    # Copyright and third-party attribution notices
├── QUICKSTART.txt                # Plain-text quick start and troubleshooting guide
├── app/
│   ├── netguard-2.0.0-all.jar    # Shaded application JAR with all Java dependencies
│   └── NetGuard.cfg              # JVM launch configuration, classpath, and parameters
└── runtime/                      # Embedded Temurin JRE 17 runtime (~175 MB)
    ├── bin/
    │   └── server/jvm.dll        # JVM shared library
    ├── conf/                     # JVM security and logging policies
    ├── lib/                      # Base Java platform modules and native libraries
    └── release                   # Java runtime version descriptor (17.0.20.1)
```

---

## 3. Building the Windows Bundle and Portable ZIP

The standalone bundle and portable ZIP are produced using the PowerShell automation script located at [`scripts/package-windows.ps1`](../scripts/package-windows.ps1).

### Build Prerequisites
- 64-bit Windows 10/11
- Eclipse Temurin JDK 17 LTS installed (with `jpackage.exe` present in `bin/`)
- Apache Maven 3.9+
- Git 2.30+

### Execution Command
From the repository root in PowerShell:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1
```

### What the Script Does
1. Detects `jpackage.exe` from `JAVA_HOME`, `PATH`, or standard installation locations (`D:\tools\jdk-17`, `C:\Program Files\Eclipse Adoptium\...`).
2. Runs `mvn clean package -DskipTests` to build the fresh shaded distribution JAR (`target/netguard-2.0.0-all.jar`).
3. Invokes `jpackage --type app-image` using the host JDK 17 runtime, configuring the main launcher class `com.netguard.Launcher` and application icon `src/main/resources/icons/netguard.ico`.
4. Copies `LICENSE.txt`, `NOTICE.txt`, and generates `QUICKSTART.txt` into the root of the bundle.
5. Generates the standalone application image at `dist\bundle\NetGuard`.
6. Compresses the application image into the portable distribution ZIP: `dist\netguard-2.0.0-windows-x64.zip`.

---

## 4. Automated Bundle & Archive Verification

Verification is automated through [`scripts/verify-bundle.ps1`](../scripts/verify-bundle.ps1).

### Verification Steps
Run the verification script:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-bundle.ps1
```

The script performs five distinct integrity checks:
1. **File Completeness**: Verifies presence and non-zero size of `NetGuard.exe`, `app\netguard-2.0.0-all.jar`, `app\NetGuard.cfg`, `runtime\bin\server\jvm.dll`, `runtime\release`, `LICENSE.txt`, `NOTICE.txt`, and `QUICKSTART.txt`.
2. **Runtime Specification**: Inspects `runtime\release` to confirm the bundled JRE is Java 17.
3. **Cryptographic Checksums**: Generates SHA-256 hashes for core bundle components.
4. **Execution Independence & CLI Smoke Test**:
   - Changes working directory to `$env:TEMP` (outside repository).
   - Executes `NetGuard.exe --version` and verifies `NetGuard version 2.0.0` output.
   - Executes `NetGuard.exe --help` and verifies command line argument help output.
5. **Portable ZIP Extraction Validation**:
   - Computes SHA-256 digest and size of `dist\netguard-2.0.0-windows-x64.zip`.
   - Extracts the ZIP into a clean temporary directory.
   - Verifies the integrity of extracted files and executes `NetGuard.exe --version` from the extracted directory.
   - Automatically cleans up temporary extraction artifacts.

---

## 5. Command-Line Options and Data Directory Override

`NetGuard.exe` supports command-line arguments and transparent Windows console attachment:

| Option / Variable | Purpose |
| :--- | :--- |
| `NetGuard.exe --help` | Displays command line usage information, flags, and system properties directly in the console. |
| `NetGuard.exe --version` | Prints application version (`NetGuard version 2.0.0`) and exits. |
| `NetGuard.exe --demo` | Launches directly into offline Demo Replay Mode (47 synthetic packets, 11 detectors, TLS/DNS tracking). |
| `NetGuard.exe --data-dir <path>` | Overrides the application data directory where `netguard.db` and settings are stored. |
| `NETGUARD_DATA_DIR` | Environment variable equivalent to `--data-dir`. |
| `-Dnetguard.data.dir=<path>` | Java system property equivalent to `--data-dir`. |

### Data Directory Resolution Order
NetGuard resolves the directory for `netguard.db` and `settings.properties` in the following order:
1. `--data-dir <path>` or `--data-dir=<path>` CLI flag.
2. `-Dnetguard.data.dir=<path>` JVM system property.
3. `NETGUARD_DATA_DIR` environment variable.
4. `%USERPROFILE%\.netguard\` default path.

This mechanism ensures zero pollution of existing analyst databases during automated smoke testing or portable USB usage.

---

## 6. Execution Modes and Prerequisites

### Demo Mode (Offline Replay)
Demo Mode enables full evaluation of NetGuard's UI, protocol analyzers, stream reassembly, incident grouping, and export engines without capturing live traffic:
```powershell
.\dist\bundle\NetGuard\NetGuard.exe --demo
```
- **Prerequisites**: None. No administrative rights and no network driver required.
- **Safety**: Safe to run on any workstation or non-production system.

### Live Network Capture
To capture live packets from physical or virtual network adapters:
1. Install **Npcap** from [https://npcap.com/](https://npcap.com/) (select *"Install Npcap in WinPcap API-compatible Mode"*).
2. Launch NetGuard as Administrator:
   ```powershell
   .\dist\bundle\NetGuard\NetGuard.exe
   ```
3. Read and accept the ethical use consent dialog.
4. Select the desired adapter from the interface dropdown and click **Start Capture**.

> [!IMPORTANT]
> **No Bundled Npcap Driver**: NetGuard does not silently bundle or install kernel-mode network drivers. Installing Npcap requires explicit user consent and administrator privileges.

---

## 7. Windows SmartScreen and Unsigned Binaries

When launching `NetGuard.exe` on a fresh Windows system, Windows Defender SmartScreen may display:
> *"Windows protected your PC — Microsoft Defender SmartScreen prevented an unrecognized app from starting."*

### Why This Occurs
NetGuard is an open-source security research project. The binaries are not signed with a commercial Authenticode Extended Validation (EV) certificate, which costs hundreds of dollars annually and requires a legal corporate entity.

### Safe Verification Protocol
Do **not** disable Windows SmartScreen or OS security protections. Instead, verify cryptographic authenticity:

1. Calculate the SHA-256 digest of your executable or archive:
   ```powershell
   Get-FileHash dist\bundle\NetGuard\app\netguard-2.0.0-all.jar -Algorithm SHA256
   Get-FileHash dist\netguard-2.0.0-windows-x64.zip -Algorithm SHA256
   ```
2. Compare the output against the official hashes published in [`dist/CHECKSUMS.txt`](../dist/CHECKSUMS.txt).
3. If the hash matches, click **More info** on the SmartScreen dialog, verify the publisher name is unrecognized, and select **Run anyway**.
