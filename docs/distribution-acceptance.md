# NetGuard 2.0 Distribution Acceptance Report

**Date**: 2026-11-07  
**Build Target**: Windows x86_64 Standalone Executable & Portable Archive  
**Version**: `2.0.0`  
**Distribution Artifacts**:
- Executable Bundle: `dist/bundle/NetGuard/NetGuard.exe`
- Portable Archive: `dist/netguard-2.0.0-windows-x64.zip`
- Application Shaded JAR: `dist/netguard-2.0.0-all.jar`
- Source Archive: `dist/netguard-2.0.0-src.zip`

---

## 1. Acceptance Test Matrix

| ID | Test Category / Objective | Verification Method & Evidence | Status |
| :--- | :--- | :--- | :---: |
| **TC-01** | **Standalone Launch (`NetGuard.exe`)** | Executed `dist\bundle\NetGuard\NetGuard.exe` directly without external launcher. PE32+ 64-bit launcher successfully initialized. | **PASS** |
| **TC-02** | **CLI `--version` Handling** | Executed `NetGuard.exe --version` from external directory. Win32 console attached; printed `NetGuard version 2.0.0`; exited code 0 without GUI startup. | **PASS** |
| **TC-03** | **CLI `--help` Handling** | Executed `NetGuard.exe --help`. Win32 console attached; displayed full command line flags, environment variables, and system properties; exited code 0 without GUI startup. | **PASS** |
| **TC-04** | **Bundled Java 17 Runtime** | Inspected `runtime/release` (`JAVA_VERSION="17.0.20.1"`). Process execution verified using bundled `runtime\bin\server\jvm.dll`. System Java not required. | **PASS** |
| **TC-05** | **External Working Directory Launch** | Changed working directory to `$env:TEMP` (outside repo) and invoked `dist\bundle\NetGuard\NetGuard.exe`. Launch succeeded without relative path failures. | **PASS** |
| **TC-06** | **Execution from Paths with Spaces** | Copied bundle to `target/test bundle with spaces/NetGuard/`. Launched with spaced data directory. Executable and runtime executed without path truncation. | **PASS** |
| **TC-07** | **Offline Demo Replay (`--demo`)** | Launched `NetGuard.exe --demo` with native capture disabled. 47 synthetic packets processed, 10 security alerts generated, conversations indexed, SQLite database populated. | **PASS** |
| **TC-08** | **Application Data Isolation (`--data-dir`)** | Evaluated `--data-dir <custom_path>`, `NETGUARD_DATA_DIR`, and `-Dnetguard.data.dir`. Database and settings created strictly in target folder; zero files written to bundle installation folder. | **PASS** |
| **TC-09** | **User Session State Preservation** | Ran tests and demo replay with isolated data directories. Confirmed user's existing database at `%USERPROFILE%\.netguard\netguard.db` remained completely unmodified. | **PASS** |
| **TC-10** | **Portable ZIP Packaging & Extraction** | Compressed bundle into `dist/netguard-2.0.0-windows-x64.zip` (74.88 MB). Extracted to temporary folder, validated file integrity, executed extracted binary `--version`. | **PASS** |
| **TC-11** | **Automated Headless & UI Tests** | Executed full Maven test suite under JDK 17: 132 unit tests and 3 JavaFX integration tests (total 135 tests) passed with 0 failures and 0 errors. | **PASS** |
| **TC-12** | **Desktop UI Visual Usability & Layout** | Visual layout check (virtual packet table scrolling, hex dump masking, responsive dialog scaling, chart rendering) requires interactive desktop display capture. Headless tests passed, but physical rendering is unverified. | **NOT VERIFIED** |
| **TC-13** | **Live Network Packet Capture** | Npcap 1.88 library detected and driver linkage verified (`LiveCaptureIntegrationTest` passed). Actual promiscuous packet acquisition on physical adapter requires explicit operator authorization and physical network traffic. | **NOT VERIFIED** |

---

## 2. Standalone Windows Bundle Details

### Binary Profile
- **Executable**: `dist\bundle\NetGuard\NetGuard.exe`
- **Architecture**: Windows x86_64 PE (Portable Executable)
- **Subsystem**: Win32 GUI (`IMAGE_SUBSYSTEM_WINDOWS_GUI`) with JNA `AttachConsole(-1)` support for synchronous console output during CLI invocation (`--help`, `--version`).
- **Bundled JRE**: Eclipse Temurin OpenJDK 17.0.20.1 (minimal jlink image containing `java.base`, `java.desktop`, `java.sql`, `jdk.unsupported`).

### Bundled Files and Checksums
```
dist/bundle/NetGuard/
├── NetGuard.exe                 [SHA-256: ef8aca0718c670ff85b384da02008ae4ba99891efd23c63cd492af3f2d5dc407]
├── LICENSE.txt                  [SHA-256: 2b8b815229aa8a61e483fb4b41424e48d99d11ff377e7366b706b3504c822d51]
├── NOTICE.txt                   [SHA-256: 0a93df5b9a89c425da736bebf436c6a6669f379c6d591873ea8fc19545dcfe2a]
├── QUICKSTART.txt               [SHA-256: dcbe1a3e8ef634d3ea2d38be2996d93e15774a35cf571ef2e8ceb264e1837ff2]
├── app/
│   ├── netguard-2.0.0-all.jar   [SHA-256: 6e2e04fd6b29d08c733d83a0e52c298a01a1f6a962db12ed8d588b6bc6217010]
│   └── NetGuard.cfg             [SHA-256: 7f86006b008f68c498350a1899a349f03c08ebcfd7c6bb90caf0d30081903f39]
└── runtime/                     [Embedded Temurin JRE 17.0.20.1]
```

---

## 3. User Journey & Acceptance Scenarios

### Scenario A: First Launch & Help Exploration
- **Command**: `.\NetGuard.exe --help`
- **Observed Behavior**: Console attaches immediately, prints comprehensive options table, and terminates with code 0 without starting JavaFX runtime or displaying blank windows.
- **Result**: **PASS**

### Scenario B: Zero-Prerequisite Demo Replay
- **Command**: `.\NetGuard.exe --demo --data-dir <temp_dir>`
- **Observed Behavior**: 
  1. Demo capture worker replays the 47-packet synthetic fixture.
  2. Protocol analyzers parse Ethernet, IPv4, ARP, TCP, UDP, DNS, TLS, and HTTP layers.
  3. Security engine raises 10 security alerts across 11 built-in heuristics (including Plaintext Telnet, HTTP Basic Auth, Port Scan, Insecure DNS, and Self-Signed TLS).
  4. Session metadata recorded in SQLite database `netguard.db` (verified tables: `sessions`, `packet_metadata`, `alerts`, `conversations`).
  5. Installation folder `dist\bundle\NetGuard` remained entirely read-only (zero file creations/modifications).
- **Result**: **PASS**

### Scenario C: Data Directory Isolation
- **Verification**: Tested data directory priority (`--data-dir` > `-Dnetguard.data.dir` > `NETGUARD_DATA_DIR` > default).
- **Observed Behavior**: Running with `--data-dir` created the isolated database in the requested directory and did not modify the user's primary database at `C:\Users\<user>\.netguard\netguard.db`.
- **Result**: **PASS**

### Scenario D: Path Tolerance (Spaces and Quotes)
- **Verification**: Executed bundle from path `D:\Project\NetGuard\target\test bundle with spaces\NetGuard\NetGuard.exe` targeting data directory `target\test bundle with spaces\data folder with spaces`.
- **Observed Behavior**: Process launched cleanly, SQLite connection established at `jdbc:sqlite:...data folder with spaces\netguard.db`, all 47 packets recorded.
- **Result**: **PASS**

---

## 4. Verification Limitations & Honest Disclosure

1. **Simulated Clean Environment vs Bare-Metal VM**:
   - Verification was conducted inside process-isolated PowerShell sessions with stripped environment variables (`JAVA_HOME`, `PATH`), isolated working directories (`$env:TEMP`), and isolated data paths (`--data-dir`).
   - While this proves that `NetGuard.exe` does not depend on system Java, testing on a completely bare-metal Windows installation without development tools installed remains recommended prior to commercial distribution.

2. **Visual Desktop Usability (`NOT VERIFIED`)**:
   - Automated JavaFX headless tests (`GuiSmokeCheckTest`, `PrivacyEndToEndTest`, `UiBufferBoundsTest`) confirm scene graph creation, event handling, controller binding, and memory bounds.
   - However, human visual inspection of DPI scaling, font clarity, table column proportions, and hex dump formatting could not be performed due to the lack of an interactive desktop capture display in the automated environment.

3. **Live Network Capture (`NOT VERIFIED`)**:
   - `LiveCaptureIntegrationTest` verified that Pcap4J successfully identifies and loads the native Npcap DLL (`Npcap version 1.88`).
   - Live packet capture on a physical interface was not executed to prevent unauthorized transmission or capture on the host network.
