# NetGuard Build Automation and CI/CD Specification

This document details the build system, test grouping architecture, automated CI/CD pipelines, and dependency maintenance workflows for NetGuard 2.0.

---

## 1. Environment Prerequisites

Building and packaging NetGuard requires:

| Requirement | Supported Version | Notes |
| :--- | :--- | :--- |
| **Java Development Kit (JDK)** | **JDK 17 LTS** (Temurin 17.0.x recommended) | NetGuard targets Java 17 bytecode (`<release>17</release>`). Java 17 runtime compatibility is strictly enforced. |
| **Apache Maven** | **3.8.x or 3.9.x** | Build, dependency resolution, test orchestration, and shading. |
| **Git** | 2.30+ | Version control and source archiving. |
| **Operating System** | Windows 10/11 x64, Ubuntu 22.04+ LTS, macOS 12+ | Cross-platform build supported. Standalone application packaging (`jpackage`) is host-platform specific. |
| **Npcap / libpcap** | Optional (for live capture only) | Not required for building, default testing, or Demo Mode. |

---

## 2. Test Suites and Maven Profiles

NetGuard organizes its 131 automated tests into clean, purposeful groups to ensure headless CI environments and developer workstations can run fast, deterministic validations without requiring GUI displays, administrator permissions, or network drivers.

### Test Groups Summary

| Profile / Target | Surefire Selection | Test Count | Classes | Execution Environment |
| :--- | :--- | :--- | :--- | :--- |
| **Default Unit Tests** | Excludes `@Tag("javafx")`, `@Tag("native-capture")` | **127** | 33 | Headless, no display, no driver required (~10s) |
| **JavaFX Tests (`-Pjavafx-tests`)** | Includes `@Tag("javafx")` | **3** | 3 | GUI display or virtual frame buffer (`Xvfb`) (~13s) |
| **All Automated Tests (`-Pall-tests`)** | Excludes `@Tag("native-capture")` | **130** | 36 | Complete regression suite combining unit + JavaFX (~16s) |
| **Native Capture (`-Pnative-capture-tests`)** | Includes `@Tag("native-capture")` | **1** | 1 | Requires installed Npcap / libpcap driver (~12s) |

### Test Group Definitions

1. **Default Unit Tests (`mvn test`)**:
   - Covers packet parsing (Ethernet, IPv4, IPv6, TCP, UDP, ARP, ICMP, DNS), 11 security detectors, SQLite persistence, settings repository, TCP stream reassembly, TLS SNI/handshake extraction, DNS transaction tracking, and incident grouping.
   - Requires zero system dependencies, no display server, and no network access.

2. **JavaFX Integration Tests (`mvn test -Pjavafx-tests`)**:
   - Covers `GuiSmokeCheckTest` (JavaFX thread initialization, window rendering), `UiBufferBoundsTest` (burst rate rendering and ring buffer thresholds), and `PrivacyEndToEndTest` (anonymization dialog workflow).
   - On Linux, executes cleanly inside virtual displays using `xvfb-run`.

3. **Full Automated Test Suite (`mvn test -Pall-tests`)**:
   - Runs all 130 unit and JavaFX integration tests in a single run.

4. **Native Capture Integration Test (`mvn test -Pnative-capture-tests`)**:
   - Tests `LiveCaptureIntegrationTest` to safely verify Pcap4J adapter enumeration and interface metadata without opening active promiscuous capture sockets. Gracefully skips if no packet capture driver is installed.

---

## 3. Local Build Commands

### Standard Compilation
```bash
mvn clean compile
```

### Running Default Unit Tests
```bash
mvn test
```

### Running JavaFX Integration Tests
```bash
# Windows
mvn test -Pjavafx-tests

# Linux (using Xvfb)
xvfb-run --auto-servernum mvn test -Pjavafx-tests
```

### Running the Entire Automated Test Suite (130 Tests)
```bash
mvn test -Pall-tests
```

### Packaging the Application
Produces both the thin JAR (`target/netguard-2.0.0.jar`) and the shaded all-in-one distribution JAR (`target/netguard-2.0.0-all.jar`):
```bash
mvn clean package -DskipTests
```

### Running Packaged Distribution in Demo Mode
```bash
# Offline demo launch without native adapter enumeration
java "-Dnetguard.disableNativeCapture=true" -jar target/netguard-2.0.0-all.jar --demo
```

### CLI Inspection Commands
```bash
# Check version
java -jar target/netguard-2.0.0-all.jar --version

# Display CLI help
java -jar target/netguard-2.0.0-all.jar --help
```

---

## 4. GitHub Actions CI Pipeline

The continuous integration workflow is defined in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

### Workflow Triggers
- Pushes to the `main` branch.
- Pull requests targeting `main`.
- Manual on-demand execution via `workflow_dispatch`.

### Security and Hardening
- **Minimal Permissions**: The workflow requests strictly `contents: read` to prevent unauthorized write or release modifications.
- **Dependency Caching**: Maven artifacts are cached using `actions/setup-java@v4` (`cache: 'maven'`) keyed to `pom.xml`.
- **Reproducible Runtimes**: Uses official Eclipse Temurin JDK 17 distribution on both runners.

### Execution Matrix

```mermaid
flowchart TD
    Trigger([Push / PR to main]) --> Matrix

    subgraph Matrix ["Build Matrix"]
        Ubuntu["ubuntu-22.04 (Linux)"]
        Windows["windows-2022 (Windows)"]
    end

    Ubuntu --> U_Checkout[Checkout Code]
    U_Checkout --> U_JDK[Set up Temurin JDK 17 & Maven Cache]
    U_JDK --> U_Xvfb[Install Xvfb & Mesa Libraries]
    U_Xvfb --> U_Unit[mvn clean test (127 Unit Tests)]
    U_Unit --> U_JFX[xvfb-run mvn test -Pjavafx-tests (3 UI Tests)]
    U_JFX --> U_Package[mvn package -DskipTests]
    U_Package --> U_Demo[Verify Demo Launch via --help]

    Windows --> W_Checkout[Checkout Code]
    W_Checkout --> W_JDK[Set up Temurin JDK 17 & Maven Cache]
    W_JDK --> W_Unit[mvn clean test (127 Unit Tests)]
    W_Unit --> W_JFX[mvn test -Pjavafx-tests (3 UI Tests)]
    W_JFX --> W_Package[mvn package -DskipTests]
    W_Package --> W_Demo[Verify Demo Launch via --help]

    U_Unit -. On Failure .-> Artifacts[Upload Surefire Reports Artifact]
    W_Unit -. On Failure .-> Artifacts
    U_JFX -. On Failure .-> Artifacts
    W_JFX -. On Failure .-> Artifacts
```

### Diagnostic Failure Artifacts
When tests fail, Surefire XML and TXT reports are captured and uploaded automatically as GitHub Actions artifacts (`surefire-reports-${{ matrix.os }}`) with a 7-day retention period.

---

## 5. Automated Dependency Maintenance

Dependency maintenance is automated via [`.github/dependabot.yml`](../.github/dependabot.yml).

### Configuration Details
1. **Maven Dependencies**:
   - Checked weekly on Mondays at 04:00 UTC.
   - Grouped into:
     - `production-dependencies`: Core runtime libraries (`org.xerial:sqlite-jdbc`, `org.apache.pdfbox:*`, `ch.qos.logback:*`, `org.slf4j:*`).
     - `test-dependencies`: Unit test libraries (`org.junit.jupiter:*`, `org.mockito:*`, `org.testfx:*`).
     - `maven-plugins`: Build plugins (`maven-compiler-plugin`, `maven-surefire-plugin`, `maven-shade-plugin`).
2. **GitHub Actions**:
   - Checked weekly for official Action runner updates (`actions/checkout`, `actions/setup-java`, `actions/upload-artifact`).
