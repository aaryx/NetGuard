# Contributing to NetGuard

Thank you for your interest in contributing to **NetGuard – Local Network Packet Sniffer & Security Analyzer**!

NetGuard is an open-source, passive network investigation tool designed for network troubleshooting, protocol analysis, and local defensive security auditing.

---

## 1. Guiding Principles & Scope

Before proposing code changes, please review our core architectural and ethical boundaries:

- **Strictly Passive**: NetGuard analyzes network traffic passively via libpcap/Npcap or PCAP replay. We **strictly reject** contributions that implement:
  - Active scanning, port knocking, or host discovery probes.
  - Packet injection, spoofing, man-in-the-middle attacks, or replay modifications.
  - Automated credential cracking, exploitation, or offensive payloads.
  - Telemetry collection, cloud reporting, or phone-home mechanisms.
- **Privacy by Default**: Packet payloads containing credentials or personally identifiable information must support sanitization and pseudonymization.
- **Zero Administrative Lock-in**: The core application, demo replay, and unit tests must run completely without administrator privileges.

---

## 2. Development Setup

### Prerequisites
- **JDK 17 LTS**: NetGuard strictly targets Java 17 (`<release>17</release>`). We recommend [Eclipse Temurin 17](https://adoptium.net/).
- **Apache Maven 3.8+**: Build orchestration and dependency management.
- **Git 2.30+**: Version control.
- *(Optional)* **Npcap**: For testing live adapter capture on Windows. (Not required for development or unit tests).

### Quickstart
```bash
# 1. Clone repository
git clone https://github.com/aaryx/NetGuard.git
cd NetGuard

# 2. Compile source code
mvn clean compile

# 3. Run default unit test suite (127 tests)
mvn test

# 4. Run the full test suite (130 tests including JavaFX UI)
mvn test -Pall-tests
```

---

## 3. Test Suites & Profiles

NetGuard organizes its tests into groups to allow fast, deterministic execution across diverse CI/CD environments:

| Command | Profile / Target | Description |
| :--- | :--- | :--- |
| `mvn test` | Default | Runs 127 fast unit tests. No display or native drivers required. |
| `mvn test -Pjavafx-tests` | `javafx-tests` | Runs JavaFX integration tests (tagged `@Tag("javafx")`). Requires GUI display or `xvfb-run` on Linux. |
| `mvn test -Pall-tests` | `all-tests` | Runs the full 130-test regression suite. |
| `mvn test -Pnative-capture-tests` | `native-capture-tests` | Runs optional live capture driver integration test (tagged `@Tag("native-capture")`). |

> [!IMPORTANT]
> When adding new tests:
> - Mark JavaFX UI tests with `@Tag("javafx")`.
> - Mark tests requiring live network capture drivers with `@Tag("native-capture")`.
> - Pure logic, detector, and protocol tests do not need tags and run in the default suite.

---

## 4. Coding Standards

- **Java 17 Idioms**: Use standard Java 17 features: immutable records, pattern matching for `instanceof`, switch expressions, and text blocks.
- **Thread Safety**:
  - The packet capture pipeline executes on dedicated worker threads.
  - JavaFX UI state changes must be marshaled via `Platform.runLater()`.
  - SQLite operations are managed through `SqliteRepository` with parameterized queries.
- **Logging**: Use SLF4J (`org.slf4j.Logger`) and avoid direct `System.out.println` statements in library/service classes.
- **Code Formatting & Comments**: Preserve existing documentation, comments, and license headers.

---

## 5. Pull Request Guidelines

1. **Create a Topic Branch**: Branch off `main` (e.g., `git checkout -b fix/tcp-reassembly-edge-case`).
2. **Follow Conventional Commits**:
   - `feat(detector): add new passive anomaly detector`
   - `fix(reassembly): correct sequence wrapping in stream reassembler`
   - `docs: update deployment and distribution guide`
   - `test: add unit tests for DNS transaction timeout`
3. **Verify Locally**:
   - Ensure `mvn clean compile` compiles cleanly without warnings or errors.
   - Ensure all 130 automated tests pass: `mvn test -Pall-tests`.
   - Ensure code formatting and git hygiene are maintained.
4. **Submit PR**: Open a Pull Request targeting `main` with a clear description of the problem solved, design trade-offs, and verification steps performed.
