# NetGuard 2.0 – Passive Network Investigation & Defensive Security Analyzer

[![CI](https://github.com/aaryx/NetGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/aaryx/NetGuard/actions/workflows/ci.yml)
[![Java](https://img.shields.io/badge/Java-17%2B-orange.svg)](https://adoptium.net)
[![JavaFX](https://img.shields.io/badge/JavaFX-21-blue.svg)](https://openjfx.io)
[![Pcap4J](https://img.shields.io/badge/Pcap4J-1.8.2-green.svg)](https://www.pcap4j.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-lightgrey.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-130%2F130%20Passing-brightgreen.svg)]()

**NetGuard 2.0** is an enterprise-grade defensive and educational desktop network analysis workbench engineered for passively monitoring network interfaces, analyzing packet metadata, inspecting protocols, detecting exposed credentials and insecure channels, and identifying suspicious network traffic patterns using explainable heuristics.

---

## 1. Product Purpose and Defensive Scope

NetGuard is designed exclusively for network administrators, defensive security analysts, software engineers, and cybersecurity students who need to monitor interfaces they own or are explicitly authorized to inspect.

### Strictly Defensive Architecture
- **Passive Monitoring Only:** Operates purely in promiscuous or non-promiscuous receive mode. NetGuard does **not** inject packets, transmit spoofed frames, or disrupt network operations.
- **No Active Exploitation or MITM:** Strictly excludes ARP cache poisoning, rogue DHCP/DNS answers, SSL stripping, TLS decryption, certificate re-signing, and active adversary-in-the-middle operations.
- **No Password Cracking:** Does not perform brute-force attacks, dictionary audits, hash cracking, or credential verification.
- **Local Analysis & Zero Telemetry:** All parsing, statistical aggregation, heuristic detection, and report generation execute locally on your workstation. No packet data or telemetry is ever transmitted to cloud services or external servers.
- **Privacy By Design:** Cleartext credentials observed in transit are redacted (`****`) by default across UI views, exported reports, and sanitized PCAP captures. Raw packet payloads are **never persisted to SQLite database storage**.

> [!IMPORTANT]
> **Defensive Findings Notice:** Detections surfaced by NetGuard represent explainable heuristic findings and defensive indicators. They do not constitute conclusive forensic proof that an intrusion or malicious breach has taken place.

---

## 2. Architecture Overview & High-Level Data Flow

NetGuard 2.0 is built around decoupled modular layers separating packet ingestion, dissection, heuristic detection, statistical aggregation, flow and host tracking, metadata storage, and JavaFX presentation.

```mermaid
flowchart TD
    subgraph Capture["Capture Layer"]
        NIC["Live NIC (Npcap / libpcap)"] -->|Raw Packets| CS[LiveCaptureSource]
        PCAP["Imported PCAP File"] -->|Raw Packets| PFS[PcapFileService]
        DEMO["Demo Synthetic Generator"] -->|Raw Packets| DCS[DemoCaptureSource]
    end

    subgraph Ingestion["Bounded Ingestion Pipeline"]
        CS -->|RawPacket| Queue["Concurrent Ingress Queue (5,000 pkts)"]
        PFS -->|RawPacket| Queue
        DCS -->|RawPacket| Queue
        Queue -->|Worker Thread| Service[CaptureService Pipeline]
    end

    subgraph Dissection["Dissection & Classification Layer"]
        Service --> Parser[PacketParser<br/>Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / ARP / ICMP]
        Parser --> Classifier[ProtocolClassifier<br/>Payload Precedence & Port Hints]
        Parser --> TLS[TlsHelloParser<br/>RFC 8446 TLS 1.3, ALPN & IANA Ciphers]
        Parser --> DNS[DnsMessageParser<br/>Recursive Compression & Answer Records]
    end

    subgraph Investigation["Flow & Host Trackers"]
        Service --> CT[ConversationTracker<br/>Bidirectional 10k LRU Flows]
        Service --> HT[HostProfileTracker<br/>Local vs Remote Profiler]
        Service --> DT[DnsTracker<br/>Query-Response Latency Matching]
    end

    subgraph Detection["Heuristic Detection Engine (11 Detectors)"]
        Service --> Engine[DetectionEngine]
        Engine --> D1[CleartextCredentialDetector]
        Engine --> D2[InsecureProtocolDetector]
        Engine --> D3[WeakTlsDetector]
        Engine --> D4[PortScanDetector]
        Engine --> D5[ArpSpoofDetector]
        Engine --> D6[SynFloodDetector]
        Engine --> D7[DnsAnomalyDetector]
        Engine --> D8[DnsFailureBurstDetector]
        Engine --> D9[TcpRetransmissionDetector]
        Engine --> D10[ExcessiveFanOutDetector]
        Engine --> D11[TrafficVolumeSpikeDetector]
    end

    subgraph Storage["Metadata Persistence Layer"]
        Service -->|Batched Metadata Only| DB[(SQLite Schema v2<br/>Sessions, Bookmarks, Triage Reviews, Alerts)]
    end

    subgraph UI["JavaFX 21 Presentation Layer"]
        Service -->|Batched Updates (200ms)| Controller[MainController]
        Controller --> Table[Packet Virtual Table<br/>Bounded Retention 10k]
        Controller --> Filter[Structured Filter Engine<br/>Live Grammar Validation]
        Controller --> ConnTab[Connections Tab<br/>Bidirectional Flows]
        Controller --> HostTab[Hosts Tab<br/>Local vs Remote Breakdown]
        Controller --> DnsTab[DNS Activity Tab<br/>Transactions & RCODEs]
        Controller --> Hex[HexDumpView with Masking]
        Controller --> Charts[Traffic Rate & Protocol Charts]
        Controller --> AlertView[Alert Triage & Incident Timeline]
        Controller --> Exporters[PCAP Profiles & PDF/HTML Reports]
    end
```

---

## 3. Technology Stack & Pinned Dependencies

| Component | Technology | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Runtime** | Java LTS | 17+ (Temurin JDK 17 verified) | Core platform runtime |
| **Build System** | Apache Maven | 3.9+ / Maven Wrapper | Reproducible build lifecycle |
| **Desktop UI** | JavaFX Controls & FXML | 21.0.2 | Hardware-accelerated desktop interface |
| **Packet Capture** | Pcap4J Core & Static Factory | 1.8.2 | JNA-based capture engine & native bridge |
| **Storage Engine** | SQLite JDBC | 3.45.2.0 | Schema v2 metadata database with WAL journal |
| **Reporting** | Apache PDFBox | 3.0.2 | Paginated PDF security audit export |
| **Logging** | SLF4J & Logback Classic | 2.0.16 / 1.5.16 | High-throughput structured logging (patched for CVE-2024-12798) |
| **Unit Testing** | JUnit 5, AssertJ, Mockito | 5.10.2 / 3.25.3 / 5.11.0 | Automated unit & regression suite (130 tests across 36 fixtures) |

---

## 4. Build, Test Suites & Distribution

The repository supports both standard Maven commands and Maven Wrapper scripts (`./mvnw` for Linux/macOS, `.\mvnw.cmd` for Windows). For comprehensive build details and CI workflows, see [Build and CI Guide](docs/build-and-ci.md).

### 1. Test Profiles and Automated Execution

NetGuard structures its 131 tests into distinct Surefire profiles to enable deterministic testing across headless workstations and continuous integration pipelines:

```bash
# Default unit test suite (127 tests, fast headless execution without GUI display or native drivers)
mvn test

# JavaFX integration tests (3 tests, runs GUI integration tests; requires display or Xvfb)
mvn test -Pjavafx-tests

# Full regression test suite (130 tests combining unit and JavaFX integration tests)
mvn test -Pall-tests

# Optional live capture test (1 test; verifies adapter enumeration when Npcap/libpcap is available)
mvn test -Pnative-capture-tests
```

### 2. Compile and Package Shaded Fat JAR
```bash
mvn clean package -DskipTests
```
*Generates build artifacts in `target/`:*
- `target/netguard-2.0.0.jar` (~297 KB) – Thin application JAR.
- `target/netguard-2.0.0-all.jar` (~31.0 MB) – Self-contained shaded fat JAR bundling JavaFX 21, Pcap4J, SQLite JDBC, and PDFBox.

### 3. Standalone Windows Application Bundle (`jpackage`)

NetGuard can be built into a standalone Windows application that bundles an embedded Eclipse Temurin JRE 17 runtime, requiring **zero Java pre-installation** on the target computer:

```powershell
# Build standalone Windows bundle into dist\bundle\NetGuard
powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1

# Verify bundle completeness, runtime version, and launchability
powershell -ExecutionPolicy Bypass -File scripts\verify-bundle.ps1
```

*For bundle layout, unsigned binary verification, and SmartScreen guidance, see [Windows Distribution Guide](docs/windows-distribution.md).*

### 4. Running the Application

#### A. Standalone Demo Mode (Zero Native Drivers / Offline Replay)
```powershell
# Shaded JAR:
java "-Dnetguard.disableNativeCapture=true" -jar dist\netguard-2.0.0-all.jar --demo

# Or via Windows Executable Bundle:
.\dist\bundle\NetGuard\NetGuard.exe --demo
```
*Replays the bundled 47-packet synthetic capture fixture directly in pure Java, verifying dissection, filtering, flow tracking, alert generation, and export workflows without requiring Npcap or administrator privileges.*

#### B. Live Capture Mode (Npcap Required on Windows)
```powershell
# Shaded JAR:
java "-Djna.library.path=C:\Windows\System32\Npcap;C:\Windows\System32" -jar dist\netguard-2.0.0-all.jar

# Or via Windows Executable Bundle:
.\dist\bundle\NetGuard\NetGuard.exe
```

#### C. Command-Line Information
```powershell
java -jar dist\netguard-2.0.0-all.jar --version
java -jar dist\netguard-2.0.0-all.jar --help
```

---

## 5. Defensive Detection Engine & Heuristic Rules

NetGuard incorporates 11 specialized, deterministic heuristic detectors. Each finding provides plain-English descriptions, affected endpoints, severity levels, and defensive mitigation guidance:

### 1. Cleartext Credential Detector (`CleartextCredentialDetector`)
- **Monitored Protocols:** HTTP, FTP, POP3, IMAP, SMTP.
- **Heuristic Pattern:** Scans application payloads for authorization headers and authentication commands:
  - HTTP `Authorization: Basic <base64>`
  - HTTP URL-encoded form fields (`password=`, `passwd=`, `pwd=`, `user=`, `login=`)
  - HTTP JSON payloads (`{"password": "...", "username": "..."}`)
  - Cleartext protocol commands (`USER`, `PASS`, `LOGIN`, `AUTH PLAIN`, `AUTH LOGIN`)
- **Privacy Enforcement:** Observed credentials are automatically redacted with `****` in UI tables, logs, reports, and exported PCAPs.

### 2. Insecure Protocol Detector (`InsecureProtocolDetector`)
- **Protocols Flagged:** Telnet (port 23), FTP (ports 21, 20), HTTP (port 80), POP3 (port 110), IMAP (port 143), SNMPv1/v2c (port 161).
- **STARTTLS State Machine:** Implements a strict negotiation state machine across SMTP `STARTTLS`, IMAP `STARTTLS`, POP3 `STLS`, and FTP `AUTH TLS`. Connection is only considered encrypted after explicit server acceptance (SMTP 220, POP3 +OK, IMAP OK, FTP 234) and initial TLS record layer negotiation (`0x16 0x03`). If the server rejects the upgrade (e.g. SMTP 454, POP3 -ERR), the state reverts to unencrypted and subsequent plaintext traffic continues to trigger heuristic alerts.

```mermaid
sequenceDiagram
    autonumber
    actor Client
    actor Server
    Note over Client,Server: Plaintext Phase (Inspected & Flagged by InsecureProtocolDetector)
    Client->>Server: EHLO / HELO
    Server-->>Client: 250-STARTTLS Supported
    Client->>Server: STARTTLS Command
    alt Server Rejects (e.g., 454 / -ERR)
        Server-->>Client: 454 TLS Not Available
        Note over Client,Server: Plaintext State Preserved: Insecure Protocol Alerts Continue
    else Server Accepts (220 / +OK / 234)
        Server-->>Client: 220 2.0.0 Ready to start TLS
        Note over Client,Server: Cryptographic Handshake Transition
        Client->>Server: TLS ClientHello (0x16 0x03)
        Server-->>Client: TLS ServerHello
        Note over Client,Server: Encrypted Phase: Suppress Insecure Protocol Alerts
    end
```

### 3. Weak TLS Detector (`WeakTlsDetector`)
- **Protocols Flagged:** SSL 2.0, SSL 3.0, TLS 1.0 (`0x0301`), TLS 1.1 (`0x0302`).
- **RFC 8446 Compliance:** Correctly distinguishes modern TLS 1.3 connections where ServerHello specifies `legacy_version = 0x0303` (TLS 1.2) for middlebox compatibility but negotiates TLS 1.3 (`0x0304`) via the `supported_versions` extension (`0x002b`). Enforces RFC 6066 bounds (SNI 1..255 octets).
- **Unified TCP & TLS Reassembly:** Integrates `TlsHandshakeReassembler` backed by sequence-based TCP stream reassembly. Buffers out-of-order segments, trims retransmissions and partial overlaps, handles 32-bit sequence wraparound, and reassembles multi-record ClientHello messages (RFC 5246) up to 64 KB, connecting directly to `WeakTlsDetector`.

### 4. Port Scan Detector (`PortScanDetector`)
- **Heuristic Pattern:** Implements target-specific grouping (`srcIp -> dstIp -> Set<Port>`) tracking the count of distinct destination ports probed within a sliding time window (default: 15 distinct ports within 10 seconds).
- **Retransmission Deduplication & Anti-Noise:** Deduplicates TCP SYN retransmissions by sequence number, expires window timestamps, bounds memory to 1,000 tracked hosts, and implements an alert cooldown timer to suppress repetitive alerts from sustained scans.

### 5. ARP Cache Poisoning / Spoofing Detector (`ArpSpoofDetector`)
- **Heuristic Pattern:** Maintains a dynamic in-memory ARP binding table (`IP -> MAC`). Alerts whenever an ARP reply or gratuitous announcement maps an existing IPv4 address to a different MAC address within cache TTL. Bounded to 2,000 entries.
- **Defense:** Immediately alerts operators to potential rogue devices attempting to hijack local subnet gateways.

### 6. SYN Flood Detector (`SynFloodDetector`)
- **Heuristic Pattern:** Monitors incoming TCP connection setup requests (`SYN` without `ACK`). Tracks unresolved half-open connection attempts per destination IP within a sliding window.
- **Handshake State Machine:** Accurately distinguishes initial SYN, SYN retransmission, reverse SYN-ACK, matching final ACK, RST, and timeout. Reverse SYN-ACK marks the socket as `SYN_RECEIVED` without retiring the server's half-open queue attempt. Only a valid client ACK with matching sequence and acknowledgment numbers (`seq == clientSeq + 1` and `ack == serverSeq + 1`) or an RST packet retires the attempt. Unrelated ACKs do not retire attempts.

```mermaid
stateDiagram-v2
    [*] --> LISTEN: Socket Initialized
    LISTEN --> SYN_RECEIVED: Ingress Client SYN (seq=X)
    SYN_RECEIVED --> SYN_RECEIVED: SYN Retransmission (Deduplicated)
    SYN_RECEIVED --> SYN_RECEIVED: Reverse SYN-ACK (seq=Y, ack=X+1)
    SYN_RECEIVED --> ESTABLISHED: Matching Final ACK (seq=X+1, ack=Y+1) [Handshake Complete - Queue Attempt Retired]
    SYN_RECEIVED --> CLOSED: RST Received [Queue Attempt Retired]
    SYN_RECEIVED --> EXPIRED: Idle Timeout [Queue Attempt Retained -> Triggers Alert if Threshold Exceeded]
```

### 7. DNS Tunneling & Anomaly Detector (`DnsAnomalyDetector`)
- **Shannon Entropy Analysis:** Computes mathematical entropy on query hostname labels with a configurable minimum sample length threshold (15 characters) to eliminate false positives on short legitimate domains while detecting high-entropy tunneling channels.
- **Protocol Validity vs. Heuristics:** Distinguishes RFC 1035 protocol validity limits (label <= 63 octets, domain name <= 255 octets, compression pointer target offset < current offset and >= 12, max 10 hops) from configurable heuristic anomaly thresholds (suspicious label length default: 50, suspicious name length default: 120).
- **Bounded TXT Query Tracking:** Tracks burst rate of DNS `TXT` record queries per host using a bounded sliding window map (max 500 hosts) with periodic expiration.

### 8. DNS Failure Burst Detector (`DnsFailureBurstDetector`)
- **Heuristic Pattern:** Tracks excessive rates of anomalous DNS error response codes (e.g., `NXDOMAIN`, `SERVFAIL`, `REFUSED`) from resolvers or queried domains within a sliding window (default: 10 failures in 5 seconds).
- **Defensive Context:** Flags potential domain-generation algorithms (DGA), active DNS reconnaissance, or broken resolver configurations.

### 9. TCP Retransmission Burst Detector (`TcpRetransmissionDetector`)
- **Heuristic Pattern:** Detects rapid bursts of sequence-identical TCP payload retransmissions on an active flow (default: 5 retransmissions within 2 seconds).
- **Defensive Context:** Identifies severe local segment loss, duplex mismatch, blackhole routers, or path MTU negotiation failures.

### 10. Excessive Fan-Out Detector (`ExcessiveFanOutDetector`)
- **Heuristic Pattern:** Tracks individual source IP endpoints initiating concurrent outbound connections to an abnormally large number of distinct remote IP endpoints within a short time window (default: 20 endpoints in 5 seconds).
- **Defensive Context:** Detects lateral worm propagation, fast network scanning, or P2P/botnet beaconing behavior.

### 11. Traffic Volume Spike Detector (`TrafficVolumeSpikeDetector`)
- **Heuristic Pattern:** Maintains a moving average baseline of byte throughput and flags sudden surges where the short-term transfer rate exceeds a multiplier threshold over the baseline (default: 5x baseline spike with a minimum volume floor).
- **Defensive Context:** Identifies large unauthorized exfiltration transfers, backup anomalies, or burst traffic flooding.

---

## 6. Display Filter Syntax & Query Capabilities

NetGuard features a robust, real-time structured filter engine with live syntax validation and helpful context menu suggestions.

### Supported Filter Fields
| Field Identifier | Description | Data Type | Supported Operators | Example |
| :--- | :--- | :--- | :--- | :--- |
| `ip.src` | Source IP Address | IP Address | `==`, `!=`, `contains` | `ip.src == 192.168.1.50` |
| `ip.dst` | Destination IP Address | IP Address | `==`, `!=`, `contains` | `ip.dst == 10.0.0.1` |
| `ip.addr` | Either Source or Destination IP | IP Address | `==`, `!=`, `contains` | `ip.addr == 8.8.8.8` |
| `port` | Either Source or Destination Port | Integer | `==`, `!=`, `>`, `<`, `>=`, `<=` | `port == 443` |
| `tcp.port` | TCP Port | Integer | `==`, `!=`, `>`, `<`, `>=`, `<=` | `tcp.port >= 1024` |
| `udp.port` | UDP Port | Integer | `==`, `!=`, `>`, `<`, `>=`, `<=` | `udp.port == 53` |
| `protocol` | Application / Transport Protocol | String | `==`, `!=`, `contains` | `protocol == "HTTP"` |
| `len` | Packet Wire Length in Bytes | Integer | `==`, `!=`, `>`, `<`, `>=`, `<=` | `len > 1000` |
| `direction` | Traffic Flow Direction | String | `==`, `!=` | `direction == INCOMING` |
| `alert.severity` | Severity of Alert associated with packet | String | `==`, `!=` | `alert.severity == HIGH` |

### Traffic Direction Classifications
Flow direction is evaluated relative to the monitored local interface addresses configured in NetGuard:
- `INCOMING`: Remote source to local destination.
- `OUTGOING`: Local source to remote destination.
- `LOCAL_TO_LOCAL`: Both source and destination belong to monitored local addresses or subnets.
- `TRANSIT_OR_UNKNOWN`: Neither endpoint matches monitored local addresses.

### Logical Operators and Grouping
- **Conjunction:** `&&` or `and`
- **Disjunction:** `||` or `or`
- **Negation:** `!` or `not`
- **Grouping:** Parentheses `( ... )` for explicit precedence.

### Example Filter Expressions
```text
ip.addr == 192.168.1.100 && (tcp.port == 80 || tcp.port == 443)
direction == INCOMING && len > 500
protocol == "DNS" && udp.port == 53
alert.severity == HIGH || alert.severity == CRITICAL
```

---

## 7. Defensive Investigation Workflows

NetGuard provides five integrated investigation perspectives to rapidly triage network behavior:

### 1. Connections Tab (Bidirectional Flow Tracking)
- Automatically correlates individual packets into stateful 5-tuple conversations (`srcIp:srcPort <-> dstIp:dstPort` over `protocol`).
- Displays bidirectional packet counts, byte volumes, duration, direction, and TCP state transitions.
- **Analyst Action:** Double-clicking any conversation row immediately applies a filter to the Packet Table restricting display to that exact dialogue.

### 2. Hosts Tab (Local vs. Remote Host Profiling)
- Distinguishes monitored local devices from external communication partners.
- Categorizes IP address scopes: `LOOPBACK`, `LINK_LOCAL`, `PRIVATE`, `PUBLIC`.
- Tracks host activity metrics: bytes sent/received, active connection count, and port fan-in/fan-out ratios.
- **Analyst Action:** Double-clicking any host filters the packet view to traffic involving that specific host.

### 3. DNS Activity Tab (Transaction Lifecycle Tracking)
- Performs stateful 4-tuple and TxID matching between DNS queries and server responses.
- Measures query-response latency with millisecond precision.
- Dissects DNS answer records including `A`, `AAAA` (IPv6), `CNAME`, and `TXT`.
- Identifies unresponded queries by marking them `UNANSWERED` upon expiration.

### 4. Alert Triage & Incident Timeline
- Groups related heuristic alerts into cohesive `IncidentGroup` records keyed by detector and primary endpoint.
- Displays chronological event timelines linking directly to the specific packets triggering each alert.
- Provides interactive triage state review (`UNREVIEWED`, `INVESTIGATING`, `REVIEWED`, `FALSE_POSITIVE`) with persistent analyst notes stored in SQLite.

### 5. TCP Stream Reassembly ("Follow Stream")
- Reassembles bidirectional TCP streams in real-time using byte sequence ordering.
- Suppresses duplicate retransmissions, handles out-of-order segment arrivals, and colors client requests (Cyan) and server responses (Amber).
- Features on-the-fly credential masking and content search.

---

## 8. Privacy Guarantees, Redaction & Export Profiles

NetGuard enforces strict privacy and defensive safeguards across all data handling:

### 1. Zero Raw Payload Persistence
- NetGuard’s SQLite database stores packet sequence metadata, session identifiers, timestamps, MACs, IPs, ports, protocol classifications, flags, lengths, and payload hashes.
- **Raw application payload bytes are never stored in the database.**
- When reopening past capture sessions from history, all session metadata, host profiles, conversation summaries, security alerts, and analyst notes are fully restored. Actions that require original payload bytes (such as Follow Stream or raw Hex inspection) are disabled with a clear notice: *"Original packet payload was not retained."*

### 2. Three Specialized PCAP Export Profiles
When exporting capture files to PCAP format, NetGuard offers three configurable profiles:

1. **Full Original Capture:**
   Exports an unmodified byte-for-byte copy of captured packets for authorized forensic deep-dives.
2. **Redacted Credentials Profile:**
   Overwrites detected passwords, authentication tokens, and user credentials in application payloads with redacted byte markers (`****`). Mathematically recalculates RFC 1071 one's complement IPv4 header checksums and TCP/UDP pseudo-header checksums. Fully preserves 802.1Q VLAN tagged frames.
3. **Pseudonymized Network Identity Profile:**
   - Redacts credentials in application payloads.
   - Maps IPv4 addresses into a bounded RFC 1918 `10.0.0.0/8` private space (providing 16.7 million distinct host mappings).
   - Maps MAC addresses into a bounded IEEE 802 locally administered `02:xx:xx:xx:xx:xx` 40-bit address space.
   - Preserves special address categories without pseudonymization: `0.0.0.0`, `255.255.255.255`, IPv4 multicast (`224.0.0.0/4`), broadcast MAC (`ff:ff:ff:ff:ff:ff`), and unspecified MAC.
   - Implements strict collision detection and a safety capacity limit (500,000 mappings). If limits are exceeded, export safely cancels rather than wrapping or reusing mappings.
   - Generates fresh, randomized pseudonymization base offsets across independent export operations while maintaining consistency within an export session.

### 3. Hex/ASCII Masking Toggle
The bottom synchronized 16-byte hex and ASCII viewer includes an interactive masking toggle. When enabled, cleartext credential patterns are replaced with `****` in real time.

---

## 9. Live Capture Prerequisites & Consent Checklist

Live network monitoring requires administrative privileges and compatible packet capture drivers:

### Windows (Npcap)
1. Install [Npcap](https://npcap.com/#download) (version 1.70 or newer recommended).
2. During installation, select **"Install Npcap in WinPcap API-compatible Mode"**.
3. Run NetGuard using an elevated terminal (Run as Administrator) or configure Npcap driver access permissions for non-admin users.

### Linux / macOS (libpcap)
1. Ensure `libpcap` is installed (`sudo apt install libpcap-dev` on Debian/Ubuntu, or `brew install libpcap` on macOS).
2. Run with appropriate capture capabilities:
   ```bash
   sudo setcap cap_net_raw,cap_net_admin=eip /path/to/java
   ```

### Authorized Monitoring Checklist
Prior to starting live capture on any adapter, verify:
- [ ] You are the owner of the network or have explicit, documented administrative consent.
- [ ] You have selected the appropriate local interface and verified BPF capture filters.
- [ ] You understand that sensitive credentials passing across unencrypted channels will be visible in memory during capture (use Redacted Export profiles when sharing captures).

---

## 10. Project Directory Layout

```text
NetGuard/
├── .github/
│   ├── dependabot.yml                    # Automated weekly dependency maintenance
│   └── workflows/
│       └── ci.yml                        # GitHub Actions multi-platform CI (Linux & Windows)
├── pom.xml                               # Pinned Maven configuration, plugins & test profiles
├── mvnw / mvnw.cmd                       # Maven Wrapper scripts
├── CONTRIBUTING.md                       # Contribution guidelines, code standards & testing policy
├── SECURITY.md                           # Vulnerability disclosure policy & defensive architecture
├── dist/
│   └── CHECKSUMS.txt                     # SHA-256 verification hashes for distribution artifacts
├── docs/
│   ├── advanced-features.md              # Deep dive into advanced NetGuard 2.0 capabilities
│   ├── build-and-ci.md                   # Build automation, test profiles, and CI/CD pipelines
│   ├── demo-guide.md                     # Guided walkthrough for standalone Demo Mode
│   ├── netguard-2-completion.md          # Comprehensive implementation matrix and verification logs
│   ├── privacy-and-export.md             # Privacy guarantees, redaction, and pseudonymization details
│   ├── verification-matrix.md            # Detailed verification traceability matrix
│   ├── verification-report.md            # Evidence-based test execution and verification report
│   └── windows-distribution.md          # Standalone Windows bundle, jpackage, and verification
├── scripts/
│   ├── package-windows.ps1               # Automated jpackage standalone Windows bundler
│   └── verify-bundle.ps1                 # Standalone bundle completeness and execution verifier
├── src/
│   ├── main/
│   │   ├── java/com/netguard/
│   │   │   ├── analysis/                 # Trackers: Conversations, Hosts, DNS, Stats, Reassembler
│   │   │   ├── capture/                  # Sources: Live Pcap, PCAP file, Synthetic Demo
│   │   │   ├── config/                   # AppSettings, LocalAddressConfig, DetectorSettings
│   │   │   ├── detect/                   # Heuristic detection engine & 11 security detectors
│   │   │   ├── filter/                   # Structured filter expression parser & evaluator
│   │   │   ├── model/                    # Immutable records: PacketRecord, Flow, Host, Alert, Session
│   │   │   ├── parser/                   # Dissectors: PacketParser, TLS, DNS, ProtocolClassifier
│   │   │   ├── privacy/                  # Redaction, PCAP sanitization, Pseudonymization engine
│   │   │   ├── report/                   # Standalone HTML and paginated PDF report exporters
│   │   │   ├── storage/                  # SQLite schema v2 metadata persistence & triage reviews
│   │   │   └── ui/                       # JavaFX MainApp, MainController, Dialogs, Views
│   │   └── resources/
│   │       ├── com/netguard/ui/          # CSS dark-theme stylesheet
│   │       ├── logback.xml               # Logback structured logging configuration
│   │       └── sample.pcap               # Built-in synthetic demonstration PCAP (47 packets)
│   └── test/
│       ├── java/com/netguard/            # 36 test classes (130 automated unit & regression tests)
│       └── resources/sample.pcap         # Test capture file fixture
└── README.md                             # Comprehensive technical documentation
```

---

## 11. Ethical Disclaimer

NetGuard is designed exclusively for authorized network monitoring, defensive security engineering, educational research, and defensive threat detection.

Unauthorized packet sniffing on networks or hosts where you do not have explicit, written consent is illegal in many jurisdictions. The authors and maintainers assume no liability and are not responsible for any misuse, damage, or legal violations resulting from the use of this software. Always obtain authorization before monitoring network communications.
