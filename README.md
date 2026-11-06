# NetGuard – Local Network Packet Sniffer & Security Analyzer

[![Java](https://img.shields.io/badge/Java-17%2B-orange.svg)](https://adoptium.net)
[![JavaFX](https://img.shields.io/badge/JavaFX-21-blue.svg)](https://openjfx.io)
[![Pcap4J](https://img.shields.io/badge/Pcap4J-1.8.2-green.svg)](https://www.pcap4j.org)
[![License](https://img.shields.io/badge/License-Apache%202.0-lightgrey.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-76%2F76%20Passing-brightgreen.svg)]()

**NetGuard** is a defensive, educational desktop network analysis application engineered for passively monitoring network interfaces, analyzing packet metadata, inspecting protocols, detecting cleartext credentials and insecure protocols, and identifying suspicious network traffic patterns using explainable heuristics.

---

## 1. Product Purpose and Defensive Scope

NetGuard is designed exclusively for network administrators, defensive security analysts, software engineers, and cybersecurity students who need to monitor interfaces they own or are explicitly authorized to inspect.

### Strictly Defensive Architecture
- **Passive Monitoring Only:** Operates purely in promiscuous or non-promiscuous receive mode. NetGuard does **not** inject packets, transmit spoofed frames, or disrupt network operations.
- **No Active Exploitation or MITM:** Strictly excludes ARP cache poisoning, rogue DHCP/DNS answers, SSL stripping, TLS decryption, certificate re-signing, and active adversary-in-the-middle operations.
- **No Password Cracking:** Does not perform brute-force attacks, dictionary audits, hash cracking, or credential verification.
- **Local Analysis & Zero Telemetry:** All parsing, statistical aggregation, heuristic detection, and report generation take place 100% locally on your workstation. No packet data or telemetry is ever transmitted to cloud services or external servers.
- **Privacy By Design:** Cleartext credentials observed in transit are redacted (`****`) by default across UI views, exported reports, and sanitized PCAP captures. Raw packet payloads are **never persisted to SQLite database storage**.

> [!IMPORTANT]
> **Defensive Findings Notice:** Detections surfaced by NetGuard represent explainable heuristic findings and defensive indicators. They do not constitute conclusive forensic proof that an intrusion or malicious breach has taken place.

---

## 2. Architecture Overview & High-Level Data Flow

NetGuard is built around decoupled modular layers separating packet ingestion, dissection, heuristic detection, statistical aggregation, storage, and JavaFX presentation.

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
        Parser --> TLS[TlsHelloParser<br/>RFC 8446 TLS 1.3 & SNI Extraction]
        Parser --> DNS[DnsMessageParser<br/>Recursive Compression Pointers]
    end

    subgraph Detection["Heuristic Detection Engine"]
        Service --> Engine[DetectionEngine]
        Engine --> D1[CleartextCredentialDetector]
        Engine --> D2[InsecureProtocolDetector]
        Engine --> D3[WeakTlsDetector]
        Engine --> D4[PortScanDetector]
        Engine --> D5[ArpSpoofDetector]
        Engine --> D6[SynFloodDetector]
        Engine --> D7[DnsAnomalyDetector]
    end

    subgraph Aggregation["Analysis & Session Aggregator"]
        Service --> Stats[StatsAggregator<br/>Rolling Rate, Bandwidth, Talkers]
        Service --> Reassembler[StreamReassembler<br/>TCP Sequence Assembly & Redaction]
    end

    subgraph Storage["Metadata Persistence Layer"]
        Service -->|Batched Metadata Only| DB[(SQLite Database<br/>Sessions, Packets Meta, Alerts)]
    end

    subgraph UI["JavaFX 21 Presentation Layer"]
        Service -->|Batched Updates (200ms)| Controller[MainController]
        Controller --> Table[Packet Virtual Table<br/>Bounded Retention 10k]
        Controller --> Hex[HexDumpView with Masking]
        Controller --> Charts[Traffic & Talkers Charts]
        Controller --> AlertView[Heuristic Alerts Table]
        Controller --> Reports[PDF & HTML Exporters]
    end
```

---

## 3. Switched Network Disclosure & Monitoring Scope

When monitoring traffic on modern local area networks, users must understand the physical constraints of switched Ethernet:

> **Switched Network Visibility Disclosure:**
> In modern switched Ethernet networks, host network interface cards only receive unicast traffic destined for their own MAC address, broadcast traffic, and joined multicast groups. Setting an interface to "promiscuous mode" allows the NIC to capture packets addressed to any MAC on the same physical link, but on a switched LAN, switch ports will not forward unicast frames belonging to other endpoints to your port.
>
> To monitor broader network traffic defensively, network administrators must configure a **SPAN (Switch Port Analyzer) / mirror port**, deploy a passive hardware **network TAP (Test Access Point)**, or run NetGuard directly on the gateway router, firewall, or endpoint under audit.

NetGuard provides **Demo Mode** out of the box, allowing students, operators, and evaluators to test all sniffer features and heuristics instantly on any system without requiring switch reconfiguration or elevated privileges.

---

## 4. Technology Stack & Pinned Dependencies

| Component | Technology | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Runtime** | Java LTS | 17+ (Tested on Java 17, 21, 25) | Core platform |
| **Build System** | Apache Maven | 3.9+ / Maven Wrapper | Reproducible build lifecycle |
| **Desktop UI** | JavaFX Controls & FXML | 21.0.2 | Hardware-accelerated desktop interface |
| **Packet Capture** | Pcap4J Core & Static Factory | 1.8.2 | JNA-based capture engine & native bridge |
| **Storage Engine** | SQLite JDBC | 3.45.2.0 | Metadata-only database with WAL journal |
| **Reporting** | Apache PDFBox | 3.0.2 | Paginated PDF security audit export |
| **Logging** | SLF4J & Logback Classic | 2.0.12 / 1.5.3 | High-throughput structured logging |
| **Unit Testing** | JUnit 5, AssertJ, Mockito | 5.10.2 / 3.25.3 / 5.11.0 | Automated unit & regression suite (76 tests across 25 fixtures) |

---

## 5. Prerequisites & Native Capture Setup

NetGuard uses Pcap4J to interface with system packet capture libraries. Native setup varies by operating system:

### Windows (Recommended: Npcap)
1. Download and install **Npcap** from [https://npcap.com/](https://npcap.com/).
2. During installation, select **"Install Npcap in WinPcap API-compatible Mode"**.
3. Pcap4J will automatically bind to `wpcap.dll` and `Packet.dll` in `C:\Windows\System32\Npcap` or `C:\Windows\System32`.
4. *Non-admin privileges:* Enable **"Support raw 802.11 traffic"** and **"Restrict Npcap driver's access to Administrators only"** if you want to restrict or delegate access.

### Linux (`libpcap`)
1. Install `libpcap`:
   ```bash
   sudo apt-get update && sudo apt-get install -y libpcap-dev
   ```
2. To capture packets as a standard non-root user, grant network capabilities to the Java executable:
   ```bash
   sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which java))
   ```

### macOS (`bpf`)
1. macOS includes `libpcap` natively.
2. Packet capture requires read/write permissions on the Berkeley Packet Filter (`/dev/bpf*`):
   ```bash
   sudo chmod 640 /dev/bpf*
   sudo chown root:admin /dev/bpf*
   ```
   *(Alternatively, install the ChmodBPF startup daemon distributed with Wireshark).*

### Demo Mode (Zero Prerequisites)
If native drivers or administrator privileges are not available, start NetGuard with `--demo`. Demo mode parses synthetic PCAP streams in 100% pure Java without binding native libraries.

---

## 6. Build and Run Commands

The repository includes both standard Maven commands and Maven Wrapper scripts (`./mvnw` for Linux/macOS, `.\mvnw.cmd` for Windows).

### 1. Run All Automated Unit Tests
```bash
mvn test
```
*Executes all 76 automated unit tests across 25 test fixtures covering parsing, heuristic detection, stream reassembly, sanitization, reporting, and SQLite storage.*

### 2. Compile and Package Application Artifacts
```bash
mvn clean package
```
*Generates two build artifacts in `target/`:*
- `target/netguard-1.0.0.jar` (188 KB) – Standard thin application JAR (requires external dependencies on classpath).
- `target/netguard-1.0.0-all.jar` (30.8 MB) – Standalone shaded fat JAR containing all bundled dependencies including JavaFX 21, Pcap4J, SQLite JDBC, and PDFBox.

### 3. Launch the Application via JavaFX Maven Plugin
```bash
mvn javafx:run
```

### 4. Launch Directly into Standalone Demo Mode
```bash
mvn javafx:run -Djavafx.args="--demo"
```

### 5. Running the Packaged Executable Shaded Fat JAR
Because NetGuard bundles JavaFX and native JNA bindings, execute the shaded fat JAR as follows:

**On Windows:**
```powershell
java -Djna.library.path="C:\Windows\System32\Npcap;C:\Windows\System32" -jar target\netguard-1.0.0-all.jar
```

**On Linux / macOS:**
```bash
java -jar target/netguard-1.0.0-all.jar
```

*To launch the fat JAR directly into Demo Mode, append `--demo`:*
```bash
java -jar target/netguard-1.0.0-all.jar --demo
```

---

## 7. Detection Engine & Heuristics Breakdown

NetGuard incorporates 7 specialized, deterministic heuristic detectors. Each finding provides plain-English descriptions, affected endpoints, severity levels, and defensive mitigation guidance:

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
- **Bounded Split TLS Reassembly:** Integrates `TlsHandshakeReassembler` to buffer in-order TCP segments belonging to split ClientHello and ServerHello records (bounded to 16,384 bytes per flow, max 200 concurrent flows, 10s idle expiration), extracting multi-segment SNI and `supported_versions` that cross packet boundaries.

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

---

## 8. Privacy Guarantees, Redaction & Sanitization

NetGuard enforces strict privacy and defensive safeguards:

1. **Zero Raw Payload Persistence:**
   The SQLite database schema stores packet sequence IDs, session UUIDs, timestamps, MACs, IPs, ports, protocol classifications, flags, lengths, and payload hashes. **Raw packet bytes are never written to the SQLite database.**
2. **Bounded In-Memory Retention:**
   Active live captures maintain an in-memory sliding buffer of the most recent packets (default: 10,000 rows, configurable in Settings) to eliminate out-of-memory risks during multi-gigabit captures.
3. **Privacy-Safe PCAP Export:**
   When exporting captures to PCAP, NetGuard runs `ExportSanitizer` over byte array copies of packets (in-memory captures remain unmodified). Observed passwords, authentication tokens, and user credentials in application payloads are overwritten with redacted byte patterns (`****`), and RFC 1071 one's complement IPv4 header checksums and TCP/UDP pseudo-header checksums are mathematically recomputed. 802.1Q VLAN tagged frames are fully supported.
4. **Credential Masking Toggle:**
   The bottom Hex/ASCII inspector includes a real-time mask toggle. When enabled, detected passwords in the ASCII pane are masked with asterisks.

---

## 9. User Interface & Key Features

NetGuard features a modern dark-themed interface engineered for readability:

- **Live Capture Toolbar:** Select physical or virtual network interfaces, enter standard BPF (Berkeley Packet Filter) syntax with live syntax validation, and start/stop captures.
- **Virtual Packet Table:** High-performance virtualized table displaying Packet #, Timestamp, Source/Destination IPs and Ports, Protocol, Length, and Info summary.
- **Interactive Dissection Tree:** Displays OSI layered protocol headers (Ethernet II, IPv4/IPv6, TCP/UDP/ICMP, Application layer).
- **Hex Dump Inspector:** Synchronized 16-byte hex and ASCII viewer with header/payload demarcation and credential masking.
- **TCP Stream Reassembly ("Follow Stream"):** Reassembles bidirectional TCP dialogues with sequence ordering, out-of-order buffering, retransmission suppression, directional color coding (Client: Cyan, Server: Amber), and credential redaction.
- **Defensive Security Dashboard:** Real-time protocol breakdown pie chart, rolling packets-per-second timeline, and Top 10 IP talkers bar chart.
- **Alert Inventory:** Centralized table of heuristic security alerts with severity filtering, plain-English mitigation advice, and double-click jump-to-packet.
- **Bounded Presentation Queues:** Dedicated buffer with capacity limits (5,000 packets, 1,000 alerts) and oldest-drop overflow policy to prevent heap growth under UI thread backpressure, tracking UI presentation drops explicitly.
- **Session History:** Review past capture sessions and query historical metadata from SQLite.
- **Executive Security Reports:** One-click export to standalone HTML and paginated executive PDF security reports.

---

## 10. Project Directory Layout

```text
NetGuard/
├── pom.xml                               # Pinned Maven configuration and plugins
├── mvnw / mvnw.cmd                       # Maven Wrapper scripts
├── src/
│   ├── main/
│   │   ├── java/com/netguard/
│   │   │   ├── analysis/                 # TCP stream reassembly, filter predicate, stats
│   │   │   ├── capture/                  # Pcap4J live capture, demo generator, PCAP reader
│   │   │   ├── config/                   # AppSettings, DetectorSettings
│   │   │   ├── detect/                   # Heuristic detection engine & 7 detectors
│   │   │   ├── model/                    # Immutable records: PacketRecord, Alert, Session
│   │   │   ├── parser/                   # Dissectors: PacketParser, TLS, DNS, Protocol
│   │   │   ├── privacy/                  # Credential redactor, PCAP sanitizer
│   │   │   ├── report/                   # Apache PDFBox and HTML report exporters
│   │   │   ├── storage/                  # SQLite schema & settings persistence
│   │   │   ├── ui/                       # JavaFX MainApp, MainController, Dialogs, Views
│   │   │   └── util/                     # Synthetic PCAP generator for testing
│   │   └── resources/
│   │       ├── com/netguard/ui/          # dark-theme.css stylesheet
│   │       ├── logback.xml               # Logback configuration
│   │       └── sample.pcap               # Built-in synthetic demonstration PCAP
│   └── test/
│       ├── java/com/netguard/            # 25 test classes (76 automated unit tests)
│       └── resources/sample.pcap         # Test capture file fixture
└── README.md                             # Comprehensive technical documentation
```

---

## 11. Ethical Disclaimer

NetGuard is designed exclusively for authorized network monitoring, defensive security engineering, educational research, and defensive threat detection.

Unauthorized packet sniffing on networks or hosts where you do not have explicit, written consent is illegal in many jurisdictions. The authors and maintainers assume no liability and are not responsible for any misuse, damage, or legal violations resulting from the use of this software. Always obtain authorization before monitoring network communications.
