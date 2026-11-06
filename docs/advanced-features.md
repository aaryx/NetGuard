# NetGuard 2.0 – Advanced Passive Network Investigation Guide

NetGuard 2.0 enhances passive network inspection into an enterprise-grade investigation workbench for defenders, security educators, and network engineers. NetGuard operates under strict passive guarantees: it never injects packets, modifies frames, performs active port scanning, generates ARP requests, or attempts TLS interception.

---

## 1. Structured Display Filter & Grammar

NetGuard 2.0 features an in-memory, recursive-descent display filter engine that operates on live captured packets without requiring re-capture.

### Grammar & Operator Precedence

```text
OrExpr      := AndExpr ( 'or' AndExpr )*
AndExpr     := NotExpr ( 'and' NotExpr )*
NotExpr     := 'not' NotExpr | Primary
Primary     := '(' OrExpr ')' | Comparison | FieldPresent
Comparison  := Field Operator Literal
Operator    := '==' | '!=' | '<=' | '>=' | '<' | '>' | 'contains'
```

Operator evaluation order follows standard Boolean precedence:
1. `( ... )` Parentheses / Grouping
2. `not` Logical Inversion
3. `and` Conjunction
4. `or` Disjunction

### Registered Filter Fields

| Field Name | Type | Allowed Operators | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `ip.src` | IP | `==`, `!=`, `contains` | Source IPv4/IPv6 address | `ip.src == 192.168.1.50` |
| `ip.dst` | IP | `==`, `!=`, `contains` | Destination IPv4/IPv6 address | `ip.dst == 10.0.0.1` |
| `ip.addr` | IP | `==`, `!=`, `contains` | Matches either source or dest IP | `ip.addr == 8.8.8.8` |
| `tcp.port` | Port | `==`, `!=`, `<`, `<=`, `>`, `>=` | Matches TCP source or dest port | `tcp.port == 443` |
| `tcp.srcport` | Port | `==`, `!=`, `<`, `<=`, `>`, `>=` | TCP source port | `tcp.srcport > 1024` |
| `tcp.dstport` | Port | `==`, `!=`, `<`, `<=`, `>`, `>=` | TCP destination port | `tcp.dstport == 80` |
| `udp.port` | Port | `==`, `!=`, `<`, `<=`, `>`, `>=` | Matches UDP source or dest port | `udp.port == 53` |
| `port` | Port | `==`, `!=`, `<`, `<=`, `>`, `>=` | Any TCP or UDP port | `port == 21` |
| `protocol` | Proto | `==`, `!=` | Application or transport protocol | `protocol == TLS` |
| `frame.len` | Int | `==`, `!=`, `<`, `<=`, `>`, `>=` | Wire packet length in bytes | `frame.len >= 1400` |
| `payload.len` | Int | `==`, `!=`, `<`, `<=`, `>`, `>=` | Transport payload length | `payload.len > 0` |
| `tcp.flags.syn` | Bool | `==`, `!=` | TCP SYN flag (true/false, 1/0) | `tcp.flags.syn == 1` |
| `tcp.flags.ack` | Bool | `==`, `!=` | TCP ACK flag (true/false, 1/0) | `tcp.flags.ack == true` |
| `tcp.flags.fin` | Bool | `==`, `!=` | TCP FIN flag (true/false, 1/0) | `tcp.flags.fin == 1` |
| `tcp.flags.rst` | Bool | `==`, `!=` | TCP RST flag (true/false, 1/0) | `tcp.flags.rst == 1` |
| `alert.severity` | Sev | `==`, `!=`, `<`, `<=`, `>`, `>=` | Alert severity (INFO..CRITICAL) | `alert.severity >= HIGH` |
| `bookmarked` | Bool | `==`, `!=` | Packet analyst bookmark flag | `bookmarked == true` |
| `dns.query` | String | `contains`, `==`, `!=` | DNS query domain name | `dns.query contains "example.com"` |
| `text` | String | `contains`, `==`, `!=` | Free text matching | `text contains "Authorization"` |

### UI Live Validation & Shortcuts
- **Live Visual Validation**: Typing in the display filter field validates syntax on every keystroke. Valid syntax shows a subtle green border; invalid syntax highlights in red with a hover tooltip describing the parser error and exact token offset.
- **`Ctrl+F`**: Focuses and selects the display filter bar.
- **`Ctrl+P`**: Pauses / Resumes presentation table rendering without dropping capture packets.
- **`Ctrl+B`**: Toggles bookmark on the currently selected packet.
- **`Ctrl+M`**: Toggles live credential masking in the hex/ASCII dump.

---

## 2. Connections & Host Profiling

NetGuard 2.0 automatically groups observed packets into bidirectional conversations and tracks host profiles.

### Bidirectional Flow Tracking (`Connections` Tab)
- Flows are identified by canonical endpoint pairs `(min(ipA:portA, ipB:portB), max(ipA:portA, ipB:portB), protocol)`.
- Directional packet and byte counters track volume in both directions ($A \to B$ and $B \to A$).
- State tracking monitors connection lifecycle: `SYN_SENT` $\to$ `SYN_ACK` $\to$ `ESTABLISHED` $\to$ `CLOSED` / `RESET`.
- Double-clicking any connection flow automatically generates a scoped display filter on the `Packets` tab.
- Right-clicking allows opening the **Follow TCP Stream** dialog directly.

### Host Profiling & Scope Detection (`Hosts` Tab)
- Tracks observed IPs, MAC addresses, observed DNS names, and distinct contacted destination ports.
- **Local vs Remote Classification**: Detects RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), and link-local (`169.254.0.0/16`).
- Computes aggregated local transmission volume versus remote internet egress volume in real-time.

---

## 3. Passive DNS & Traffic Quality Analysis

### DNS Transaction Tracker (`DNS Activity` Tab)
- Passively matches DNS queries and responses by Transaction ID and client/server endpoints.
- Measures resolution round-trip latency in milliseconds.
- Parses answer resource records (IPv4 A records, CNAME aliases) and associates them with host profiles.
- Highlights status codes: `NOERROR` (green), `NXDOMAIN` (red), and `SERVFAIL` (red).

### Explainable Quality & Threat Detectors
1. **`DNS_FAILURE_BURST` (`DnsFailureBurstDetector`)**:
   Fires when an internal host triggers $\ge 5$ NXDOMAIN or SERVFAIL responses within a 30-second sliding window, indicating potential domain generation algorithms (DGA) or misconfigured DNS resolution.
2. **`TCP_RETRANSMISSION` (`TcpRetransmissionDetector`)**:
   Passively identifies repeated sequence numbers on TCP connections, signaling network path congestion, packet loss, or poor link quality.
3. **`EXCESSIVE_FANOUT` (`ExcessiveFanOutDetector`)**:
   Detects a single source endpoint attempting connections to $\ge 15$ distinct destinations within 10 seconds, characteristic of horizontal port scanning or rapid peer discovery.
4. **`TRAFFIC_VOLUME_SPIKE` (`TrafficVolumeSpikeDetector`)**:
   Maintains a rolling 10-second volume baseline with warmup period. Alerts when short-term volume surges beyond $3\times$ the established baseline.

---

## 4. Alert Investigation & Triage Workflow

### Triage States
Each detected security alert maintains a dedicated triage lifecycle stored in SQLite:
- **`NEW`**: Unreviewed alert emitted by the detection engine.
- **`ACKNOWLEDGED`**: Analyst has seen the alert and initiated investigation.
- **`REVIEWED`**: Investigation completed and remediation or validation documented.
- **`FALSE_POSITIVE`**: Alert verified as benign or expected in the monitored environment.

### Analyst Collaboration Notes
Analysts can right-click any alert in the **Alerts** tab to set status or attach rich notes (e.g., "Internal vulnerability scanner IP 10.0.0.25 - expected during scheduled maintenance window"). All notes and status transitions are persisted transactionally in SQLite schema v2.

---

## 5. Privacy-Safe PCAP Export Profiles

NetGuard 2.0 provides 3 export profiles for sharing packet captures with third-party incident responders, educational peers, or bug bounty platforms:

1. **`Credential-Sanitized`**:
   Zeroes out recognized plaintext passwords, Basic auth headers, FTP credentials, and Telnet tokens, leaving packet structures intact and recalculating valid IPv4 and TCP/UDP checksums.
2. **`Headers-Only`**:
   Truncates application payloads to 0 bytes while preserving Ethernet, IPv4/IPv6, and TCP/UDP/ICMP headers with valid checksums.
3. **`Anonymized Headers-Only`**:
   Combines 0-byte payload truncation with deterministic, prefix-preserving IP pseudonymization and MAC address anonymization.

### Cryptographic Export Manifest (`.manifest.json`)
Every export automatically writes a companion manifest JSON file containing:
- Unique Export ID and Session ID.
- Applied sanitization profile and transformation list.
- Original and exported packet counts and byte sizes.
- **SHA-256 Checksum** computed over the exported PCAP file for verifiable chain-of-custody.
