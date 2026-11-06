# NetGuard 2.0 – Advanced Passive Network Investigation Guide

NetGuard 2.0 is an enterprise-grade passive network investigation workbench for defenders, security educators, and network engineers. NetGuard operates under strict passive defensive guarantees: it never injects packets, modifies frames, performs active port scanning, generates ARP requests, or attempts TLS interception.

---

## 1. Local Traffic Direction & Host Ownership

NetGuard 2.0 decouples **network address scope** from **monitored host ownership**:

### 1.1 Address Scope Classification (`AddressScope`)
Every observed IP address is classified into an architectural scope:
- `LOOPBACK`: IPv4 `127.0.0.0/8` and IPv6 `::1`.
- `LINK_LOCAL`: IPv4 `169.254.0.0/16` and IPv6 `fe80::/10`.
- `PRIVATE`: RFC 1918 IPv4 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and RFC 4193 IPv6 Unique Local Addresses (ULA `fc00::/7`).
- `PUBLIC`: Globally routable Internet unicast addresses.

### 1.2 Host Ownership (`LocalAddressConfig`)
Addresses belonging to the monitored host computer are tracked dynamically:
- In **Live Capture**, local IPv4/IPv6 addresses and hardware MACs are automatically populated from the selected network adapter.
- In **Import PCAP** and **Demo Mode**, monitored host IPs and MACs can be configured or derived from initial local traffic.

### 1.3 Traffic Direction Classification (`TrafficDirection`)
Each packet is stamped with its direction relative to the monitored computer:
- `INCOMING`: Source is remote/external; Destination is a monitored host address.
- `OUTGOING`: Source is a monitored host address; Destination is remote/external.
- `LOCAL_TO_LOCAL`: Both Source and Destination belong to monitored or local subnet hosts.
- `TRANSIT_OR_UNKNOWN`: Captured traffic between third-party endpoints or non-local hosts.

Directional packet and byte counters are tracked in real time, exposed on the Dashboard, included in session reports, and queryable in display filters using `direction == "OUTGOING"` or `direction == "INCOMING"`.

---

## 2. Unified TCP & TLS Stream Reassembly

NetGuard 2.0 unifies TCP stream following and passive TLS inspection over a sequence-based stream reassembler:

```mermaid
flowchart LR
    A["Raw Ingress TCP Packets"] --> B["TlsHandshakeReassembler"]
    B --> C["StreamReassembler (Seq-Based)"]
    C --> D["Out-of-Order Segment Buffer"]
    C --> E["Duplicate / Overlap Trimmer"]
    C --> F["32-Bit Sequence Wraparound Handler"]
    F --> G["Follow Stream View (Ascii / Hex)"]
    F --> H["RFC 5246 Multi-Record TLS Parser"]
    H --> I["Weak TLS Detector (SSLv2, SSLv3, TLS 1.0, TLS 1.1)"]
```

### Architectural Capabilities:
1. **Out-of-Order Buffering**: Continuation segments that arrive ahead of the initial TLS handshake segment are buffered until missing frames arrive.
2. **Overlap & Retransmission Trimming**: Duplicate sequence ranges and partial sequence overlaps are trimmed using standard 32-bit arithmetic `StreamReassembler.compareSeq()`.
3. **Multi-Record Assembly**: Reassembles Client Hello messages that span multiple TLS records (RFC 5246) or multiple TCP continuation packets.
4. **Multiple Messages per Record**: Safely iterates records that contain multiple handshake messages.
5. **Defensive Memory Clamping**: Handshake lengths are clamped to 64 KB; oversized or malformed length fields are gracefully rejected without exceptions.
6. **Direct Detector Integration**: Reassembled TLS Client Hello metadata is fed directly into `WeakTlsDetector` to flag deprecated SSL 2.0, SSL 3.0, TLS 1.0, and TLS 1.1 handshakes.

---

## 3. Passive DNS Transaction Tracking

The **DNS Activity** tab correlates passive DNS request and response transactions:

### Features:
- **Comprehensive Record Parsing (`DnsMessageParser`)**:
  - `A` Records (Type 1): IPv4 address resolution.
  - `AAAA` Records (Type 28): IPv6 16-byte address resolution (RFC 3596).
  - `CNAME` Records (Type 5): Canonical domain name aliases.
  - `TXT` Records (Type 16): SPF, DKIM, and arbitrary text records (RFC 1035).
- **4-Tuple Matching**: Queries and responses are paired using `(clientIp:clientPort -> serverIp:serverPort)` and 16-bit Transaction ID (`TxID`).
- **Retransmission Handling**: Retransmitted queries with identical 4-tuples and TxIDs update existing transactions without creating orphan duplicates.
- **Repeated TxID Collision Isolation**: When a client reuses a TxID for a different domain while the previous query is pending, the prior query is closed as `UNANSWERED`.
- **Query Expiration**: Queries exceeding the observation window (default 10s, configurable) are timed out and transitioned to status `UNANSWERED` (amber badge).

---

## 4. Alert Grouping & Incident Timeline

Rather than overwhelming analysts with disconnected alert rows, NetGuard 2.0 aggregates security alerts into cohesive **Incident Groups**:

### 4.1 Documented Grouping Key
$$\text{GroupKey} = \langle\text{detectorId}\rangle : \langle\text{primaryEndpoint}\rangle$$
Where `primaryEndpoint` is automatically parsed from the alert's affected IP address. If unassigned, it falls back to `{detectorId}:{sessionId}`.

### 4.2 Correlation Window
Alerts occurring within **60 seconds** of the last event in an active incident group are coalesced into the same group.

### 4.3 Incident Investigation Split Pane
- **Master Incident Table**: Displays Severity, Review Status, Incident ID, Title, Grouping Key, Affected Endpoints, Alert Count, First/Last Seen, Duration, and Analyst Notes.
- **Investigation Detail & Timeline**:
  - Displays complete evidence summaries and affected endpoints.
  - Interactive **Timeline Table**: Chronological list of events with timestamp, frame number, severity, and event description.
  - **Direct Packet Cross-Referencing**: Double-clicking an incident row or timeline event instantly selects and jumps to that frame in the main Packet Table.
- **Triage Workflow**: One-click actions to set review status (`ACKNOWLEDGED`, `REVIEWED`, `FALSE_POSITIVE`) and edit investigation notes, which automatically persist to the SQLite database and propagate to all member alerts.

---

## 5. Privacy-Preserving PCAP & Report Exports

NetGuard provides three export profiles for defensive sharing:

1. **Credential-Sanitized**: Overwrites sensitive passwords and authorization tokens with `[REDACTED_PASSWORD]`, recalculating IPv4 and transport checksums while preserving non-sensitive payloads.
2. **Headers-Only**: Truncates transport payloads to 0 bytes, recalculating valid transport and IP checksums for bandwidth analysis.
3. **Anonymized Headers-Only**: Strips payloads and applies collision-free, bijective mappings across the export session:
   - **IPv4**: Mapped to RFC 1918 `10.0.0.0/16`.
   - **IPv6**: Mapped to RFC 4193 ULA `fd00::/16`.
   - **MAC**: Mapped to IEEE 802 Locally Administered `02:00:00:00:xx:yy`.
   - **ARP**: Rewrites in-frame sender/target MAC and IP to match Ethernet header mappings.
   - **Fail-Safe Link Policy**: Unsupported link layers (e.g. non-Ethernet encapsulations) are skipped to prevent identity leakage, and recorded in `.manifest.json`.

---

## 6. User-Facing Integration & Usability

- **Filter Presets & Suggestions**: One-click dropdown presets for insecure protocols, high-severity alerts, TCP SYN/RST flags, DNS traffic, TLS handshakes, outgoing/incoming flows, and bookmarks. Right-clicking the filter bar reveals quick syntax suggestions (`ip.addr == ...`, `direction == ...`, etc.).
- **Bidirectional Cross-Navigation**: Double-clicking any row in Connections or Hosts instantly filters the packet table for that conversation or IP.
- **Historical Session Metadata Restoration**: Reopening a saved session from SQLite accurately restores packet metadata, host aggregates, conversation metadata, security alerts, analyst notes, and incident review states. In strict adherence to NetGuard's defensive privacy architecture, original packet payloads and TCP stream bytes were not persisted to disk; therefore, payload-dependent features (Follow Stream, Hex Dump, and PCAP export) are safely disabled or display "Original packet payload was not retained."
- **Validated Detector Settings**: Settings dialog exposes all 11 detectors with numeric range validation for thresholds (Port Scan, SYN Flood, DNS Burst, Retransmissions, Fan-Out, Volume Spike).
- **Responsive Toolbar**: Toolbar is wrapped in a smooth scroll container ensuring all actions (Settings, Export PCAP, Export Report) remain accessible on smaller window sizes.
