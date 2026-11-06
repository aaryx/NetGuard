# NetGuard 2.0 – Privacy & Export Security Architecture

## 1. Overview and Core Privacy Guarantees

NetGuard 2.0 is designed from the ground up for defensive network analysis and security education. When sharing network captures with external analysts, incident responders, or instructors, sensitive data such as cleartext credentials, session cookies, internal network topologies, and proprietary application payloads must never be exposed.

NetGuard provides three dedicated export profiles backed by strict defensive guarantees:

1. **Original Buffer Immutability**: All export and sanitization transformations operate strictly on independent byte copies. In-memory `PacketRecord` objects, live capture ring buffers, and presentation buffers are **never modified**.
2. **Fresh, Stable Per-Export Mappings**: Network identity pseudonymization is consistent within a single export session (preserving conversation correlation) but freshly randomized across export sessions to prevent cross-session fingerprinting.
3. **Collision Avoidance**: Pseudonym mappings use 1-to-1 bijective sequential allocations for IPv4, IPv6, and MAC addresses. Collisions are mathematically impossible within an export session.
4. **RFC-Compliant Header and Checksum Recalculation**: Any alteration to packet payload size or network endpoints recalculates valid IPv4, TCP, and UDP checksums according to RFC 791, RFC 793, RFC 768, and RFC 8200.
5. **Cryptographic Export Manifest**: Every exported PCAP is accompanied by a tamper-evident SHA-256 cryptographic manifest (`.manifest.json`) detailing transformation rules, packet counts, and skipped frame reasons.

---

## 2. Export Profiles

| Profile Name | Application Payload | Network Headers (IP / MAC) | Checksums | Primary Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **Credential-Sanitized** | Preserved, except sensitive auth credentials which are redacted to `[REDACTED_PASSWORD]` | Preserved (Real IPs and MACs retained) | Valid (Recalculated for redacted packets) | Safe bug reporting and application protocol troubleshooting while protecting credentials |
| **Headers-Only** | Truncated to 0 bytes | Preserved (Real IPs and MACs retained) | Valid (Recalculated for 0-byte transport payloads) | Flow and bandwidth analysis, connection tracking without leaking payload content |
| **Anonymized Headers-Only** | Truncated to 0 bytes | Pseudonymized (IPv4, IPv6, MAC, and ARP rewritten) | Valid (Recalculated with pseudonymized endpoints) | Public capture sharing, academic datasets, and multi-tenant threat intelligence sharing |

---

## 3. Pseudonymization Algorithms & Capacity Architecture

When exporting with **Anonymized Headers-Only**, NetGuard applies deterministic pseudonymization across all packet layers:

> [!IMPORTANT]
> **Pseudonymization vs. Anonymization Disclaimer:**
> NetGuard provides **network pseudonymization**, not complete mathematical anonymity. While IP and MAC addresses are systematically replaced with synthetic tokens and payloads are stripped to 0 bytes, side-channel attributes such as packet timing, frame lengths, directional flows, and unstripped transport/link metadata could still potentially be correlated by an adversary with external baseline knowledge. Never assume exported captures provide untraceable anonymity.

### 3.1. Capacity Limits and Safe Exhaustion Failure
- **Bounded Capacity**: Each export session enforces an explicit endpoint capacity limit (default: 500,000 unique endpoints; test-configurable).
- **Collision Avoidance**: Pseudonyms are tracked in collision-detection sets. If a pseudo-random value collides with an existing allocation, it is sequentially incremented until a free address is secured.
- **Safe Cancellation Policy**: Counters **never wrap around** and identities are **never silently reused**. If the capacity threshold is reached, the export pipeline safely aborts, skips remaining packets, and writes an explicit failure reason in the export manifest.

### 3.2. Special Address Category Handling
NetGuard recognizes and preserves fundamental network address semantics:
- **IPv4 Unspecified (`0.0.0.0`)**: Preserved as `0.0.0.0` (critical for DHCP discovery and initialization).
- **IPv4 Limited Broadcast (`255.255.255.255`)**: Preserved as `255.255.255.255`.
- **IPv4 Multicast (`224.0.0.0/4`)**: Retains multicast delivery semantics (e.g. mDNS `224.0.0.251`, SSDP `239.255.255.250`).
- **IPv6 Unspecified (`::`)**: Preserved as 16 zero bytes.
- **IPv6 Multicast (`ff00::/8`)**: Preserved as multicast (e.g. `ff02::1` all-nodes, `ff02::fb` mDNS).
- **MAC Broadcast (`ff:ff:ff:ff:ff:ff`)**: Preserved as broadcast (required for ARP resolution and DHCP).
- **MAC Unspecified (`00:00:00:00:00:00`)**: Preserved as unspecified (e.g. ARP request target hardware address).
- **MAC Multicast (`01:00:5e:...` / `33:33:...`)**: Preserved to maintain L2 multicast switching.

### 3.3. IPv4 Address Pseudonymization
- **Target Subnet**: RFC 1918 Private Block `10.0.0.0/8` (provides a 24-bit space of $16,777,214$ distinct host addresses).
- **Randomized Base Offset**: Each export session generates a fresh cryptographically secure 24-bit base offset via `SecureRandom`.
- **Properties**: Bijective within an export session, freshly randomized across independent export sessions, collision-free.

### 3.4. IPv6 Address Pseudonymization
- **Target Subnet**: RFC 4193 Unique Local Address (ULA) `fd00::/8`.
- **Transformation**: Each export session generates a random 40-bit Global ID (`fd + 5 random bytes`) and allocates sequential interface identifiers.
- **Properties**: Valid ULA syntax, fully routable in testbeds, protects ISP routing prefixes.

### 3.5. MAC Address Pseudonymization
- **Target Prefix**: IEEE 802 Locally Administered Unicast (`02:xx:xx:xx:xx:xx`).
- **Transformation**: The locally administered bit ($b_1 = 1$) is set while clearing the multicast bit ($b_0 = 0$), backed by 40 bits of address space.
- **Properties**: Valid Ethernet format, avoids clashes with global vendor OUIs.

### 3.6. ARP Protocol Rewriting
When an Ethernet frame contains an ARP payload (EtherType `0x0806`, Hardware Type 1 Ethernet, Protocol Type `0x0800` IPv4):
- **Sender MAC**: Rewritten to the pseudonym corresponding to the original sender MAC.
- **Sender IP**: Rewritten to the pseudonym corresponding to the original sender IPv4.
- **Target MAC**: If unspecified (`00:00:00:00:00:00`) or broadcast, preserved; otherwise rewritten to the target MAC pseudonym.
- **Target IP**: Rewritten to the pseudonym corresponding to the original target IPv4.
- **Ethernet Header**: Outer destination and source MACs are rewritten with the identical pseudonym MACs, guaranteeing protocol-level consistency across Layer 2 and Layer 3.

---

## 4. Unsupported Encapsulation Policy

NetGuard supports standard network capture link layers:
- `DLT_EN10MB` (Link Type 1): Ethernet and 802.1Q tagged VLANs.
- `DLT_LINUX_SLL` (Link Type 113): Linux Cooked Capture.
- `DLT_RAW` (Link Type 12 / 101): Raw IPv4 / IPv6 packets.
- `DLT_NULL` (Link Type 0): BSD Loopback.

**Defensive Fail-Safe**:
If a packet contains an unknown or unsupported link-layer encapsulation where network and hardware identities cannot be guaranteed to be fully identified and sanitized, NetGuard **explicitly skips and rejects the packet**. This prevents unanonymized data from leaking into the export. Every skipped frame is recorded with its frame ID and reason in the export manifest.

---

## 5. Checksum Recalculation Reference

When packet payloads or addresses are modified during sanitization, packet checksums must be recomputed to avoid being flagged as invalid or dropped by analysis tools (Wireshark, Suricata, Zeek):

1. **IPv4 Header Checksum** (RFC 791 Section 3.1):
   - Computes standard 16-bit one's complement sum of the IPv4 header (20+ bytes defined by IHL).
   - Updated IPv4 total length is stamped into bytes 2–3 of the IP header.
2. **TCP Checksum** (RFC 793 Section 3.1):
   - Constructs standard pseudo-header (Source IP, Destination IP, Protocol 6, TCP Length).
   - Calculates 16-bit one's complement sum of pseudo-header + TCP header + remaining payload.
3. **UDP Checksum** (RFC 768 & RFC 8200):
   - Constructs pseudo-header (Source IP, Destination IP, Protocol 17, UDP Length).
   - For IPv4: if computed checksum is $0$, it is transmitted as $0\text{xFFFF}$.
   - For IPv6: UDP checksum is mandatory; zero is not permitted. Stamped as $0\text{xFFFF}$ if calculated as 0.

---

## 6. Cryptographic Manifest Schema (`.manifest.json`)

Alongside every generated `.pcap` file, NetGuard writes a `.manifest.json` file containing:

```json
{
  "exportId": "3b29c9a4-1234-4567-89ab-cdef01234567",
  "sessionId": "sess-live-20260331-120000",
  "profile": "Anonymized Headers-Only",
  "generatedAt": "2026-03-31T12:30:00Z",
  "originalPacketCount": 160,
  "exportedPacketCount": 158,
  "skippedPacketCount": 2,
  "originalBytes": 128450,
  "exportedBytes": 14200,
  "sha256Checksum": "a1b2c3d4e5f6...",
  "transformations": [
    "Stripped application payloads to 0 bytes",
    "Pseudonymized IPv4 addresses to RFC 1918 10.0.0.0/16 prefix",
    "Pseudonymized IPv6 addresses to RFC 4193 ULA fd00::/16 prefix",
    "Pseudonymized MAC addresses to IEEE 802 local prefix 02:00:00",
    "Rewrote ARP protocol addresses (sender/target MAC and IP)",
    "Recalculated IPv4, TCP, and UDP checksums"
  ],
  "skipReasons": [
    "Frame #42: Unsupported link-type 105 skipped to prevent identity leak",
    "Frame #89: Unsupported link-type 105 skipped to prevent identity leak"
  ]
}
```
