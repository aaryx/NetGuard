# NetGuard – 5-Minute Operator Demonstration Guide

This guide walks through an end-to-end, 5-minute defensive demonstration of NetGuard using only the pre-packaged synthetic network capture fixture.

No administrator privileges, network access, or native capture drivers (Npcap/libpcap) are required.

---

## 1. Quick Launch (Standalone Demo Mode)

Run NetGuard directly from the terminal with native packet capture disabled:

**PowerShell (Windows):**
```powershell
java "-Dnetguard.disableNativeCapture=true" -jar target\netguard-1.0.0-all.jar --demo
```

**Linux / macOS:**
```bash
java -Dnetguard.disableNativeCapture=true -jar target/netguard-1.0.0-all.jar --demo
```

**Alternative via Maven:**
```bash
mvn javafx:run -Djavafx.args="--demo"
```

### What Happens Behind the Scenes:
- NetGuard detects the `--demo` flag upon startup.
- Adapter discovery is bypassed, preventing native library loading errors.
- The interface selector displays `Demo Simulation (Virtual Adapter)`.
- 47 pre-recorded synthetic packets are streamed through the complete parsing and heuristic detection pipeline at a human-readable pace (150ms per packet).

---

## 2. Inspecting an HTTP Packet & Protocol Dissection (Minute 1)

1. Select the **Packets** tab.
2. Locate and click on **Packet #4**:
   - **Source:** `192.168.1.50:49153`
   - **Destination:** `192.168.1.11:80`
   - **Protocol:** `HTTP`
   - **Length:** `238 B`
   - **Info:** `POST /login HTTP/1.1 [Content-Type: application/x-www-form-urlencoded]`
3. Observe the bottom **Packet Details** tree view:
   - Expand `Frame / Physical Layer`: Shows wire length and frame number.
   - Expand `Ethernet II`: Source MAC `00:11:22:33:44:55`, Destination MAC `00:11:22:33:44:01`, EtherType `IPv4 (0x0800)`.
   - Expand `Internet Protocol Version 4`: TTL `64`, Protocol `TCP (6)`, Source IP `192.168.1.50`, Destination IP `192.168.1.11`.
   - Expand `Transmission Control Protocol`: Source Port `49153`, Destination Port `80`, Flags `PSH, ACK`.
   - Expand `Hypertext Transfer Protocol`: Shows HTTP POST line, `Host: webapp.local`, and headers.

---

## 3. Explaining Credential Exposure & Real-Time Masking (Minute 2)

1. Notice the bottom-right **Hex / ASCII Inspector** while Packet #4 is selected.
2. The ASCII column displays the HTTP body payload:
   ```text
   username=alice&password=SyntheticDummyPassword123&login=1
   ```
3. Locate the **"Mask Sensitive Values"** checkbox in the top toolbar:
   - When **checked (default)**: Credential fields are masked (`password=****************************`).
   - When **unchecked**: Operators with audit permission can view raw ASCII characters to confirm the finding.
4. Switch to the **Alerts** tab:
   - Look for the **CRITICAL** alert titled:
     `Cleartext Credential Exposure: HTTP Form [username, password]`
   - **Affected Hosts:** `192.168.1.50 -> 192.168.1.11:80`
   - **Description:** Explains that an unencrypted HTTP POST transmitted plain authentication credentials across the local subnet.
   - **Defensive Mitigation:** Migrate web services to HTTPS (TLS 1.2+ / RFC 8446 TLS 1.3) with HSTS headers.

---

## 4. Identifying Weak & Deprecated TLS Versions (Minute 3)

1. In the **Packets** tab, click on **Packet #6**:
   - **Source:** `192.168.1.50:49155`
   - **Destination:** `192.168.1.30:443`
   - **Protocol:** `TLS`
   - **Info:** `TLS ClientHello (legacy_version=TLS 1.0, SNI=legacy-service.local)`
2. Switch to the **Alerts** tab and filter the severity dropdown to **HIGH**:
   - Look for: `Weak TLS Version Offered: TLS 1.0 (0x0301)`
   - **Heuristic Explanation:** TLS 1.0 was formally deprecated by the IETF in RFC 8996 due to vulnerabilities in CBC ciphers and legacy MAC algorithms.
   - **Defensive Mitigation:** Reconfigure the TLS client and server configurations to mandate TLS 1.2 or TLS 1.3 cipher suites.

---

## 5. Security Dashboard & TCP Stream Following (Minute 4)

### 5.1 Security Dashboard
1. Click the **Dashboard** tab.
2. Review the defensive aggregation cards:
   - **Total Packets:** 47
   - **Data Volume:** ~4.2 KB
   - **Heuristic Alerts:** 7 distinct security alerts
   - **Application & UI Drops:** 0 (indicates processing headroom)
3. Examine the visualizations:
   - **Protocol Distribution Pie Chart:** Highlights proportions of TCP, HTTP, DNS, FTP, ARP, and TLS.
   - **Throughput / Packet Rate Timeline:** Graph showing the ingestion burst rate.
   - **Top 10 IP Talkers Bar Chart:** Identifies high-volume endpoints (`192.168.1.50`, `192.168.1.99`, `192.168.1.88`).

### 5.2 Follow TCP Stream
1. Return to the **Packets** tab.
2. Right-click on **Packet #4** (or select it and click **Follow Stream** in the menu/toolbar).
3. The **TCP Stream Reassembler** window opens:
   - Displays the ordered, bidirectional dialogue between `192.168.1.50` and `192.168.1.11:80`.
   - Directions are color-coded (Client turn in Cyan, Server reply in Amber).
   - Sensitive password values in the stream view are masked by default (`[REDACTED_SECRET]`).

---

## 6. Exporting Sanitized Deliverables (Minute 5)

NetGuard provides one-click exports designed for privacy-preserving handover:

1. **Export Sanitized PCAP:**
   - Click **Export PCAP** in the toolbar.
   - NetGuard executes `ExportSanitizer` on a memory copy of the packets.
   - Detected authentication tokens, form secrets, and cleartext passwords are substituted with redaction bytes (`****`).
   - IPv4 header checksums and TCP/UDP pseudo-header checksums are mathematically recomputed (RFC 1071).
   - The resulting PCAP can be safely shared with external analysts or attached to trouble tickets without leaking passwords.

2. **Export Executive Audit Report:**
   - Click **Export Report** in the toolbar and select **HTML Report** or **PDF Report**.
   - **HTML Report:** Produces a responsive, self-contained offline security audit document.
   - **PDF Report:** Generates a paginated executive audit document using Apache PDFBox containing executive summary metrics, protocol breakdowns, and heuristic findings catalog.
   - Both reports strictly suppress raw passwords and display only redacted indicators.

---

## 7. Passive Monitoring Scope & Network Visibility Disclosure

Conclude the demonstration by reviewing the operational constraints of passive monitoring:

> [!NOTE]
> **Switched Ethernet Constraints:**
> - In standard switched Ethernet environments, a computer's network interface card only receives unicast frames addressed to its own MAC address, broadcast frames, and subscribed multicast groups.
> - Setting an interface to "promiscuous mode" does **not** allow an operator to capture third-party traffic routed across other switch ports.
> - To monitor subnet-wide traffic defensively, operators must:
>   1. Configure a **SPAN / Mirror port** on managed switches.
>   2. Deploy a physical hardware **network TAP**.
>   3. Run NetGuard directly on the gateway router or host under audit.

> [!IMPORTANT]
> **TLS Opacity:**
> NetGuard does not intercept TLS certificates, perform SSL stripping, or decrypt encrypted payloads. Transport-layer analysis on HTTPS/TLS is confined to outer packet metadata, ClientHello/ServerHello negotiations, SNI domains, and negotiated cipher suites.
