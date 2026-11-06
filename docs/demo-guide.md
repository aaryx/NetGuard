# NetGuard 2.0 – 5-Minute Operator Demonstration Guide

This guide walks through an end-to-end, 5-minute defensive investigation demonstration of NetGuard 2.0 using the pre-packaged synthetic network capture fixture.

No administrator privileges, network access, or native capture drivers (Npcap/libpcap) are required.

---

## 1. Quick Launch (Standalone Demo Mode)

Run NetGuard 2.0 directly from the terminal with native packet capture disabled:

**PowerShell (Windows):**
```powershell
java "-Dnetguard.disableNativeCapture=true" -jar dist\netguard-2.0.0-all.jar --demo
```

**Linux / macOS:**
```bash
java -Dnetguard.disableNativeCapture=true -jar dist/netguard-2.0.0-all.jar --demo
```

**Alternative via Maven:**
```bash
mvn javafx:run -Djavafx.args="--demo"
```

### What Happens Behind the Scenes:
- NetGuard detects the `--demo` flag upon startup.
- Native adapter discovery is safely bypassed, eliminating driver loading errors on unprivileged hosts.
- The interface selector displays `Demo Simulation (Virtual Adapter)`.
- 47 pre-recorded synthetic packets stream through the parsing and heuristic detection pipeline at a human-readable pace (150ms per packet).

---

## 2. Inspecting Packets & Live Filter Presets (Minute 1)

1. Select the **Packets** tab.
2. Click the **Filter Presets & Suggestions...** dropdown in the filter bar:
   - Select **Insecure Protocols (FTP, Telnet, HTTP)**: The filter bar automatically populates `proto in ["FTP", "TELNET", "HTTP"]` and filters the table.
   - Select **High / Critical Alerts**: Filters to show packets associated with high-severity security detections.
   - Select **DNS Queries & Responses**: Isolates DNS traffic.
3. Test syntax validation:
   - In `structuredFilterField`, type `ip.addr == 192.168.1.50 and tcp.port == 443`.
   - Observe the green border indicating valid syntax.
   - Change `and` to an incomplete expression to see the red border and descriptive tooltip.
4. Select **Packet #4**:
   - **Source:** `192.168.1.50:49153`
   - **Destination:** `192.168.1.11:80`
   - **Protocol:** `HTTP`
   - **Direction:** `OUTGOING`
   - In the **Hex / ASCII Inspector**, verify that password values are masked by default (`password=****************************`).

---

## 3. Investigating Security Incidents & Timeline (Minute 2)

1. Click the **Alerts** tab.
2. Note the **View** selector at the top (`Incidents (Grouped)` vs `All Alerts (Flat)`):
   - In **Incidents (Grouped)** mode, alerts are automatically clustered into cohesive security incident groups.
3. Select the incident titled:
   `Cleartext Credential Exposure: HTTP Form [username, password]`
4. Inspect the bottom **Incident Investigation & Timeline** pane:
   - Notice the documented grouping key: `DET-CLEARTEXT-CRED:192.168.1.50`.
   - The timeline shows the chronological occurrence with timestamp, frame number, severity, and event description.
   - Double-click the timeline event: NetGuard automatically jumps directly to Packet #4 in the main Packet Table!
5. Test Incident Triage:
   - Click **Acknowledge** or **Mark Reviewed**: The incident badge updates in real time, and all member alerts are updated and saved to SQLite.

---

## 4. Passive DNS Activity & Latency Analysis (Minute 3)

1. Click the **DNS Activity** tab.
2. Review the transaction table:
   - **Query Name:** `login.example.com`
   - **Type:** `A`
   - **RCODE:** `NOERROR` (green badge)
   - **Latency:** `42 ms`
   - **Resolved Answers:** Shows resolved IPv4, IPv6 (AAAA), CNAME, and TXT records.
3. Notice negative responses:
   - Look for queries returning `NXDOMAIN` (red badge) or unanswered queries with status `UNANSWERED` (amber badge).
4. Double-click any DNS row: NetGuard jumps to the packet table filtered by `dns.query contains "<domain>"`.

---

## 5. Connections, Host Profiles & Directionality (Minute 4)

1. Click the **Connections** tab:
   - Review bidirectional conversations between endpoints.
   - Note the directional packet ($A \to B$ / $B \to A$) and byte counters.
   - Right-click any TCP flow and select **Follow TCP Stream** to view the reconstructed conversational payload in ASCII or Hex.
2. Click the **Hosts** tab:
   - Observe host profiles with address scopes (`PRIVATE`, `LOOPBACK`, `PUBLIC`).
   - Hosts marked as monitored computer display dedicated indicators.
   - Double-clicking any host row immediately filters the packet table by `ip.addr == <hostIP>`.
3. Click the **Dashboard** tab:
   - Review protocol distribution, packet throughput timeline, and top IP talkers.

---

## 6. Privacy-Safe PCAP Export & Manifest Verification (Minute 5)

1. Click the **Export PCAP** button on the top toolbar.
2. Select the **Anonymized Headers-Only** profile:
   - NetGuard truncates application payloads to 0 bytes.
   - Pseudonymizes IPv4 addresses to RFC 1918 `10.0.0.0/16`.
   - Pseudonymizes IPv6 addresses to RFC 4193 ULA `fd00::/16`.
   - Pseudonymizes MAC addresses to `02:00:00:00:xx:yy`.
   - Rewrites ARP protocol addresses inside ARP packets.
   - Recalculates valid IPv4, TCP, and UDP checksums.
3. Save the PCAP file as `netguard-demo-export.pcap`.
4. Open the generated companion file `netguard-demo-export.pcap.manifest.json`:
   - Verify the SHA-256 cryptographic hash of the PCAP.
   - Review the recorded transformation rules and zero skipped frames.
