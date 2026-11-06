package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SynFloodDetectorTest {

    private PacketRecord buildTcpPacket(String srcIp, String dstIp, int srcPort, int dstPort,
                                        Long seq, Long ackNum, boolean syn, boolean ack, boolean rst, Instant time) {
        return PacketRecord.builder()
                .id(600)
                .sessionId("test-session")
                .timestamp(time)
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(srcPort)
                .destPort(dstPort)
                .tcpSequenceNumber(seq)
                .tcpAcknowledgmentNumber(ackNum)
                .protocol(Protocol.TCP)
                .tcpFlagsSummary(syn ? (ack ? "[SYN, ACK]" : "[SYN]") : (rst ? "[RST]" : (ack ? "[ACK]" : "[]")))
                .syn(syn).ack(ack).rst(rst)
                .summary("TCP test")
                .build();
    }

    @Test
    void testSynFloodTriggeredWhenThresholdExceeded() {
        // Threshold: 5 unresolved SYNs within 5 seconds
        SynFloodDetector detector = new SynFloodDetector(5, 5000, 15000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        for (int i = 1; i <= 6; i++) {
            PacketRecord synPkt = buildTcpPacket("10.1.1.5", "10.1.1.200", 40000 + i, 80, i * 1000L, null, true, false, false, now.plusMillis(i * 100));
            var res = detector.analyze(synPkt);
            if (!res.isEmpty()) allAlerts.addAll(res);
        }

        assertThat(allAlerts).hasSize(1);
        assertThat(allAlerts.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(allAlerts.get(0).getTitle()).contains("TCP SYN Flood");
    }

    @Test
    void testSynAckAloneDoesNotRetireHalfOpenConnection() {
        // A SYN-ACK alone must NOT count as a completed handshake. The server's SYN queue remains occupied!
        SynFloodDetector detector = new SynFloodDetector(5, 5000, 15000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        // Send 5 SYNs and receive 5 SYN-ACKs, but NO final ACKs sent by client
        for (int i = 1; i <= 5; i++) {
            long clientSeq = i * 1000L;
            long serverSeq = i * 2000L;
            // Client SYN
            var r1 = detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 40000 + i, 80, clientSeq, null, true, false, false, now.plusMillis(i * 100)));
            if (!r1.isEmpty()) allAlerts.addAll(r1);

            // Server SYN-ACK (Target responded, but connection remains half-open!)
            var r2 = detector.analyze(buildTcpPacket("10.1.1.200", "10.1.1.5", 80, 40000 + i, serverSeq, clientSeq + 1, true, true, false, now.plusMillis(i * 100 + 10)));
            if (!r2.isEmpty()) allAlerts.addAll(r2);
        }

        // Because client never completed handshakes, flood alert is triggered!
        assertThat(allAlerts).hasSize(1);
        assertThat(allAlerts.get(0).getTitle()).contains("TCP SYN Flood");
    }

    @Test
    void testCompletedThreeWayHandshakeRetiresPendingAttempt() {
        SynFloodDetector detector = new SynFloodDetector(5, 5000, 15000);
        Instant now = Instant.now();

        // 4 handshakes are fully completed (SYN -> SYN-ACK -> matching final ACK)
        for (int i = 1; i <= 4; i++) {
            long clientSeq = i * 1000L;
            long serverSeq = i * 2000L;
            int clientPort = 40000 + i;

            // 1. Client SYN (seq = S)
            detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", clientPort, 80, clientSeq, null, true, false, false, now.plusMillis(i * 50)));

            // 2. Server SYN-ACK (seq = A, ack = S + 1)
            detector.analyze(buildTcpPacket("10.1.1.200", "10.1.1.5", 80, clientPort, serverSeq, clientSeq + 1, true, true, false, now.plusMillis(i * 50 + 10)));

            // 3. Client matching final ACK (seq = S + 1, ack = A + 1)
            detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", clientPort, 80, clientSeq + 1, serverSeq + 1, false, true, false, now.plusMillis(i * 50 + 20)));
        }

        // Send 1 more SYN
        List<Alert> alerts = detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 50000, 80, 9999L, null, true, false, false, now.plusSeconds(1)));

        // Unresolved count is only 1, so no flood alert!
        assertThat(alerts).isEmpty();
    }

    @Test
    void testUnrelatedAckDoesNotRetireHalfOpenConnection() {
        SynFloodDetector detector = new SynFloodDetector(3, 5000, 15000);
        Instant now = Instant.now();

        // 1. Client sends SYN (seq = 1000)
        detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 41001, 80, 1000L, null, true, false, false, now));
        // 2. Server sends SYN-ACK (seq = 5000, ack = 1001)
        detector.analyze(buildTcpPacket("10.1.1.200", "10.1.1.5", 80, 41001, 5000L, 1001L, true, true, false, now.plusMillis(10)));
        // 3. Client sends an unrelated ACK with mismatched seq/ack numbers (e.g. from old session)
        detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 41001, 80, 9999L, 8888L, false, true, false, now.plusMillis(20)));

        // Send 2 more SYNs
        detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 41002, 80, 2000L, null, true, false, false, now.plusMillis(30)));
        List<Alert> alerts = detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 41003, 80, 3000L, null, true, false, false, now.plusMillis(40)));

        // Total unresolved is 3 -> Triggers flood alert!
        assertThat(alerts).hasSize(1);
    }

    @Test
    void testSynRetransmissionDeduplicated() {
        SynFloodDetector detector = new SynFloodDetector(3, 5000, 15000);
        Instant now = Instant.now();

        // Send identical SYN (same port, same seq) 5 times
        List<Alert> alerts = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            var r = detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 42000, 80, 1000L, null, true, false, false, now.plusMillis(i * 100)));
            if (!r.isEmpty()) alerts.addAll(r);
        }

        // Deduplication ensures count is only 1, so threshold 3 is NOT met
        assertThat(alerts).isEmpty();
    }

    @Test
    void testRstPacketResetsAndRetiresAttempt() {
        SynFloodDetector detector = new SynFloodDetector(3, 5000, 15000);
        Instant now = Instant.now();

        // Client sends SYN
        detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 43001, 80, 1000L, null, true, false, false, now));
        // Server sends RST (Port closed / connection refused)
        detector.analyze(buildTcpPacket("10.1.1.200", "10.1.1.5", 80, 43001, 0L, 1001L, false, false, true, now.plusMillis(10)));

        // Client sends another SYN
        detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 43002, 80, 2000L, null, true, false, false, now.plusMillis(20)));

        // Count is 1, not 2 -> no alert
        List<Alert> alerts = detector.analyze(buildTcpPacket("10.1.1.5", "10.1.1.200", 43003, 80, 3000L, null, true, false, false, now.plusMillis(30)));
        // Total active unresolved is 2, threshold 3 not reached
        assertThat(alerts).isEmpty();
    }
}
