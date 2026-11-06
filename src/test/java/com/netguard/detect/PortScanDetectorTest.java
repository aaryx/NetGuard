package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PortScanDetectorTest {

    private PacketRecord buildSynPacket(String srcIp, String dstIp, int dstPort, Long seq, Instant time) {
        return PacketRecord.builder()
                .id(400)
                .sessionId("test-session")
                .timestamp(time)
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(49152)
                .destPort(dstPort)
                .tcpSequenceNumber(seq)
                .protocol(Protocol.TCP)
                .tcpFlagsSummary("[SYN]")
                .syn(true)
                .ack(false)
                .summary("SYN to " + dstPort)
                .build();
    }

    @Test
    void testPortScanExceedingThresholdGeneratesAlert() {
        // Detector with threshold of 5 distinct ports within 10 seconds
        PortScanDetector detector = new PortScanDetector(5, 10_000, 30_000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        for (int p = 100; p <= 105; p++) {
            PacketRecord pkt = buildSynPacket("10.0.0.99", "10.0.0.1", p, (long) p * 1000, now.plusMillis(p * 100));
            var res = detector.analyze(pkt);
            if (!res.isEmpty()) allAlerts.addAll(res);
        }

        assertThat(allAlerts).hasSize(1);
        assertThat(allAlerts.get(0).getTitle()).contains("Port Scan Detected");
    }

    @Test
    void testRepeatedProbesToSamePortDoNotTriggerPortScan() {
        PortScanDetector detector = new PortScanDetector(5, 10_000, 30_000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        // 10 packets sent to the SAME destination port (80)
        for (int i = 0; i < 10; i++) {
            PacketRecord pkt = buildSynPacket("10.0.0.99", "10.0.0.1", 80, (long) i * 100, now.plusMillis(i * 100));
            var res = detector.analyze(pkt);
            if (!res.isEmpty()) allAlerts.addAll(res);
        }

        // Port count is 1 (distinct ports), so no port scan alert!
        assertThat(allAlerts).isEmpty();
    }

    @Test
    void testRetransmissionsWithSameSequenceNumberDeduplicated() {
        PortScanDetector detector = new PortScanDetector(3, 10_000, 30_000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        // Probe port 80 five times with exact same sequence number 5000L
        for (int i = 0; i < 5; i++) {
            PacketRecord pkt = buildSynPacket("10.0.0.99", "10.0.0.1", 80, 5000L, now.plusMillis(i * 200));
            var res = detector.analyze(pkt);
            if (!res.isEmpty()) allAlerts.addAll(res);
        }

        assertThat(allAlerts).isEmpty();
    }

    @Test
    void testTimestampWindowExpiry() {
        // Threshold: 3 distinct ports within 5 seconds window
        PortScanDetector detector = new PortScanDetector(3, 5_000, 30_000);
        Instant t0 = Instant.parse("2026-01-01T12:00:00Z");

        // Probe port 21 and 22 at t0
        detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.1", 21, 100L, t0));
        detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.1", 22, 200L, t0.plusSeconds(1)));

        // Jump 10 seconds later (well beyond 5 second window) and probe port 23
        Instant tLater = t0.plusSeconds(10);
        List<Alert> alerts = detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.1", 23, 300L, tLater));

        // Ports 21 and 22 expired, so only 1 distinct port active in sliding window -> no alert
        assertThat(alerts).isEmpty();
    }

    @Test
    void testTargetHostSeparation() {
        // Threshold: 3 distinct ports per target
        PortScanDetector detector = new PortScanDetector(3, 10_000, 30_000);
        Instant now = Instant.now();

        // Target A gets 2 distinct ports
        detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.1", 80, 1L, now));
        detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.1", 443, 2L, now.plusMillis(10)));

        // Target B gets 2 distinct ports
        detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.2", 80, 3L, now.plusMillis(20)));
        List<Alert> alerts = detector.analyze(buildSynPacket("10.0.0.99", "10.0.0.2", 8080, 4L, now.plusMillis(30)));

        // Neither target reached 3 distinct ports -> no alert
        assertThat(alerts).isEmpty();
    }
}
