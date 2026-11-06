package com.netguard.analysis;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class StatsAggregatorTest {

    private PacketRecord createPacket(String srcIp, Protocol proto, int wireLen) {
        return PacketRecord.builder()
                .id(901)
                .sessionId("stats-session")
                .timestamp(Instant.now())
                .sourceIp(srcIp)
                .destIp("192.168.1.1")
                .protocol(proto)
                .wireLength(wireLen)
                .summary("Test")
                .build();
    }

    @Test
    void testAggregatorAccumulatesMetricsAndComputesTopTalkers() {
        StatsAggregator stats = new StatsAggregator("test-session");

        // Record packets from different hosts
        stats.recordPacket(createPacket("10.0.0.1", Protocol.HTTP, 1000));
        stats.recordPacket(createPacket("10.0.0.1", Protocol.HTTP, 2000));
        stats.recordPacket(createPacket("10.0.0.2", Protocol.DNS, 500));
        stats.recordPacket(createPacket("10.0.0.3", Protocol.TLS, 1500));

        // Record an alert
        stats.recordAlert(new Alert("a1", "test-session", Severity.HIGH, "DET", "Title", "Desc", "Exp", "Rem", 1, Instant.now()));

        SessionSnapshot snap = stats.snapshot();

        assertThat(snap.getTotalPackets()).isEqualTo(4);
        assertThat(snap.getTotalBytes()).isEqualTo(5000);
        assertThat(snap.getProtocolCounts().get(Protocol.HTTP)).isEqualTo(2);
        assertThat(snap.getProtocolCounts().get(Protocol.DNS)).isEqualTo(1);
        assertThat(snap.getProtocolCounts().get(Protocol.TLS)).isEqualTo(1);
        assertThat(snap.getTotalAlerts()).isEqualTo(1);

        // Top talkers: 10.0.0.1 (3000 bytes) should be #1
        assertThat(snap.getTopTalkersBytes().keySet().iterator().next()).isEqualTo("10.0.0.1");
        assertThat(snap.getTopTalkersBytes().get("10.0.0.1")).isEqualTo(3000L);
    }
}
