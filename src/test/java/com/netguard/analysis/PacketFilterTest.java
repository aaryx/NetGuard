package com.netguard.analysis;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PacketFilterTest {

    private PacketRecord buildRecord(Protocol proto, String srcIp, String dstIp, int srcPort, int dstPort, String summary) {
        return PacketRecord.builder()
                .id(1001)
                .sessionId("filter-session")
                .timestamp(Instant.now())
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(srcPort)
                .destPort(dstPort)
                .protocol(proto)
                .summary(summary)
                .build();
    }

    @Test
    void testFilterByProtocol() {
        PacketRecord p1 = buildRecord(Protocol.HTTP, "1.1.1.1", "2.2.2.2", 5000, 80, "GET /");
        PacketRecord p2 = buildRecord(Protocol.DNS, "1.1.1.1", "8.8.8.8", 5001, 53, "DNS query");

        PacketFilter filterHttp = new PacketFilter(Protocol.HTTP, null, null, null);
        assertThat(filterHttp.test(p1)).isTrue();
        assertThat(filterHttp.test(p2)).isFalse();
    }

    @Test
    void testFilterByIpAndPort() {
        PacketRecord p1 = buildRecord(Protocol.TCP, "192.168.1.10", "10.0.0.1", 45000, 443, "HTTPS");
        PacketRecord p2 = buildRecord(Protocol.TCP, "172.16.0.5", "10.0.0.1", 45001, 80, "HTTP");

        PacketFilter filterPort443 = new PacketFilter(null, null, 443, null);
        assertThat(filterPort443.test(p1)).isTrue();
        assertThat(filterPort443.test(p2)).isFalse();

        PacketFilter filterIp = new PacketFilter(null, "192.168.1.10", null, null);
        assertThat(filterIp.test(p1)).isTrue();
        assertThat(filterIp.test(p2)).isFalse();
    }

    @Test
    void testFilterByKeyword() {
        PacketRecord p1 = buildRecord(Protocol.HTTP, "1.1.1.1", "2.2.2.2", 5000, 80, "GET /admin/dashboard");
        PacketRecord p2 = buildRecord(Protocol.HTTP, "1.1.1.1", "2.2.2.2", 5000, 80, "GET /public/style.css");

        PacketFilter filterKeyword = new PacketFilter(null, null, null, "admin");
        assertThat(filterKeyword.test(p1)).isTrue();
        assertThat(filterKeyword.test(p2)).isFalse();
    }
}
