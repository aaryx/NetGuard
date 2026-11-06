package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ArpSpoofDetectorTest {

    private PacketRecord buildArpPacket(String senderIp, String senderMac, Instant time) {
        return PacketRecord.builder()
                .id(500)
                .sessionId("test-session")
                .timestamp(time)
                .sourceIp(senderIp)
                .sourceMac(senderMac)
                .destIp("192.168.1.100")
                .destMac("ff:ff:ff:ff:ff:ff")
                .protocol(Protocol.ARP)
                .summary("ARP Announcement")
                .build();
    }

    @Test
    void testStableArpBindingDoesNotAlert() {
        ArpSpoofDetector detector = new ArpSpoofDetector();
        Instant now = Instant.now();

        detector.analyze(buildArpPacket("192.168.1.1", "00:11:22:33:44:55", now));
        List<Alert> alerts = detector.analyze(buildArpPacket("192.168.1.1", "00:11:22:33:44:55", now.plusSeconds(1)));

        assertThat(alerts).isEmpty();
    }

    @Test
    void testMacChangeForSameIpTriggersArpSpoofAlert() {
        ArpSpoofDetector detector = new ArpSpoofDetector();
        Instant now = Instant.now();

        // 1. Initial valid binding for router 192.168.1.1
        detector.analyze(buildArpPacket("192.168.1.1", "00:11:22:33:44:55", now));

        // 2. Rogue device claims 192.168.1.1 with different MAC
        List<Alert> alerts = detector.analyze(buildArpPacket("192.168.1.1", "aa:bb:cc:dd:ee:ff", now.plusSeconds(2)));

        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(alerts.get(0).getTitle()).contains("ARP Binding Changed");
        assertThat(alerts.get(0).getSafeDescription()).contains("00:11:22:33:44:55").contains("aa:bb:cc:dd:ee:ff");
    }
}
