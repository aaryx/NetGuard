package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

public class NetGuard2DetectorsTest {

    private DnsFailureBurstDetector dnsFailureDetector;
    private TcpRetransmissionDetector tcpRetransmissionDetector;
    private ExcessiveFanOutDetector excessiveFanOutDetector;
    private TrafficVolumeSpikeDetector trafficVolumeSpikeDetector;

    @BeforeEach
    void setUp() {
        dnsFailureDetector = new DnsFailureBurstDetector();
        tcpRetransmissionDetector = new TcpRetransmissionDetector();
        excessiveFanOutDetector = new ExcessiveFanOutDetector();
        trafficVolumeSpikeDetector = new TrafficVolumeSpikeDetector();
    }

    private byte[] createDnsResponseWithRcode(int rcode) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(0x1234); // TxID
        int flags = 0x8000 | (rcode & 0x0F); // QR=1, RCODE
        dos.writeShort(flags);
        dos.writeShort(0); // qdCount
        dos.writeShort(0); // anCount
        dos.writeShort(0); // nsCount
        dos.writeShort(0); // arCount
        return baos.toByteArray();
    }

    @Test
    void testDnsFailureBurstDetector() throws IOException {
        byte[] nxdomainPayload = createDnsResponseWithRcode(3); // NXDOMAIN
        Instant now = Instant.now();

        List<Alert> alerts = List.of();
        for (int i = 0; i < 5; i++) {
            PacketRecord pkt = PacketRecord.builder()
                    .id(i + 1)
                    .sessionId("dns-test")
                    .timestamp(now.plusMillis(i * 500))
                    .sourceIp("8.8.8.8")
                    .sourcePort(53)
                    .destIp("192.168.1.50")
                    .destPort(54321)
                    .protocol(Protocol.DNS)
                    .wireLength(nxdomainPayload.length)
                    .capturedLength(nxdomainPayload.length)
                    .rawBytes(nxdomainPayload)
                    .payloadOffset(0)
                    .payloadLength(nxdomainPayload.length)
                    .summary("DNS response NXDOMAIN")
                    .build();

            alerts = dnsFailureDetector.analyze(pkt);
        }

        // On 5th failure, alert should trigger
        assertThat(alerts).isNotEmpty();
        Alert alert = alerts.get(0);
        assertThat(alert.getDetectorId()).isEqualTo(DnsFailureBurstDetector.ID);
        assertThat(alert.getSeverity()).isEqualTo(Severity.MEDIUM);
        assertThat(alert.getSafeDescription()).contains("192.168.1.50");
    }

    @Test
    void testTcpRetransmissionDetector() {
        Instant now = Instant.now();
        byte[] payload = new byte[100];

        // First transmit sequence 1000..1100
        PacketRecord pkt1 = PacketRecord.builder()
                .id(1)
                .sessionId("tcp-test")
                .timestamp(now)
                .sourceIp("10.0.0.1")
                .sourcePort(4000)
                .destIp("10.0.0.2")
                .destPort(80)
                .protocol(Protocol.TCP)
                .tcpSequenceNumber(1000L)
                .tcpFlagsSummary("ACK")
                .wireLength(154)
                .capturedLength(154)
                .rawBytes(payload)
                .payloadOffset(0)
                .payloadLength(payload.length)
                .summary("TCP 1000..1100")
                .build();
        tcpRetransmissionDetector.analyze(pkt1);

        // 5 duplicate retransmissions of sequence 1000..1100
        List<Alert> alerts = List.of();
        for (int i = 0; i < 5; i++) {
            PacketRecord dup = PacketRecord.builder()
                    .id(i + 2)
                    .sessionId("tcp-test")
                    .timestamp(now.plusMillis((i + 1) * 200))
                    .sourceIp("10.0.0.1")
                    .sourcePort(4000)
                    .destIp("10.0.0.2")
                    .destPort(80)
                    .protocol(Protocol.TCP)
                    .tcpSequenceNumber(1000L)
                    .tcpFlagsSummary("ACK")
                    .wireLength(154)
                    .capturedLength(154)
                    .rawBytes(payload)
                    .payloadOffset(0)
                    .payloadLength(payload.length)
                    .summary("TCP dup retransmit")
                    .build();
            alerts = tcpRetransmissionDetector.analyze(dup);
        }

        assertThat(alerts).isNotEmpty();
        Alert alert = alerts.get(0);
        assertThat(alert.getDetectorId()).isEqualTo(TcpRetransmissionDetector.ID);
        assertThat(alert.getTitle()).isEqualTo("Elevated TCP Retransmission Rate");
    }

    @Test
    void testExcessiveFanOutDetector() {
        Instant now = Instant.now();
        List<Alert> alerts = List.of();

        // Single source contacts 15 distinct destination IPs
        for (int i = 1; i <= 15; i++) {
            PacketRecord pkt = PacketRecord.builder()
                    .id(i)
                    .sessionId("fanout-test")
                    .timestamp(now.plusMillis(i * 100))
                    .sourceIp("192.168.1.15")
                    .sourcePort(50000 + i)
                    .destIp("10.0.0." + i)
                    .destPort(443)
                    .protocol(Protocol.TCP)
                    .tcpFlagsSummary("SYN")
                    .syn(true)
                    .wireLength(74)
                    .capturedLength(74)
                    .summary("SYN to distinct host")
                    .build();
            alerts = excessiveFanOutDetector.analyze(pkt);
        }

        assertThat(alerts).isNotEmpty();
        Alert alert = alerts.get(0);
        assertThat(alert.getDetectorId()).isEqualTo(ExcessiveFanOutDetector.ID);
        assertThat(alert.getTitle()).isEqualTo("Excessive Host Network Fan-Out");
        assertThat(alert.getSafeDescription()).contains("192.168.1.15");
    }

    @Test
    void testTrafficVolumeSpikeDetector() {
        Instant t0 = Instant.ofEpochMilli(1_700_000_000_000L); // fixed epoch baseline

        // Warmup: 3 buckets (15 seconds) each having 20,000 bytes
        for (int b = 0; b < 3; b++) {
            PacketRecord pkt = PacketRecord.builder()
                    .id(b + 1)
                    .sessionId("spike-test")
                    .timestamp(t0.plusSeconds(b * 5))
                    .sourceIp("10.0.0.1")
                    .destIp("10.0.0.2")
                    .protocol(Protocol.TCP)
                    .wireLength(20_000)
                    .capturedLength(20_000)
                    .summary("Warmup traffic")
                    .build();
            trafficVolumeSpikeDetector.analyze(pkt);
        }

        // 4th bucket: volume surges to 1,200,000 bytes (1.2 MB > 3x average and > 500 KB)
        PacketRecord spikePkt = PacketRecord.builder()
                .id(10)
                .sessionId("spike-test")
                .timestamp(t0.plusSeconds(16))
                .sourceIp("10.0.0.1")
                .destIp("10.0.0.2")
                .protocol(Protocol.TCP)
                .wireLength(1_200_000)
                .capturedLength(1_200_000)
                .summary("Spike traffic")
                .build();

        List<Alert> alerts = trafficVolumeSpikeDetector.analyze(spikePkt);
        assertThat(alerts).isNotEmpty();
        Alert alert = alerts.get(0);
        assertThat(alert.getDetectorId()).isEqualTo(TrafficVolumeSpikeDetector.ID);
        assertThat(alert.getTitle()).isEqualTo("Defensive Traffic Volume Spike Detected");
    }
}
