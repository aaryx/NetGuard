package com.netguard.capture;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PcapFileServiceTest {

    @Test
    void testReadPacketsFromSamplePcap() throws IOException {
        File sampleFile = new File("src/test/resources/sample.pcap");
        assertThat(sampleFile).exists();

        List<RawPacket> packets = PcapFileService.readAll(sampleFile, 100);
        assertThat(packets).isNotEmpty();
        assertThat(packets.size()).isGreaterThanOrEqualTo(20);

        RawPacket first = packets.get(0);
        assertThat(first.getCapturedLength()).isGreaterThan(0);
        assertThat(first.getWireLength()).isGreaterThan(0);
        assertThat(first.getLinkType()).isEqualTo(1); // Ethernet
        assertThat(first.getTimestamp()).isNotNull();
    }

    @Test
    void testWriteAndReadBackPcap(@TempDir Path tempDir) throws IOException {
        File testFile = tempDir.resolve("roundtrip.pcap").toFile();

        byte[] dummyPkt = new byte[] {
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                0x66, 0x77, (byte) 0x88, (byte) 0x99, (byte) 0xaa, (byte) 0xbb,
                0x08, 0x00, // IPv4
                0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00,
                0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02
        };

        RawPacket pkt = new RawPacket(Instant.parse("2026-11-05T12:00:00Z"), dummyPkt, dummyPkt.length, 1);
        PcapFileService.writePcap(testFile, List.of(pkt), 1);

        assertThat(testFile).exists();
        assertThat(testFile.length()).isGreaterThan(24); // Global header + packet

        List<RawPacket> readBack = PcapFileService.readAll(testFile, 10);
        assertThat(readBack).hasSize(1);
        assertThat(readBack.get(0).getCapturedLength()).isEqualTo(dummyPkt.length);
        assertThat(readBack.get(0).getData()).isEqualTo(dummyPkt);
    }
}
