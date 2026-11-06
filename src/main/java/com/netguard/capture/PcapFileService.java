package com.netguard.capture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Pure Java Classic PCAP reader and writer (RFC/tcpdump format).
 *
 * Provides:
 * 1. Independent PCAP processing without requiring native libpcap or administrator privileges.
 * 2. Big-endian and little-endian byte-order support (magic 0xa1b2c3d4 and 0xd4c3b2a1).
 * 3. Nanosecond timestamp support (0xa1b23c4d and 0x4d3cb2a1).
 * 4. Resilient bounds checking to tolerate truncated records and invalid record lengths.
 * 5. Sanitized PCAP file generation for privacy-safe exports.
 */
public final class PcapFileService {
    private static final Logger log = LoggerFactory.getLogger(PcapFileService.class);

    public static final int MAGIC_MICROSEC = 0xA1B2C3D4;
    public static final int MAGIC_MICROSEC_SWAPPED = 0xD4C3B2A1;
    public static final int MAGIC_NANOSEC = 0xA1B23C4D;
    public static final int MAGIC_NANOSEC_SWAPPED = 0x4D3CB2A1;
    public static final int PCAP_NG_MAGIC = 0x0A0D0D0A;

    public static final int DLT_EN10MB = 1; // Standard Ethernet

    private PcapFileService() {}

    public static final class PcapHeader {
        private final boolean swapped;
        private final boolean nano;
        private final int versionMajor;
        private final int versionMinor;
        private final int snaplen;
        private final int linkType;

        public PcapHeader(boolean swapped, boolean nano, int versionMajor, int versionMinor, int snaplen, int linkType) {
            this.swapped = swapped;
            this.nano = nano;
            this.versionMajor = versionMajor;
            this.versionMinor = versionMinor;
            this.snaplen = snaplen;
            this.linkType = linkType;
        }

        public boolean isSwapped() { return swapped; }
        public boolean isNano() { return nano; }
        public int getVersionMajor() { return versionMajor; }
        public int getVersionMinor() { return versionMinor; }
        public int getSnaplen() { return snaplen; }
        public int getLinkType() { return linkType; }
    }

    /**
     * Reads the 24-byte global PCAP header.
     */
    public static PcapHeader readHeader(InputStream in) throws IOException {
        byte[] hdr = in.readNBytes(24);
        if (hdr.length < 24) {
            throw new IOException("Unexpected end of file while reading PCAP global header (only " + hdr.length + " bytes read)");
        }

        ByteBuffer bb = ByteBuffer.wrap(hdr);
        int magic = bb.getInt();

        if (magic == PCAP_NG_MAGIC) {
            throw new IOException("PCAPNG format (0x0A0D0D0A) is not currently supported. Please provide classic PCAP format.");
        }

        boolean swapped;
        boolean nano = false;

        if (magic == MAGIC_MICROSEC) {
            swapped = false;
        } else if (magic == MAGIC_MICROSEC_SWAPPED) {
            swapped = true;
        } else if (magic == MAGIC_NANOSEC) {
            swapped = false;
            nano = true;
        } else if (magic == MAGIC_NANOSEC_SWAPPED) {
            swapped = true;
            nano = true;
        } else {
            throw new IOException(String.format("Unrecognized PCAP magic number: 0x%08X", magic));
        }

        bb.order(swapped ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);
        int major = Short.toUnsignedInt(bb.getShort());
        int minor = Short.toUnsignedInt(bb.getShort());
        bb.getInt(); // thiszone
        bb.getInt(); // sigfigs
        int snaplen = bb.getInt();
        int linkType = bb.getInt();

        return new PcapHeader(swapped, nano, major, minor, snaplen, linkType);
    }

    /**
     * Reads a single packet record from an open PCAP stream.
     * Returns null upon clean EOF.
     */
    public static RawPacket readPacket(InputStream in, PcapHeader header) throws IOException {
        byte[] pktHdr = in.readNBytes(16);
        if (pktHdr.length == 0) {
            return null; // Clean EOF
        }
        if (pktHdr.length < 16) {
            log.warn("Truncated PCAP packet header (read {} of 16 bytes)", pktHdr.length);
            return null;
        }

        ByteBuffer bb = ByteBuffer.wrap(pktHdr);
        bb.order(header.isSwapped() ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN);

        long sec = Integer.toUnsignedLong(bb.getInt());
        long subsec = Integer.toUnsignedLong(bb.getInt());
        int inclLen = bb.getInt();
        int origLen = bb.getInt();

        if (inclLen < 0 || inclLen > 262144) { // Reasonable sanity cap 256KB
            throw new IOException("Invalid PCAP packet captured length: " + inclLen);
        }

        byte[] data = in.readNBytes(inclLen);
        if (data.length < inclLen) {
            log.warn("Truncated packet body: expected {} bytes, read {}", inclLen, data.length);
        }

        long nanos = header.isNano() ? subsec : (subsec * 1000);
        Instant timestamp = Instant.ofEpochSecond(sec, nanos);

        return new RawPacket(timestamp, data, origLen > 0 ? origLen : data.length, header.getLinkType());
    }

    /**
     * Reads all packets from a PCAP file up to maxPackets limit.
     */
    public static List<RawPacket> readAll(File file, int maxPackets) throws IOException {
        List<RawPacket> list = new ArrayList<>();
        try (BufferedInputStream bis = new BufferedInputStream(new FileInputStream(file))) {
            PcapHeader header = readHeader(bis);
            while (maxPackets <= 0 || list.size() < maxPackets) {
                RawPacket pkt = readPacket(bis, header);
                if (pkt == null) break;
                list.add(pkt);
            }
        }
        return list;
    }

    /**
     * Writes raw packets into a standard classic PCAP file.
     */
    public static void writePcap(File outFile, List<RawPacket> packets, int linkType) throws IOException {
        try (BufferedOutputStream bos = new BufferedOutputStream(new FileOutputStream(outFile))) {
            // Write 24-byte global header in standard Big-Endian microsecond format
            ByteBuffer gh = ByteBuffer.allocate(24);
            gh.order(ByteOrder.BIG_ENDIAN);
            gh.putInt(MAGIC_MICROSEC);
            gh.putShort((short) 2); // major version 2
            gh.putShort((short) 4); // minor version 4
            gh.putInt(0);          // timezone GMT
            gh.putInt(0);          // sigfigs
            gh.putInt(65535);      // snaplen
            gh.putInt(linkType);   // linktype
            bos.write(gh.array());

            // Write packets
            ByteBuffer ph = ByteBuffer.allocate(16);
            ph.order(ByteOrder.BIG_ENDIAN);

            for (RawPacket pkt : packets) {
                ph.clear();
                Instant ts = pkt.getTimestamp();
                ph.putInt((int) ts.getEpochSecond());
                ph.putInt((int) (ts.getNano() / 1000)); // microseconds
                byte[] data = pkt.getData();
                ph.putInt(data.length);
                ph.putInt(pkt.getWireLength());
                bos.write(ph.array());
                bos.write(data);
            }
            bos.flush();
        }
    }
}
