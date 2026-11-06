package com.netguard.parser;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Dissector for TLS ClientHello and ServerHello handshake records.
 *
 * Implements bounded dissection supporting TLS 1.0 through TLS 1.3:
 * 1. Distinguishes client-advertised versions from server-negotiated versions.
 * 2. Identifies TLS 1.3 ServerHello negotiation where the supported_versions extension (0x002b)
 *    specifies 0x0304 despite legacy_version being set to 0x0303 (RFC 8446).
 * 3. Enforces extension bounds, including RFC 6066 SNI hostname length caps (max 255 octets).
 * 4. Detects and handles split or truncated handshake records across TCP segments without crashing.
 */
public final class TlsHelloParser {

    public enum HandshakeType {
        CLIENT_HELLO(1),
        SERVER_HELLO(2),
        UNKNOWN(-1);

        private final int code;
        HandshakeType(int code) { this.code = code; }
        public int getCode() { return code; }
        public static HandshakeType fromCode(int code) {
            for (HandshakeType t : values()) {
                if (t.code == code) return t;
            }
            return UNKNOWN;
        }
    }

    public static final class TlsHelloInfo {
        private final HandshakeType handshakeType;
        private final int recordVersion;
        private final int legacyVersion;
        private final Integer negotiatedVersion; // Populated only for ServerHello
        private final List<Integer> supportedVersions; // Advertised by client in ClientHello (0x002b)
        private final String sniHostname;
        private final boolean splitOrTruncated;
        private final List<String> alpnProtocols;
        private final String selectedAlpn;
        private final List<String> cipherSuites;
        private final String selectedCipherSuite;

        public TlsHelloInfo(HandshakeType handshakeType, int recordVersion, int legacyVersion,
                            Integer negotiatedVersion, List<Integer> supportedVersions,
                            String sniHostname, boolean splitOrTruncated) {
            this(handshakeType, recordVersion, legacyVersion, negotiatedVersion, supportedVersions,
                    sniHostname, splitOrTruncated, Collections.emptyList(), null, Collections.emptyList(), null);
        }

        public TlsHelloInfo(HandshakeType handshakeType, int recordVersion, int legacyVersion,
                            Integer negotiatedVersion, List<Integer> supportedVersions,
                            String sniHostname, boolean splitOrTruncated,
                            List<String> alpnProtocols, String selectedAlpn,
                            List<String> cipherSuites, String selectedCipherSuite) {
            this.handshakeType = handshakeType;
            this.recordVersion = recordVersion;
            this.legacyVersion = legacyVersion;
            this.negotiatedVersion = negotiatedVersion;
            this.supportedVersions = supportedVersions != null ? List.copyOf(supportedVersions) : Collections.emptyList();
            this.sniHostname = sniHostname;
            this.splitOrTruncated = splitOrTruncated;
            this.alpnProtocols = alpnProtocols != null ? List.copyOf(alpnProtocols) : Collections.emptyList();
            this.selectedAlpn = selectedAlpn;
            this.cipherSuites = cipherSuites != null ? List.copyOf(cipherSuites) : Collections.emptyList();
            this.selectedCipherSuite = selectedCipherSuite;
        }

        public HandshakeType getHandshakeType() {
            return handshakeType;
        }

        public int getRecordVersion() {
            return recordVersion;
        }

        public int getLegacyVersion() {
            return legacyVersion;
        }

        /**
         * Returns the version selected by the server in ServerHello, or null if this is a ClientHello.
         */
        public Integer getNegotiatedVersion() {
            return negotiatedVersion;
        }

        /**
         * Returns the versions advertised by the client in ClientHello extension 0x002b.
         */
        public List<Integer> getSupportedVersions() {
            return supportedVersions;
        }

        public String getSniHostname() {
            return sniHostname;
        }

        public boolean isSplitOrTruncated() {
            return splitOrTruncated;
        }

        public List<String> getAlpnProtocols() {
            return alpnProtocols;
        }

        public String getSelectedAlpn() {
            return selectedAlpn;
        }

        public List<String> getCipherSuites() {
            return cipherSuites;
        }

        public String getSelectedCipherSuite() {
            return selectedCipherSuite;
        }

        /**
         * Resolves a human-readable version label based on negotiated version (for ServerHello)
         * or highest advertised version (for ClientHello).
         */
        public String getEffectiveVersionName() {
            if (handshakeType == HandshakeType.SERVER_HELLO && negotiatedVersion != null) {
                return formatTlsVersion(negotiatedVersion);
            }
            if (handshakeType == HandshakeType.CLIENT_HELLO && !supportedVersions.isEmpty()) {
                int highest = supportedVersions.stream().max(Integer::compareTo).orElse(legacyVersion);
                return formatTlsVersion(highest);
            }
            return formatTlsVersion(legacyVersion);
        }

        public boolean isClientHello() {
            return handshakeType == HandshakeType.CLIENT_HELLO;
        }

        public boolean isServerHello() {
            return handshakeType == HandshakeType.SERVER_HELLO;
        }
    }

    private TlsHelloParser() {}

    /**
     * Attempts to parse a TLS ClientHello or ServerHello handshake record from TCP payload.
     * Returns null if the payload is not a valid TLS handshake record.
     */
    public static TlsHelloInfo parse(byte[] payload) {
        if (payload == null || payload.length < 9) {
            return null;
        }

        ByteBuffer buf = ByteBuffer.wrap(payload);

        // Record Layer:
        // Byte 0: ContentType (0x16 = Handshake)
        int contentType = Byte.toUnsignedInt(buf.get());
        if (contentType != 0x16) {
            return null;
        }

        // Bytes 1-2: Record Version (e.g. 0x0301 or 0x0303)
        int recordVersion = Short.toUnsignedInt(buf.getShort());

        // Bytes 3-4: Record Length
        int recordLength = Short.toUnsignedInt(buf.getShort());
        if (recordLength <= 0 || buf.remaining() < 4) {
            return null;
        }

        // Handshake Layer:
        // Byte 5: Handshake Type (1 = ClientHello, 2 = ServerHello)
        int handshakeTypeCode = Byte.toUnsignedInt(buf.get());
        HandshakeType handshakeType = HandshakeType.fromCode(handshakeTypeCode);
        if (handshakeType == HandshakeType.UNKNOWN) {
            return null;
        }

        // Bytes 6-8: Handshake Length (24-bit uint)
        int hsLen1 = Byte.toUnsignedInt(buf.get());
        int hsLen2 = Short.toUnsignedInt(buf.getShort());
        int handshakeLength = (hsLen1 << 16) | hsLen2;

        boolean isSplit = (buf.remaining() < handshakeLength);

        // Minimum bytes needed for client/server hello: legacy version (2) + random (32) + session id len (1) = 35
        if (buf.remaining() < 35) {
            return null;
        }

        // Client/Server Hello Body:
        // Version: 2 bytes
        int legacyVersion = Short.toUnsignedInt(buf.getShort());

        // Random: 32 bytes
        buf.position(buf.position() + 32);

        // Session ID:
        int sessionIdLen = Byte.toUnsignedInt(buf.get());
        if (buf.remaining() < sessionIdLen) {
            return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, null, Collections.emptyList(), null, true);
        }
        buf.position(buf.position() + sessionIdLen);

        String sni = null;
        List<Integer> supportedVersions = new ArrayList<>();
        Integer serverSelectedVersion = null;
        List<String> cipherSuites = new ArrayList<>();
        List<String> alpnProtocols = new ArrayList<>();
        String selectedAlpn = null;
        String selectedCipherSuite = null;

        if (handshakeType == HandshakeType.CLIENT_HELLO) {
            // Cipher Suites: 2-byte length + list
            if (buf.remaining() < 2) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, null, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            int cipherSuitesLen = Short.toUnsignedInt(buf.getShort());
            if (buf.remaining() < cipherSuitesLen) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, null, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            int csLimit = buf.position() + cipherSuitesLen;
            while (buf.position() + 2 <= csLimit) {
                int csCode = Short.toUnsignedInt(buf.getShort());
                cipherSuites.add(getCipherSuiteName(csCode));
            }
            buf.position(csLimit);

            // Compression Methods: 1-byte length + list
            if (buf.remaining() < 1) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, null, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            int compMethodsLen = Byte.toUnsignedInt(buf.get());
            if (buf.remaining() < compMethodsLen) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, null, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            buf.position(buf.position() + compMethodsLen);

            // Extensions:
            if (buf.remaining() >= 2) {
                int extensionsLen = Short.toUnsignedInt(buf.getShort());
                int extLimit = Math.min(buf.position() + extensionsLen, buf.limit());
                if (buf.position() + extensionsLen > buf.limit()) {
                    isSplit = true;
                }

                while (buf.position() + 4 <= extLimit) {
                    int extType = Short.toUnsignedInt(buf.getShort());
                    int extDataLen = Short.toUnsignedInt(buf.getShort());
                    if (buf.position() + extDataLen > extLimit) {
                        isSplit = true;
                        break; // Truncated extension
                    }

                    int nextExtPos = buf.position() + extDataLen;

                    if (extType == 0x0000) { // server_name (SNI)
                        sni = parseSniExtension(buf, extDataLen);
                    } else if (extType == 0x002b) { // supported_versions (RFC 8446)
                        supportedVersions = parseClientSupportedVersions(buf, extDataLen);
                    } else if (extType == 0x0010) { // ALPN (RFC 7301)
                        alpnProtocols = parseAlpnExtension(buf, extDataLen);
                    }

                    buf.position(nextExtPos);
                }
            }
        } else if (handshakeType == HandshakeType.SERVER_HELLO) {
            // Cipher Suite: 2 bytes
            if (buf.remaining() < 2) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, legacyVersion, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            int scsCode = Short.toUnsignedInt(buf.getShort());
            selectedCipherSuite = getCipherSuiteName(scsCode);

            // Compression Method: 1 byte
            if (buf.remaining() < 1) {
                return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion, legacyVersion, supportedVersions, null, true, alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
            }
            buf.get();

            // Extensions:
            if (buf.remaining() >= 2) {
                int extensionsLen = Short.toUnsignedInt(buf.getShort());
                int extLimit = Math.min(buf.position() + extensionsLen, buf.limit());
                if (buf.position() + extensionsLen > buf.limit()) {
                    isSplit = true;
                }

                while (buf.position() + 4 <= extLimit) {
                    int extType = Short.toUnsignedInt(buf.getShort());
                    int extDataLen = Short.toUnsignedInt(buf.getShort());
                    if (buf.position() + extDataLen > extLimit) {
                        isSplit = true;
                        break;
                    }

                    int nextExtPos = buf.position() + extDataLen;

                    if (extType == 0x002b) { // supported_versions in ServerHello contains 2-byte selected version
                        if (extDataLen >= 2) {
                            serverSelectedVersion = Short.toUnsignedInt(buf.getShort());
                        }
                    } else if (extType == 0x0010) { // ALPN
                        List<String> sAlpn = parseAlpnExtension(buf, extDataLen);
                        if (!sAlpn.isEmpty()) {
                            selectedAlpn = sAlpn.get(0);
                        }
                    }

                    buf.position(nextExtPos);
                }
            }

            if (serverSelectedVersion == null) {
                serverSelectedVersion = legacyVersion;
            }
        }

        return new TlsHelloInfo(handshakeType, recordVersion, legacyVersion,
                serverSelectedVersion, supportedVersions, sni, isSplit,
                alpnProtocols, selectedAlpn, cipherSuites, selectedCipherSuite);
    }

    private static String parseSniExtension(ByteBuffer buf, int extLen) {
        if (extLen < 5) return null;
        int listLen = Short.toUnsignedInt(buf.getShort());
        if (listLen < 3 || buf.remaining() < listLen) return null;

        int nameType = Byte.toUnsignedInt(buf.get());
        int nameLen = Short.toUnsignedInt(buf.getShort());
        // RFC 6066 bounds: SNI hostname length must be between 1 and 255 octets, and fit within extension
        if (nameType == 0 && nameLen > 0 && nameLen <= 255 && (nameLen <= listLen - 3) && (nameLen <= extLen - 5) && buf.remaining() >= nameLen) {
            byte[] nameBytes = new byte[nameLen];
            buf.get(nameBytes);
            return new String(nameBytes, StandardCharsets.US_ASCII);
        }
        return null;
    }

    private static List<Integer> parseClientSupportedVersions(ByteBuffer buf, int extLen) {
        List<Integer> list = new ArrayList<>();
        if (extLen < 2) return list;
        int versionsLen = Byte.toUnsignedInt(buf.get());
        int count = versionsLen / 2;
        for (int i = 0; i < count && buf.remaining() >= 2; i++) {
            list.add(Short.toUnsignedInt(buf.getShort()));
        }
        return list;
    }

    private static List<String> parseAlpnExtension(ByteBuffer buf, int extLen) {
        List<String> list = new ArrayList<>();
        if (extLen < 2) return list;
        int listLen = Short.toUnsignedInt(buf.getShort());
        int limit = Math.min(buf.position() + listLen, buf.limit());
        while (buf.position() < limit && buf.remaining() >= 1) {
            int strLen = Byte.toUnsignedInt(buf.get());
            if (strLen > 0 && buf.remaining() >= strLen) {
                byte[] strBytes = new byte[strLen];
                buf.get(strBytes);
                list.add(new String(strBytes, StandardCharsets.US_ASCII));
            } else {
                break;
            }
        }
        return list;
    }

    public static String getCipherSuiteName(int code) {
        return switch (code) {
            case 0x1301 -> "TLS_AES_128_GCM_SHA256";
            case 0x1302 -> "TLS_AES_256_GCM_SHA384";
            case 0x1303 -> "TLS_CHACHA20_POLY1305_SHA256";
            case 0x1304 -> "TLS_AES_128_CCM_SHA256";
            case 0x1305 -> "TLS_AES_128_CCM_8_SHA256";
            case 0xC02B -> "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
            case 0xC02C -> "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
            case 0xC02F -> "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
            case 0xC030 -> "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
            case 0xCCA8 -> "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
            case 0xCCA9 -> "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
            case 0x002F -> "TLS_RSA_WITH_AES_128_CBC_SHA";
            case 0x0035 -> "TLS_RSA_WITH_AES_256_CBC_SHA";
            case 0x009C -> "TLS_RSA_WITH_AES_128_GCM_SHA256";
            case 0x009D -> "TLS_RSA_WITH_AES_256_GCM_SHA384";
            case 0x000A -> "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
            default -> String.format("0x%04X", code);
        };
    }

    public static String formatTlsVersion(int version) {
        return switch (version) {
            case 0x0300 -> "SSL 3.0";
            case 0x0301 -> "TLS 1.0";
            case 0x0302 -> "TLS 1.1";
            case 0x0303 -> "TLS 1.2";
            case 0x0304 -> "TLS 1.3";
            default -> String.format("0x%04X (Unknown)", version);
        };
    }
}
