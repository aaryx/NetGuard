package com.netguard.parser;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Defensive parser for DNS messages (RFC 1035).
 *
 * Implements:
 * 1. Strict protocol validity bounds:
 *    - Label length <= 63 octets (RFC 1035 Section 2.3.4).
 *    - Total name length <= 255 octets.
 * 2. Strict compression pointer bounds:
 *    - Pointers must target valid offsets (>= 12 bytes DNS header and < current offset).
 *    - Prevents forward pointer exploitation and self-loops.
 *    - Maximum pointer hops bounded to 10.
 * 3. Query vs. response differentiation (QR bit).
 * 4. Question extraction bounded to 50 entries to prevent algorithmic complexity DoS.
 */
public final class DnsMessageParser {

    public static final class DnsQuestion {
        private final String name;
        private final int qtype;
        private final int qclass;
        private final List<String> labels;

        public DnsQuestion(String name, int qtype, int qclass, List<String> labels) {
            this.name = name;
            this.qtype = qtype;
            this.qclass = qclass;
            this.labels = labels != null ? List.copyOf(labels) : Collections.emptyList();
        }

        public String getName() {
            return name;
        }

        public int getQtype() {
            return qtype;
        }

        public int getQclass() {
            return qclass;
        }

        public List<String> getLabels() {
            return labels;
        }

        public String getQtypeName() {
            return typeToString(qtype);
        }
    }

    public static final class DnsMessageInfo {
        private final int transactionId;
        private final boolean response;
        private final int opcode;
        private final int rcode;
        private final List<DnsQuestion> questions;
        private final int answerCount;
        private final int authorityCount;
        private final int additionalCount;
        private final List<String> answers;

        public DnsMessageInfo(int transactionId, boolean response, int opcode, int rcode,
                              List<DnsQuestion> questions, int answerCount, int authorityCount, int additionalCount) {
            this(transactionId, response, opcode, rcode, questions, answerCount, authorityCount, additionalCount, Collections.emptyList());
        }

        public DnsMessageInfo(int transactionId, boolean response, int opcode, int rcode,
                              List<DnsQuestion> questions, int answerCount, int authorityCount, int additionalCount,
                              List<String> answers) {
            this.transactionId = transactionId;
            this.response = response;
            this.opcode = opcode;
            this.rcode = rcode;
            this.questions = questions != null ? List.copyOf(questions) : Collections.emptyList();
            this.answerCount = answerCount;
            this.authorityCount = authorityCount;
            this.additionalCount = additionalCount;
            this.answers = answers != null ? List.copyOf(answers) : Collections.emptyList();
        }

        public int getTransactionId() {
            return transactionId;
        }

        public boolean isResponse() {
            return response;
        }

        public boolean isQuery() {
            return !response;
        }

        public int getOpcode() {
            return opcode;
        }

        public int getRcode() {
            return rcode;
        }

        public String getRcodeName() {
            return switch (rcode) {
                case 0 -> "NOERROR";
                case 1 -> "FORMERR";
                case 2 -> "SERVFAIL";
                case 3 -> "NXDOMAIN";
                case 4 -> "NOTIMP";
                case 5 -> "REFUSED";
                default -> "RCODE" + rcode;
            };
        }

        public List<DnsQuestion> getQuestions() {
            return questions;
        }

        public int getAnswerCount() {
            return answerCount;
        }

        public List<String> getAnswers() {
            return answers;
        }

        public int getAuthorityCount() {
            return authorityCount;
        }

        public int getAdditionalCount() {
            return additionalCount;
        }
    }

    private static final int MAX_POINTER_HOPS = 10;
    private static final int RFC1035_MAX_LABEL_LEN = 63;
    private static final int RFC1035_MAX_NAME_LEN = 255;
    private static final int DNS_HEADER_LEN = 12;

    private DnsMessageParser() {}

    /**
     * Parses a DNS message payload (UDP payload or TCP payload after 2-byte length prefix).
     * Returns null if the payload is malformed or invalid under RFC 1035.
     */
    public static DnsMessageInfo parse(byte[] payload, boolean isTcp) {
        if (payload == null) return null;
        int offset = 0;
        int length = payload.length;

        if (isTcp) {
            if (length < 2) return null;
            int tcpLen = ((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF);
            offset = 2;
            length = Math.min(length - 2, tcpLen);
        }

        if (length < DNS_HEADER_LEN) {
            return null; // DNS header is 12 bytes
        }

        ByteBuffer buf = ByteBuffer.wrap(payload, offset, length);

        int txId = Short.toUnsignedInt(buf.getShort());
        int flags = Short.toUnsignedInt(buf.getShort());
        boolean isResponse = (flags & 0x8000) != 0;
        int opcode = (flags >> 11) & 0x0F;
        int rcode = flags & 0x0F;

        int qdCount = Short.toUnsignedInt(buf.getShort());
        int anCount = Short.toUnsignedInt(buf.getShort());
        int nsCount = Short.toUnsignedInt(buf.getShort());
        int arCount = Short.toUnsignedInt(buf.getShort());

        List<DnsQuestion> questions = new ArrayList<>();
        int maxQuestions = Math.min(qdCount, 50);
        for (int i = 0; i < maxQuestions && buf.hasRemaining(); i++) {
            List<String> labels = new ArrayList<>();
            String name = readDomainName(payload, offset, length, buf, labels);
            if (name == null || buf.remaining() < 4) {
                break;
            }
            int qtype = Short.toUnsignedInt(buf.getShort());
            int qclass = Short.toUnsignedInt(buf.getShort());
            questions.add(new DnsQuestion(name, qtype, qclass, labels));
        }

        List<String> answers = new ArrayList<>();
        if (isResponse && anCount > 0) {
            int maxAnswers = Math.min(anCount, 50);
            for (int i = 0; i < maxAnswers && buf.hasRemaining(); i++) {
                String aName = readDomainName(payload, offset, length, buf, new ArrayList<>());
                if (aName == null || buf.remaining() < 10) break;
                int aType = Short.toUnsignedInt(buf.getShort());
                int aClass = Short.toUnsignedInt(buf.getShort());
                long ttl = Integer.toUnsignedLong(buf.getInt());
                int rdLen = Short.toUnsignedInt(buf.getShort());
                if (buf.remaining() < rdLen) break;

                if (aType == 1 && rdLen == 4) { // A record (IPv4)
                    int b1 = Byte.toUnsignedInt(buf.get());
                    int b2 = Byte.toUnsignedInt(buf.get());
                    int b3 = Byte.toUnsignedInt(buf.get());
                    int b4 = Byte.toUnsignedInt(buf.get());
                    answers.add(b1 + "." + b2 + "." + b3 + "." + b4);
                } else if (aType == 28 && rdLen == 16) { // AAAA record (IPv6)
                    byte[] ipv6Bytes = new byte[16];
                    buf.get(ipv6Bytes);
                    try {
                        answers.add(java.net.InetAddress.getByAddress(ipv6Bytes).getHostAddress());
                    } catch (Exception e) {
                        answers.add("IPv6:" + rdLen + "B");
                    }
                } else if (aType == 5) { // CNAME
                    String cname = readDomainName(payload, offset, length, buf, new ArrayList<>());
                    if (cname != null) answers.add(cname);
                } else if (aType == 16) { // TXT record (RFC 1035 Section 3.3.14)
                    int bytesRead = 0;
                    StringBuilder txtContent = new StringBuilder();
                    while (bytesRead < rdLen && buf.hasRemaining()) {
                        int strLen = Byte.toUnsignedInt(buf.get());
                        bytesRead++;
                        if (strLen > buf.remaining() || bytesRead + strLen > rdLen) {
                            buf.position(buf.position() + (rdLen - bytesRead));
                            break;
                        }
                        byte[] strBytes = new byte[strLen];
                        buf.get(strBytes);
                        bytesRead += strLen;
                        if (txtContent.length() > 0) txtContent.append(" ");
                        txtContent.append(new String(strBytes, StandardCharsets.UTF_8));
                    }
                    answers.add("\"" + txtContent.toString() + "\"");
                } else {
                    buf.position(buf.position() + rdLen);
                }
            }
        }

        return new DnsMessageInfo(txId, isResponse, opcode, rcode, questions, anCount, nsCount, arCount, answers);
    }

    private static String readDomainName(byte[] raw, int baseOffset, int maxLen, ByteBuffer buf, List<String> labelsOut) {
        StringBuilder sb = new StringBuilder();
        int hops = 0;
        Set<Integer> visitedOffsets = new HashSet<>();
        boolean jumped = false;
        int returnPos = -1;

        int currentRelPos = buf.position() - baseOffset;

        while (true) {
            if (currentRelPos < 0 || currentRelPos >= maxLen) {
                return null;
            }

            int lenByte = raw[baseOffset + currentRelPos] & 0xFF;
            if (lenByte == 0) {
                currentRelPos++;
                if (!jumped) {
                    buf.position(baseOffset + currentRelPos);
                }
                break;
            }

            if ((lenByte & 0xC0) == 0xC0) {
                // Compression pointer (RFC 1035 Section 4.1.4)
                if (currentRelPos + 1 >= maxLen) return null;
                int secondByte = raw[baseOffset + currentRelPos + 1] & 0xFF;
                int pointerOffset = ((lenByte & 0x3F) << 8) | secondByte;

                // Protocol validity check:
                // Pointer MUST point backward into already-received data and cannot point into the DNS header (< 12)
                if (pointerOffset < DNS_HEADER_LEN || pointerOffset >= currentRelPos) {
                    return null; // Invalid pointer offset or forward/self pointer
                }

                if (!jumped) {
                    returnPos = currentRelPos + 2;
                    jumped = true;
                }

                hops++;
                if (hops > MAX_POINTER_HOPS || !visitedOffsets.add(pointerOffset)) {
                    return null; // Pointer loop detected or exceeded max hops
                }

                currentRelPos = pointerOffset;
            } else if ((lenByte & 0xC0) == 0) {
                // Standard label
                if (lenByte > RFC1035_MAX_LABEL_LEN) {
                    return null; // Violates RFC 1035 63-octet label validity limit
                }

                currentRelPos++;
                if (currentRelPos + lenByte > maxLen) {
                    return null;
                }
                String label = new String(raw, baseOffset + currentRelPos, lenByte, StandardCharsets.US_ASCII);
                labelsOut.add(label);

                if (sb.length() > 0) sb.append('.');
                sb.append(label);

                if (sb.length() > RFC1035_MAX_NAME_LEN) {
                    return null; // Violates RFC 1035 255-octet domain name validity limit
                }

                currentRelPos += lenByte;
                if (!jumped) {
                    buf.position(baseOffset + currentRelPos);
                }
            } else {
                // Reserved or invalid 2-bit prefix (0x40 or 0x80)
                return null;
            }
        }

        if (jumped && returnPos != -1 && returnPos <= maxLen) {
            buf.position(baseOffset + returnPos);
        }

        return sb.toString();
    }

    public static String typeToString(int qtype) {
        return switch (qtype) {
            case 1 -> "A";
            case 2 -> "NS";
            case 5 -> "CNAME";
            case 6 -> "SOA";
            case 12 -> "PTR";
            case 15 -> "MX";
            case 16 -> "TXT";
            case 28 -> "AAAA";
            case 33 -> "SRV";
            case 255 -> "ANY";
            default -> "TYPE" + qtype;
        };
    }
}
