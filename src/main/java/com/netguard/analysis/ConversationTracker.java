package com.netguard.analysis;

import com.netguard.model.ConversationFlow;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;

import java.util.*;

/**
 * Tracks and aggregates bidirectional conversations (TCP, UDP, and other flows).
 * Employs a bounded LRU cache to prevent memory exhaustion under high throughput.
 */
public final class ConversationTracker {
    public static final int MAX_CONVERSATIONS = 10_000;

    private final Map<String, ConversationFlow> flows = new LinkedHashMap<String, ConversationFlow>(128, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, ConversationFlow> eldest) {
            return size() > MAX_CONVERSATIONS;
        }
    };

    public synchronized ConversationFlow processPacket(PacketRecord packet) {
        if (packet == null || packet.getSourceIp() == null || packet.getDestIp() == null) {
            return null;
        }

        int sPort = packet.getSourcePort() != null ? packet.getSourcePort() : 0;
        int dPort = packet.getDestPort() != null ? packet.getDestPort() : 0;
        Protocol proto = packet.getProtocol();

        // Determine transport protocol
        Protocol transport = Protocol.OTHER;
        if (packet.getTcpFlagsSummary() != null || proto == Protocol.TCP || proto == Protocol.HTTP || proto == Protocol.TLS || proto == Protocol.SSH || proto == Protocol.FTP || proto == Protocol.TELNET) {
            transport = Protocol.TCP;
        } else if (proto == Protocol.UDP || proto == Protocol.DNS) {
            transport = Protocol.UDP;
        } else if (proto == Protocol.ICMP) {
            transport = Protocol.ICMP;
        }

        String ep1 = packet.getSourceIp() + ":" + sPort;
        String ep2 = packet.getDestIp() + ":" + dPort;

        String key;
        String ipA, ipB;
        int portA, portB;
        boolean isAtoB;

        if (ep1.compareTo(ep2) <= 0) {
            key = transport.name() + ":" + ep1 + "<->" + ep2;
            ipA = packet.getSourceIp();
            portA = sPort;
            ipB = packet.getDestIp();
            portB = dPort;
            isAtoB = true;
        } else {
            key = transport.name() + ":" + ep2 + "<->" + ep1;
            ipA = packet.getDestIp();
            portA = dPort;
            ipB = packet.getSourceIp();
            portB = sPort;
            isAtoB = false;
        }

        ConversationFlow flow = flows.get(key);
        if (flow == null) {
            flow = new ConversationFlow(key, ipA, portA, ipB, portB, transport, proto, packet.getTimestamp());
            flows.put(key, flow);
        }

        flow.recordPacket(packet, isAtoB);
        return flow;
    }

    public synchronized List<ConversationFlow> getConversations() {
        return new ArrayList<>(flows.values());
    }

    public synchronized ConversationFlow getConversation(String key) {
        return flows.get(key);
    }

    public synchronized int size() {
        return flows.size();
    }

    public synchronized void clear() {
        flows.clear();
    }
}
