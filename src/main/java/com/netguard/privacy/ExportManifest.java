package com.netguard.privacy;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Manifest metadata document generated alongside privacy-safe PCAP exports,
 * recording cryptographic hashes, transformation logs, and skipped packet counts.
 */
public final class ExportManifest {
    private final String exportId;
    private final String sessionId;
    private final String profileName;
    private final Instant generatedAt;
    private final int originalPacketCount;
    private final int exportedPacketCount;
    private final int skippedPacketCount;
    private final long originalBytes;
    private final long exportedBytes;
    private final String sha256Checksum;
    private final List<String> transformations;
    private final List<String> skipReasons;

    public ExportManifest(String exportId, String sessionId, String profileName,
                          Instant generatedAt, int originalPacketCount, int exportedPacketCount,
                          long originalBytes, long exportedBytes, String sha256Checksum,
                          List<String> transformations) {
        this(exportId, sessionId, profileName, generatedAt, originalPacketCount, exportedPacketCount,
                Math.max(0, originalPacketCount - exportedPacketCount), originalBytes, exportedBytes,
                sha256Checksum, transformations, Collections.emptyList());
    }

    public ExportManifest(String exportId, String sessionId, String profileName,
                          Instant generatedAt, int originalPacketCount, int exportedPacketCount,
                          int skippedPacketCount, long originalBytes, long exportedBytes,
                          String sha256Checksum, List<String> transformations,
                          List<String> skipReasons) {
        this.exportId = exportId != null ? exportId : "";
        this.sessionId = sessionId != null ? sessionId : "";
        this.profileName = profileName != null ? profileName : "";
        this.generatedAt = generatedAt != null ? generatedAt : Instant.now();
        this.originalPacketCount = originalPacketCount;
        this.exportedPacketCount = exportedPacketCount;
        this.skippedPacketCount = skippedPacketCount;
        this.originalBytes = originalBytes;
        this.exportedBytes = exportedBytes;
        this.sha256Checksum = sha256Checksum != null ? sha256Checksum : "";
        this.transformations = transformations != null ? List.copyOf(transformations) : Collections.emptyList();
        this.skipReasons = skipReasons != null ? List.copyOf(skipReasons) : Collections.emptyList();
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"exportId\": \"").append(exportId).append("\",\n");
        sb.append("  \"sessionId\": \"").append(sessionId).append("\",\n");
        sb.append("  \"profile\": \"").append(profileName).append("\",\n");
        sb.append("  \"generatedAt\": \"").append(generatedAt.toString()).append("\",\n");
        sb.append("  \"originalPacketCount\": ").append(originalPacketCount).append(",\n");
        sb.append("  \"exportedPacketCount\": ").append(exportedPacketCount).append(",\n");
        sb.append("  \"skippedPacketCount\": ").append(skippedPacketCount).append(",\n");
        sb.append("  \"originalBytes\": ").append(originalBytes).append(",\n");
        sb.append("  \"exportedBytes\": ").append(exportedBytes).append(",\n");
        sb.append("  \"sha256Checksum\": \"").append(sha256Checksum).append("\",\n");

        sb.append("  \"transformations\": [\n");
        for (int i = 0; i < transformations.size(); i++) {
            sb.append("    \"").append(transformations.get(i).replace("\"", "\\\"")).append("\"");
            if (i < transformations.size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("  ],\n");

        sb.append("  \"skipReasons\": [\n");
        for (int i = 0; i < skipReasons.size(); i++) {
            sb.append("    \"").append(skipReasons.get(i).replace("\"", "\\\"")).append("\"");
            if (i < skipReasons.size() - 1) sb.append(",");
            sb.append("\n");
        }
        sb.append("  ]\n");

        sb.append("}\n");
        return sb.toString();
    }

    public void writeToFile(File file) throws IOException {
        Files.writeString(file.toPath(), toJson());
    }

    public static String computeFileSha256(File file) {
        if (file == null || !file.exists()) return "N/A";
        try (InputStream in = Files.newInputStream(file.toPath())) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[8192];
            int read;
            while ((read = in.read(buf)) != -1) {
                md.update(buf, 0, read);
            }
            byte[] hash = md.digest();
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            return "ERROR";
        }
    }

    public String getExportId() { return exportId; }
    public String getSessionId() { return sessionId; }
    public String getProfileName() { return profileName; }
    public Instant getGeneratedAt() { return generatedAt; }
    public int getOriginalPacketCount() { return originalPacketCount; }
    public int getExportedPacketCount() { return exportedPacketCount; }
    public int getSkippedPacketCount() { return skippedPacketCount; }
    public long getOriginalBytes() { return originalBytes; }
    public long getExportedBytes() { return exportedBytes; }
    public String getSha256Checksum() { return sha256Checksum; }
    public List<String> getTransformations() { return transformations; }
    public List<String> getSkipReasons() { return skipReasons; }
}
