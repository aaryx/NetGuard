package com.netguard.privacy;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class CredentialRedactorTest {

    @Test
    void testBasicAuthRedaction() {
        String input = "GET / HTTP/1.1\r\nAuthorization: Basic YWRtaW46U2VjcmV0MTIzIQ==\r\nHost: example.com";
        String redacted = CredentialRedactor.redactText(input);

        assertThat(redacted).doesNotContain("YWRtaW46U2VjcmV0MTIzIQ==");
        assertThat(redacted).contains("Authorization: Basic " + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testFormPasswordRedaction() {
        String input = "username=testuser&password=SuperSecretPassword123&action=login";
        String redacted = CredentialRedactor.redactText(input);

        assertThat(redacted).doesNotContain("SuperSecretPassword123");
        assertThat(redacted).contains("password=" + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testJsonCredentialRedaction() {
        String input = "{\"username\": \"alice\", \"password\": \"ConfidentialToken777\", \"role\": \"admin\"}";
        String redacted = CredentialRedactor.redactText(input);

        assertThat(redacted).doesNotContain("ConfidentialToken777");
        assertThat(redacted).contains("\"password\": \"" + CredentialRedactor.MASK_PLACEHOLDER + "\"");
    }

    @Test
    void testFtpAndPop3PassRedaction() {
        String ftp = "USER bob\r\nPASS MySecretFtpKey\r\n";
        String redacted = CredentialRedactor.redactText(ftp);

        assertThat(redacted).doesNotContain("MySecretFtpKey");
        assertThat(redacted).contains("PASS " + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testPayloadByteSanitization() {
        byte[] raw = "password=UnencryptedSecret456&remember=1".getBytes(StandardCharsets.ISO_8859_1);
        byte[] sanitized = CredentialRedactor.sanitizePayload(raw);

        String text = new String(sanitized, StandardCharsets.ISO_8859_1);
        assertThat(text).doesNotContain("UnencryptedSecret456");
        assertThat(text).contains(CredentialRedactor.MASK_PLACEHOLDER);
    }
}
