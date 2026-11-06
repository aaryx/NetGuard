package com.netguard.privacy;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Centralized privacy engine for detecting and redacting cleartext credentials,
 * authentication tokens, and sensitive secrets.
 *
 * Enforces defensive data privacy:
 * - Redacts Authorization: Basic headers.
 * - Redacts HTTP urlencoded form fields (password, pass, pwd, secret, token, api_key).
 * - Redacts JSON credential fields ("password": "...", etc.).
 * - Redacts FTP / POP3 / IMAP / SMTP commands (PASS, LOGIN, AUTH).
 * - Replaces sensitive payload segments with safe placeholders.
 */
public final class CredentialRedactor {

    public static final String MASK_PLACEHOLDER = "[REDACTED_SECRET]";

    // Regex patterns for HTTP Basic Auth
    private static final Pattern BASIC_AUTH_PATTERN = Pattern.compile(
            "(?i)(Authorization|Proxy-Authorization):\\s*Basic\\s+([A-Za-z0-9+/=]+)");

    // Form field patterns: password=secret& or pass=secret
    private static final Pattern FORM_PASSWORD_PATTERN = Pattern.compile(
            "(?i)(^|&|\\?|\\r|\\n|\\s)(password|passwd|pass|pwd|word|token|api_key|secret)=([^&\\s\r\n]+)");

    // JSON password fields: "password": "..."
    private static final Pattern JSON_PASSWORD_PATTERN = Pattern.compile(
            "(?i)([\"'])(password|passwd|pass|pwd|secret|token)([\"']\\s*:\\s*[\"'])([^\"']+)([\"'])");

    // FTP / POP3 PASS command: PASS secret
    private static final Pattern FTP_POP3_PASS_PATTERN = Pattern.compile(
            "(?i)(^|\\r|\\n)(PASS)\\s+([^\r\n]+)");

    // IMAP LOGIN command: a01 LOGIN user secret
    private static final Pattern IMAP_LOGIN_PATTERN = Pattern.compile(
            "(?i)(^|\\r|\\n)([A-Za-z0-9]+\\s+LOGIN\\s+\\S+\\s+)(\"[^\"]+\"|\\S+)");

    // SMTP AUTH PLAIN: AUTH PLAIN <base64>
    private static final Pattern SMTP_AUTH_PLAIN_PATTERN = Pattern.compile(
            "(?i)(^|\\r|\\n)(AUTH\\s+PLAIN)\\s+([A-Za-z0-9+/=]+)");

    private CredentialRedactor() {}

    /**
     * Redacts credentials from text content (HTTP headers, ASCII dumps, logs, reports).
     */
    public static String redactText(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }

        String result = text;

        // 1. HTTP Basic Auth
        Matcher mBasic = BASIC_AUTH_PATTERN.matcher(result);
        if (mBasic.find()) {
            result = mBasic.replaceAll("$1: Basic " + MASK_PLACEHOLDER);
        }

        // 2. HTTP Form fields
        Matcher mForm = FORM_PASSWORD_PATTERN.matcher(result);
        if (mForm.find()) {
            result = mForm.replaceAll("$1$2=" + MASK_PLACEHOLDER);
        }

        // 3. JSON fields
        Matcher mJson = JSON_PASSWORD_PATTERN.matcher(result);
        if (mJson.find()) {
            result = mJson.replaceAll("$1$2$3" + MASK_PLACEHOLDER + "$5");
        }

        // 4. FTP / POP3 PASS
        Matcher mFtp = FTP_POP3_PASS_PATTERN.matcher(result);
        if (mFtp.find()) {
            result = mFtp.replaceAll("$1$2 " + MASK_PLACEHOLDER);
        }

        // 5. IMAP LOGIN
        Matcher mImap = IMAP_LOGIN_PATTERN.matcher(result);
        if (mImap.find()) {
            result = mImap.replaceAll("$1$2" + MASK_PLACEHOLDER);
        }

        // 6. SMTP AUTH PLAIN
        Matcher mSmtp = SMTP_AUTH_PLAIN_PATTERN.matcher(result);
        if (mSmtp.find()) {
            result = mSmtp.replaceAll("$1$2 " + MASK_PLACEHOLDER);
        }

        return result;
    }

    /**
     * Sanitizes raw application payload bytes by replacing cleartext credentials with mask bytes.
     */
    public static byte[] sanitizePayload(byte[] payload) {
        if (payload == null || payload.length == 0) {
            return new byte[0];
        }

        String text = new String(payload, StandardCharsets.ISO_8859_1);
        String redacted = redactText(text);

        if (!text.equals(redacted)) {
            return redacted.getBytes(StandardCharsets.ISO_8859_1);
        }

        return payload.clone();
    }

    /**
     * Quick check if a text string contains known cleartext credential patterns.
     */
    public static boolean containsCredential(String text) {
        if (text == null || text.isEmpty()) return false;
        return BASIC_AUTH_PATTERN.matcher(text).find()
                || FORM_PASSWORD_PATTERN.matcher(text).find()
                || JSON_PASSWORD_PATTERN.matcher(text).find()
                || FTP_POP3_PASS_PATTERN.matcher(text).find()
                || IMAP_LOGIN_PATTERN.matcher(text).find()
                || SMTP_AUTH_PLAIN_PATTERN.matcher(text).find();
    }
}
