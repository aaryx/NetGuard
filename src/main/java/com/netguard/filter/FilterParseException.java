package com.netguard.filter;

/**
 * Thrown when a display filter expression cannot be tokenized or parsed.
 * Contains the 1-based character position for clear user-facing error indicators.
 */
public class FilterParseException extends RuntimeException {
    private final int position;

    public FilterParseException(String message, int position) {
        super(formatMessage(message, position));
        this.position = position;
    }

    public int getPosition() {
        return position;
    }

    private static String formatMessage(String message, int position) {
        if (position > 0) {
            return "Filter error at character " + position + ": " + message;
        }
        return "Filter error: " + message;
    }
}
