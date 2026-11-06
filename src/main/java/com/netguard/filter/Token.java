package com.netguard.filter;

import java.util.Objects;

/**
 * Represents a lexical token with its type, textual representation, and 1-based character position.
 */
public final class Token {
    private final TokenType type;
    private final String text;
    private final int position;

    public Token(TokenType type, String text, int position) {
        this.type = Objects.requireNonNull(type, "type cannot be null");
        this.text = text != null ? text : "";
        this.position = position;
    }

    public TokenType getType() {
        return type;
    }

    public String getText() {
        return text;
    }

    public int getPosition() {
        return position;
    }

    @Override
    public String toString() {
        return type + "('" + text + "' at " + position + ")";
    }
}
