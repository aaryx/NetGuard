package com.netguard.filter;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Lexical analyzer for the NetGuard display filter language.
 * Emits typed tokens and tracks 1-based character position for all tokens.
 */
public final class FilterTokenizer {

    private final String input;
    private final int length;
    private int index;

    public FilterTokenizer(String input) {
        this.input = (input != null) ? input : "";
        this.length = this.input.length();
        this.index = 0;
    }

    public static List<Token> tokenize(String input) {
        return new FilterTokenizer(input).tokenizeAll();
    }

    public List<Token> tokenizeAll() {
        List<Token> tokens = new ArrayList<>();
        while (index < length) {
            skipWhitespace();
            if (index >= length) break;

            int startPos = index + 1; // 1-based
            char c = input.charAt(index);

            // Parentheses
            if (c == '(') {
                tokens.add(new Token(TokenType.LPAREN, "(", startPos));
                index++;
            } else if (c == ')') {
                tokens.add(new Token(TokenType.RPAREN, ")", startPos));
                index++;
            }
            // Operators: ==, !=, <=, >=, <, >
            else if (c == '=' && peek() == '=') {
                tokens.add(new Token(TokenType.EQ, "==", startPos));
                index += 2;
            } else if (c == '!' && peek() == '=') {
                tokens.add(new Token(TokenType.NE, "!=", startPos));
                index += 2;
            } else if (c == '<' && peek() == '=') {
                tokens.add(new Token(TokenType.LE, "<=", startPos));
                index += 2;
            } else if (c == '>' && peek() == '=') {
                tokens.add(new Token(TokenType.GE, ">=", startPos));
                index += 2;
            } else if (c == '<') {
                tokens.add(new Token(TokenType.LT, "<", startPos));
                index++;
            } else if (c == '>') {
                tokens.add(new Token(TokenType.GT, ">", startPos));
                index++;
            } else if (c == '!') {
                tokens.add(new Token(TokenType.NOT, "not", startPos));
                index++;
            } else if (c == '&' && peek() == '&') {
                tokens.add(new Token(TokenType.AND, "and", startPos));
                index += 2;
            } else if (c == '|' && peek() == '|') {
                tokens.add(new Token(TokenType.OR, "or", startPos));
                index += 2;
            }
            // Quoted String Literals: "..." or '...'
            else if (c == '"' || c == '\'') {
                tokens.add(readQuotedString(c, startPos));
            }
            // Words, numbers, IPs, and identifiers
            else if (isWordStartChar(c)) {
                tokens.add(readWordOrNumber(startPos));
            } else {
                throw new FilterParseException("Unexpected character '" + c + "'", startPos);
            }
        }
        tokens.add(new Token(TokenType.EOF, "", length + 1));
        return tokens;
    }

    private char peek() {
        if (index + 1 < length) {
            return input.charAt(index + 1);
        }
        return '\0';
    }

    private void skipWhitespace() {
        while (index < length && Character.isWhitespace(input.charAt(index))) {
            index++;
        }
    }

    private boolean isWordStartChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '.' || c == ':' || c == '-';
    }

    private boolean isWordPartChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '.' || c == ':' || c == '-' || c == '/' || c == '%';
    }

    private Token readQuotedString(char quote, int startPos) {
        index++; // skip opening quote
        StringBuilder sb = new StringBuilder();
        boolean escaped = false;

        while (index < length) {
            char c = input.charAt(index);
            if (escaped) {
                if (c == 'n') sb.append('\n');
                else if (c == 'r') sb.append('\r');
                else if (c == 't') sb.append('\t');
                else sb.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == quote) {
                index++; // skip closing quote
                return new Token(TokenType.STRING_LITERAL, sb.toString(), startPos);
            } else {
                sb.append(c);
            }
            index++;
        }
        throw new FilterParseException("Unterminated string literal starting at position " + startPos, startPos);
    }

    private Token readWordOrNumber(int startPos) {
        int start = index;
        while (index < length && isWordPartChar(input.charAt(index))) {
            index++;
        }
        String text = input.substring(start, index);
        String lower = text.toLowerCase(Locale.ROOT);

        // Logical keyword check
        switch (lower) {
            case "and":
                return new Token(TokenType.AND, "and", startPos);
            case "or":
                return new Token(TokenType.OR, "or", startPos);
            case "not":
                return new Token(TokenType.NOT, "not", startPos);
            case "contains":
                return new Token(TokenType.CONTAINS, "contains", startPos);
            case "true":
            case "false":
                return new Token(TokenType.BOOLEAN_LITERAL, lower, startPos);
        }

        // Check if it's a registered field
        if (FieldDefinition.isField(lower)) {
            return new Token(TokenType.FIELD, lower, startPos);
        }

        // Check if pure number
        if (isPureNumber(text)) {
            return new Token(TokenType.NUMBER_LITERAL, text, startPos);
        }

        // Otherwise generic identifier (e.g. protocol name, IP address, unquoted string)
        return new Token(TokenType.IDENTIFIER, text, startPos);
    }

    private boolean isPureNumber(String s) {
        if (s == null || s.isEmpty()) return false;
        int i = 0;
        if (s.charAt(0) == '-' && s.length() > 1) i = 1;
        for (; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
    }
}
