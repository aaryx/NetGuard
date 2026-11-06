package com.netguard.filter;

import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.net.InetAddress;
import java.util.List;
import java.util.Locale;

/**
 * Recursive descent parser for the NetGuard display filter grammar.
 * Implements operator precedence: (parentheses) > not > and > or.
 */
public final class FilterParser {

    private final List<Token> tokens;
    private int current;

    public FilterParser(List<Token> tokens) {
        this.tokens = tokens;
        this.current = 0;
    }

    public static FilterExpression parse(String expression) {
        if (expression == null || expression.isBlank()) {
            return LogicalExpressions.ALL_PASS;
        }
        List<Token> tokens = FilterTokenizer.tokenize(expression);
        return new FilterParser(tokens).parseExpression();
    }

    public FilterExpression parseExpression() {
        if (isAtEnd() || peek().getType() == TokenType.EOF) {
            return LogicalExpressions.ALL_PASS;
        }

        FilterExpression expr = parseOr();

        if (!isAtEnd() && peek().getType() != TokenType.EOF) {
            Token unexpected = peek();
            throw new FilterParseException("Unexpected token '" + unexpected.getText() + "'", unexpected.getPosition());
        }

        return expr;
    }

    // OrExpr := AndExpr ( 'or' AndExpr )*
    private FilterExpression parseOr() {
        FilterExpression expr = parseAnd();

        while (match(TokenType.OR)) {
            Token orToken = previous();
            if (isAtEnd() || peek().getType() == TokenType.EOF || peek().getType() == TokenType.RPAREN) {
                throw new FilterParseException("Expected expression after 'or'", orToken.getPosition());
            }
            FilterExpression right = parseAnd();
            expr = new LogicalExpressions.OrExpression(expr, right);
        }

        return expr;
    }

    // AndExpr := NotExpr ( 'and' NotExpr )*
    private FilterExpression parseAnd() {
        FilterExpression expr = parseNot();

        while (match(TokenType.AND)) {
            Token andToken = previous();
            if (isAtEnd() || peek().getType() == TokenType.EOF || peek().getType() == TokenType.RPAREN) {
                throw new FilterParseException("Expected expression after 'and'", andToken.getPosition());
            }
            FilterExpression right = parseNot();
            expr = new LogicalExpressions.AndExpression(expr, right);
        }

        return expr;
    }

    // NotExpr := 'not' NotExpr | Primary
    private FilterExpression parseNot() {
        if (match(TokenType.NOT)) {
            Token notToken = previous();
            if (isAtEnd() || peek().getType() == TokenType.EOF || peek().getType() == TokenType.RPAREN) {
                throw new FilterParseException("Expected expression after 'not'", notToken.getPosition());
            }
            FilterExpression inner = parseNot();
            return new LogicalExpressions.NotExpression(inner);
        }

        return parsePrimary();
    }

    // Primary := '(' Expression ')' | Comparison
    private FilterExpression parsePrimary() {
        if (match(TokenType.LPAREN)) {
            Token lparen = previous();
            FilterExpression inner = parseOr();
            if (!match(TokenType.RPAREN)) {
                int pos = isAtEnd() ? lparen.getPosition() : peek().getPosition();
                throw new FilterParseException("Missing closing parenthesis ')' matching '(' at character " + lparen.getPosition(), pos);
            }
            return inner;
        }

        return parseComparison();
    }

    // Comparison := Field Operator Literal
    private FilterExpression parseComparison() {
        if (isAtEnd() || peek().getType() == TokenType.EOF) {
            throw new FilterParseException("Unexpected end of filter expression", isAtEnd() ? current : peek().getPosition());
        }

        Token fieldToken = peek();
        if (fieldToken.getType() != TokenType.FIELD) {
            throw new FilterParseException("Expected field name (e.g. ip.src, tcp.port, protocol) but found '" + fieldToken.getText() + "'", fieldToken.getPosition());
        }
        advance();

        FieldDefinition fieldDef = FieldDefinition.get(fieldToken.getText());
        if (fieldDef == null) {
            throw new FilterParseException("Unknown field name '" + fieldToken.getText() + "'", fieldToken.getPosition());
        }

        // Parse Operator
        if (isAtEnd() || peek().getType() == TokenType.EOF) {
            throw new FilterParseException("Expected comparison operator after field '" + fieldDef.getName() + "'", fieldToken.getPosition());
        }

        Token opToken = peek();
        if (!isComparisonOperator(opToken.getType())) {
            throw new FilterParseException("Expected comparison operator (==, !=, <, <=, >, >=, contains) but found '" + opToken.getText() + "'", opToken.getPosition());
        }
        advance();

        if (!fieldDef.isOperatorAllowed(opToken.getType())) {
            throw new FilterParseException("Field '" + fieldDef.getName() + "' does not support operator '" + opToken.getText() + "'", opToken.getPosition());
        }

        // Parse Literal
        if (isAtEnd() || peek().getType() == TokenType.EOF) {
            throw new FilterParseException("Expected value after operator '" + opToken.getText() + "'", opToken.getPosition());
        }

        Token literalToken = peek();
        advance();

        Object typedLiteral = validateAndConvertLiteral(fieldDef, literalToken);

        return new ComparisonExpression(fieldDef, opToken.getType(), typedLiteral, fieldToken.getPosition());
    }

    private boolean isComparisonOperator(TokenType type) {
        return type == TokenType.EQ || type == TokenType.NE ||
                type == TokenType.LT || type == TokenType.LE ||
                type == TokenType.GT || type == TokenType.GE ||
                type == TokenType.CONTAINS;
    }

    private Object validateAndConvertLiteral(FieldDefinition field, Token token) {
        String raw = token.getText();
        int pos = token.getPosition();

        switch (field.getType()) {
            case IP_ADDRESS:
                validateIpAddress(raw, pos);
                return raw;

            case PORT:
                try {
                    int port = Integer.parseInt(raw);
                    if (port < 0 || port > 65535) {
                        throw new FilterParseException("Port must be between 0 and 65535, got " + port, pos);
                    }
                    return port;
                } catch (NumberFormatException nfe) {
                    throw new FilterParseException("Invalid port number '" + raw + "'", pos);
                }

            case NUMBER:
                try {
                    long val = Long.parseLong(raw);
                    if (val < 0) {
                        throw new FilterParseException("Numeric value cannot be negative: " + val, pos);
                    }
                    return val;
                } catch (NumberFormatException nfe) {
                    throw new FilterParseException("Invalid number format '" + raw + "'", pos);
                }

            case BOOLEAN:
                if (token.getType() == TokenType.BOOLEAN_LITERAL || raw.equalsIgnoreCase("true") || raw.equalsIgnoreCase("false")) {
                    return Boolean.parseBoolean(raw);
                }
                if ("1".equals(raw)) {
                    return true;
                }
                if ("0".equals(raw)) {
                    return false;
                }
                throw new FilterParseException("Expected boolean (true, false, 1, or 0) for field '" + field.getName() + "', got '" + raw + "'", pos);

            case PROTOCOL:
                String upper = raw.toUpperCase(Locale.ROOT);
                boolean validProto = false;
                for (Protocol p : Protocol.values()) {
                    if (p.name().equalsIgnoreCase(upper) || p.getDisplayName().equalsIgnoreCase(upper)) {
                        validProto = true;
                        break;
                    }
                }
                if (!validProto) {
                    throw new FilterParseException("Unknown protocol '" + raw + "'. Supported: DNS, HTTP, TLS, TCP, UDP, ARP, ICMP, FTP, SSH", pos);
                }
                return upper;

            case SEVERITY:
                try {
                    return Severity.valueOf(raw.toUpperCase(Locale.ROOT));
                } catch (IllegalArgumentException iae) {
                    throw new FilterParseException("Unknown alert severity '" + raw + "'. Supported: INFO, LOW, MEDIUM, HIGH, CRITICAL", pos);
                }

            case STRING:
                return raw;

            default:
                return raw;
        }
    }

    private void validateIpAddress(String ipStr, int pos) {
        // Fast checks: IPv4 dotted decimal or IPv6 hex colons
        if (ipStr.contains(".") || ipStr.contains(":")) {
            try {
                InetAddress.getByName(ipStr);
                return;
            } catch (Exception ignored) {}
        }
        // Allow partial prefix or subnet notation if operator is contains or valid prefix
        if (ipStr.matches("^[0-9a-fA-F.:/]+$")) {
            return;
        }
        throw new FilterParseException("Invalid IPv4 or IPv6 address format '" + ipStr + "'", pos);
    }

    private boolean match(TokenType... types) {
        for (TokenType type : types) {
            if (check(type)) {
                advance();
                return true;
            }
        }
        return false;
    }

    private boolean check(TokenType type) {
        if (isAtEnd()) return false;
        return peek().getType() == type;
    }

    private Token advance() {
        if (!isAtEnd()) current++;
        return previous();
    }

    private boolean isAtEnd() {
        return current >= tokens.size() || tokens.get(current).getType() == TokenType.EOF;
    }

    private Token peek() {
        return tokens.get(current);
    }

    private Token previous() {
        return tokens.get(current - 1);
    }
}
