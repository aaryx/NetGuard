package com.netguard.filter;

/**
 * Token types supported by NetGuard's display filter grammar.
 */
public enum TokenType {
    // Keywords / Literals
    FIELD,              // e.g. ip.src, tcp.port, protocol, frame.len
    IDENTIFIER,         // Bare string or unquoted protocol/name
    STRING_LITERAL,     // "hello", 'user@test'
    NUMBER_LITERAL,     // 443, 1500
    BOOLEAN_LITERAL,    // true, false

    // Comparison Operators
    EQ,                 // ==
    NE,                 // !=
    LT,                 // <
    LE,                 // <=
    GT,                 // >
    GE,                 // >=
    CONTAINS,           // contains

    // Logical Operators
    NOT,                // not / !
    AND,                // and / &&
    OR,                 // or / ||

    // Grouping
    LPAREN,             // (
    RPAREN,             // )

    EOF                 // End of expression
}
