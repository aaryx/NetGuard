package com.netguard.filter;

import com.netguard.model.PacketRecord;
import java.util.Objects;

/**
 * Composite logical filter expressions: AND, OR, NOT, and ALL_PASS.
 */
public final class LogicalExpressions {

    private LogicalExpressions() {}

    public static final FilterExpression ALL_PASS = packet -> true;
    public static final FilterExpression NONE_PASS = packet -> false;

    public static final class AndExpression implements FilterExpression {
        private final FilterExpression left;
        private final FilterExpression right;

        public AndExpression(FilterExpression left, FilterExpression right) {
            this.left = Objects.requireNonNull(left, "left operand cannot be null");
            this.right = Objects.requireNonNull(right, "right operand cannot be null");
        }

        @Override
        public boolean evaluate(PacketRecord packet) {
            return left.evaluate(packet) && right.evaluate(packet);
        }

        @Override
        public String toString() {
            return "(" + left + " and " + right + ")";
        }
    }

    public static final class OrExpression implements FilterExpression {
        private final FilterExpression left;
        private final FilterExpression right;

        public OrExpression(FilterExpression left, FilterExpression right) {
            this.left = Objects.requireNonNull(left, "left operand cannot be null");
            this.right = Objects.requireNonNull(right, "right operand cannot be null");
        }

        @Override
        public boolean evaluate(PacketRecord packet) {
            return left.evaluate(packet) || right.evaluate(packet);
        }

        @Override
        public String toString() {
            return "(" + left + " or " + right + ")";
        }
    }

    public static final class NotExpression implements FilterExpression {
        private final FilterExpression expr;

        public NotExpression(FilterExpression expr) {
            this.expr = Objects.requireNonNull(expr, "expression cannot be null");
        }

        @Override
        public boolean evaluate(PacketRecord packet) {
            return !expr.evaluate(packet);
        }

        @Override
        public String toString() {
            return "(not " + expr + ")";
        }
    }
}
