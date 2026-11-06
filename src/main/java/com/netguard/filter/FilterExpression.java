package com.netguard.filter;

import com.netguard.model.PacketRecord;
import java.util.function.Predicate;

/**
 * Functional interface for evaluated display filter expressions.
 */
@FunctionalInterface
public interface FilterExpression extends Predicate<PacketRecord> {

    /**
     * Evaluates whether a packet record matches this filter expression.
     */
    boolean evaluate(PacketRecord packet);

    @Override
    default boolean test(PacketRecord packet) {
        return evaluate(packet);
    }
}
