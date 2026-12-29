package com.github.ike2117.wireguard.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class Tai64nTest {
    @Test
    void strictlyMonotonicGeneration() {
        byte[] prev = Tai64n.now();
        assertEquals(Tai64n.LENGTH, prev.length);
        for (int i = 0; i < 1000; i++) {
            byte[] next = Tai64n.now();
            assertTrue(Tai64n.isAfter(next, prev), "Timestamp must strictly increase at iteration " + i);
            assertFalse(Tai64n.isAfter(prev, next));
            assertEquals(0, Tai64n.compare(next, next));
            prev = next;
        }
    }

    @Test
    void encodesEpochOffsetCorrectly() {
        byte[] ts = Tai64n.encode(0L, 123456789);
        assertEquals("400000000000000a075bcd15", CryptoUtils.bytesToHex(ts));
    }
}
