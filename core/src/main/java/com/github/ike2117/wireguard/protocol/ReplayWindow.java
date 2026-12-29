package com.github.ike2117.wireguard.protocol;

import java.util.Arrays;

/**
 * RFC 6479 sliding anti-replay window for WireGuard 64-bit unsigned packet counters.
 *
 * <p>Callers MUST call {@link #isAcceptable(long)} before AEAD decryption and only call
 * {@link #accept(long)} AFTER AEAD authentication succeeds, preventing unauthenticated
 * packets from advancing and poisoning the replay window.
 */
public final class ReplayWindow {
    private static final int BLOCK_SHIFT = 6;
    private static final int BIT_MASK = 63;
    private static final int RING_BLOCKS = 64; // power of 2
    private static final int RING_MASK = RING_BLOCKS - 1;

    /**
     * Exact sliding window width in packets ({@code (64 - 1) * 64 = 4032}, exceeding WireGuard's 2048 minimum).
     */
    public static final int WINDOW_SIZE = (RING_BLOCKS - 1) * Long.SIZE;

    private final long[] bitmap = new long[RING_BLOCKS];
    private long lastCounter;
    private boolean hasAccepted;

    public synchronized boolean isAcceptable(long counter) {
        if (Long.compareUnsigned(counter, WireGuardConstants.REJECT_AFTER_MESSAGES) >= 0) {
            return false;
        }
        if (!hasAccepted) {
            return true;
        }
        if (Long.compareUnsigned(counter, lastCounter) > 0) {
            return true;
        }
        long diff = lastCounter - counter;
        if (Long.compareUnsigned(diff, WINDOW_SIZE) >= 0) {
            return false;
        }
        int blockIdx = (int) ((counter >>> BLOCK_SHIFT) & RING_MASK);
        long bit = 1L << (counter & BIT_MASK);
        return (bitmap[blockIdx] & bit) == 0;
    }

    public synchronized boolean accept(long counter) {
        if (!isAcceptable(counter)) {
            return false;
        }
        if (!hasAccepted) {
            hasAccepted = true;
            lastCounter = counter;
            int blockIdx = (int) ((counter >>> BLOCK_SHIFT) & RING_MASK);
            bitmap[blockIdx] = 1L << (counter & BIT_MASK);
            return true;
        }

        if (Long.compareUnsigned(counter, lastCounter) > 0) {
            long currentBlock = lastCounter >>> BLOCK_SHIFT;
            long nextBlock = counter >>> BLOCK_SHIFT;
            long blockDiff = nextBlock - currentBlock;
            if (Long.compareUnsigned(blockDiff, RING_BLOCKS) >= 0) {
                Arrays.fill(bitmap, 0L);
            } else {
                for (long i = 1; i <= blockDiff; i++) {
                    bitmap[(int) ((currentBlock + i) & RING_MASK)] = 0L;
                }
            }
            lastCounter = counter;
        }

        int blockIdx = (int) ((counter >>> BLOCK_SHIFT) & RING_MASK);
        bitmap[blockIdx] |= 1L << (counter & BIT_MASK);
        return true;
    }

    public synchronized long highestAccepted() {
        return lastCounter;
    }

    public synchronized boolean hasAcceptedAny() {
        return hasAccepted;
    }

    public synchronized void reset() {
        Arrays.fill(bitmap, 0L);
        lastCounter = 0L;
        hasAccepted = false;
    }
}
