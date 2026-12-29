package com.github.ike2117.wireguard.crypto;

import java.time.Instant;
import java.util.Arrays;

/**
 * Monotonic 12-byte TAI64N timestamp generator and unsigned comparator per WireGuard §5.4.2.
 *
 * <p>Layout: 8-byte big-endian TAI64 seconds ({@code unixSeconds + 2^62 + 10}) followed by
 * 4-byte big-endian nanoseconds.
 */
public final class Tai64n {
    public static final int LENGTH = 12;
    public static final long TAI64_EPOCH_OFFSET = 0x400000000000000AL;

    private static final Object LOCK = new Object();
    private static long lastTaiSeconds = Long.MIN_VALUE;
    private static int lastNanos = -1;

    private Tai64n() {}

    /**
     * Generates a strictly monotonically increasing 12-byte TAI64N timestamp for the current wall-clock time.
     */
    public static byte[] now() {
        Instant instant = Instant.now();
        long taiSeconds = instant.getEpochSecond() + TAI64_EPOCH_OFFSET;
        int nanos = instant.getNano();

        synchronized (LOCK) {
            if (taiSeconds < lastTaiSeconds
                || (taiSeconds == lastTaiSeconds && nanos <= lastNanos)) {
                taiSeconds = lastTaiSeconds;
                nanos = lastNanos + 1;
                if (nanos >= 1_000_000_000) {
                    taiSeconds++;
                    nanos = 0;
                }
            }
            lastTaiSeconds = taiSeconds;
            lastNanos = nanos;
        }
        return encodeTai(taiSeconds, nanos);
    }

    /**
     * Encodes a Unix timestamp ({@code unixSeconds}, {@code nanos}) as 12-byte TAI64N.
     */
    public static byte[] encode(long unixSeconds, int nanos) {
        if (nanos < 0 || nanos >= 1_000_000_000) {
            throw new IllegalArgumentException("nanos out of range [0, 999999999]: " + nanos);
        }
        return encodeTai(unixSeconds + TAI64_EPOCH_OFFSET, nanos);
    }

    private static byte[] encodeTai(long taiSeconds, int nanos) {
        byte[] out = new byte[LENGTH];
        CryptoUtils.putLongBE(out, 0, taiSeconds);
        CryptoUtils.putIntBE(out, 8, nanos);
        return out;
    }

    /**
     * Unsigned lexicographical comparison of two 12-byte TAI64N timestamps.
     */
    public static int compare(byte[] a, byte[] b) {
        if (a == null || a.length != LENGTH || b == null || b.length != LENGTH) {
            throw new IllegalArgumentException("TAI64N timestamps must be exactly " + LENGTH + " bytes");
        }
        return Arrays.compareUnsigned(a, b);
    }

    /**
     * Returns {@code true} iff {@code candidate} is strictly greater than {@code previous}.
     */
    public static boolean isAfter(byte[] candidate, byte[] previous) {
        if (previous == null) {
            return candidate != null && candidate.length == LENGTH;
        }
        return compare(candidate, previous) > 0;
    }
}
