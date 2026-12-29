package com.github.ike2117.wireguard.crypto;

import java.util.Arrays;

/**
 * Low-level binary encoding, constant-time comparison, and secure zeroization utilities.
 */
public final class CryptoUtils {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private CryptoUtils() {}

    /**
     * Constant-time byte array equality check.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    /**
     * Constant-time check for whether every byte in the array is zero.
     */
    public static boolean isAllZero(byte[] data) {
        if (data == null) {
            return true;
        }
        int acc = 0;
        for (byte b : data) {
            acc |= (b & 0xFF);
        }
        return acc == 0;
    }

    /**
     * Best-effort zeroization of sensitive byte arrays.
     */
    public static void zeroize(byte[]... arrays) {
        if (arrays == null) {
            return;
        }
        for (byte[] arr : arrays) {
            if (arr != null) {
                Arrays.fill(arr, (byte) 0);
            }
        }
    }

    public static int getIntLE(byte[] buf, int off) {
        return (buf[off] & 0xFF)
            | ((buf[off + 1] & 0xFF) << 8)
            | ((buf[off + 2] & 0xFF) << 16)
            | ((buf[off + 3] & 0xFF) << 24);
    }

    public static void putIntLE(byte[] buf, int off, int value) {
        buf[off] = (byte) value;
        buf[off + 1] = (byte) (value >>> 8);
        buf[off + 2] = (byte) (value >>> 16);
        buf[off + 3] = (byte) (value >>> 24);
    }

    public static long getLongLE(byte[] buf, int off) {
        return (buf[off] & 0xFFL)
            | ((buf[off + 1] & 0xFFL) << 8)
            | ((buf[off + 2] & 0xFFL) << 16)
            | ((buf[off + 3] & 0xFFL) << 24)
            | ((buf[off + 4] & 0xFFL) << 32)
            | ((buf[off + 5] & 0xFFL) << 40)
            | ((buf[off + 6] & 0xFFL) << 48)
            | ((buf[off + 7] & 0xFFL) << 56);
    }

    public static void putLongLE(byte[] buf, int off, long value) {
        buf[off] = (byte) value;
        buf[off + 1] = (byte) (value >>> 8);
        buf[off + 2] = (byte) (value >>> 16);
        buf[off + 3] = (byte) (value >>> 24);
        buf[off + 4] = (byte) (value >>> 32);
        buf[off + 5] = (byte) (value >>> 40);
        buf[off + 6] = (byte) (value >>> 48);
        buf[off + 7] = (byte) (value >>> 56);
    }

    public static void putIntBE(byte[] buf, int off, int value) {
        buf[off] = (byte) (value >>> 24);
        buf[off + 1] = (byte) (value >>> 16);
        buf[off + 2] = (byte) (value >>> 8);
        buf[off + 3] = (byte) value;
    }

    public static void putLongBE(byte[] buf, int off, long value) {
        buf[off] = (byte) (value >>> 56);
        buf[off + 1] = (byte) (value >>> 48);
        buf[off + 2] = (byte) (value >>> 40);
        buf[off + 3] = (byte) (value >>> 32);
        buf[off + 4] = (byte) (value >>> 24);
        buf[off + 5] = (byte) (value >>> 16);
        buf[off + 6] = (byte) (value >>> 8);
        buf[off + 7] = (byte) value;
    }

    public static byte[] hexToBytes(String hex) {
        String clean = hex.replaceAll("\\s+", "");
        if ((clean.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have even length");
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character at index " + (i * 2));
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static String bytesToHex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX[v >>> 4];
            chars[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(chars);
    }
}
