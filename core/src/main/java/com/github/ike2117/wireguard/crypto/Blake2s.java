package com.github.ike2117.wireguard.crypto;

import java.util.Arrays;

/**
 * Pure-Java implementation of BLAKE2s (RFC 7693), supporting unkeyed and keyed digests
 * from 1 to 32 bytes.
 */
public final class Blake2s {
    public static final int BLOCK_SIZE = 64;
    public static final int MAX_KEY_SIZE = 32;
    public static final int MAX_DIGEST_SIZE = 32;

    private static final int[] IV = {
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    };

    private static final byte[][] SIGMA = {
        { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
        { 14, 10, 4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
        { 11, 8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
        { 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
        { 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
        { 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
        { 12, 5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
        { 13, 11, 7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
        { 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
        { 10, 2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
    };

    private final int digestLength;
    private final int[] h = new int[8];
    private final byte[] buffer = new byte[BLOCK_SIZE];
    private final int[] m = new int[16];
    private final int[] v = new int[16];
    private int bufferPos;
    private long bytesCompressed;
    private boolean finished;

    public Blake2s(int digestLength) {
        this(digestLength, null);
    }

    public Blake2s(int digestLength, byte[] key) {
        if (digestLength < 1 || digestLength > MAX_DIGEST_SIZE) {
            throw new IllegalArgumentException("digestLength must be between 1 and 32, got: " + digestLength);
        }
        int keyLen = (key == null) ? 0 : key.length;
        if (keyLen > MAX_KEY_SIZE) {
            throw new IllegalArgumentException("key length must be <= 32, got: " + keyLen);
        }
        this.digestLength = digestLength;
        System.arraycopy(IV, 0, h, 0, 8);
        h[0] ^= 0x01010000 ^ (keyLen << 8) ^ digestLength;

        if (keyLen > 0) {
            System.arraycopy(key, 0, buffer, 0, keyLen);
            bufferPos = BLOCK_SIZE;
        }
    }

    public void update(byte[] input) {
        if (input != null && input.length > 0) {
            update(input, 0, input.length);
        }
    }

    public void update(byte[] input, int offset, int length) {
        if (finished) {
            throw new IllegalStateException("Blake2s instance already finalized");
        }
        if (length == 0) {
            return;
        }
        int off = offset;
        int remaining = length;
        while (remaining > 0) {
            if (bufferPos == BLOCK_SIZE) {
                bytesCompressed += BLOCK_SIZE;
                compress(bytesCompressed, false);
                bufferPos = 0;
            }
            int take = Math.min(BLOCK_SIZE - bufferPos, remaining);
            System.arraycopy(input, off, buffer, bufferPos, take);
            bufferPos += take;
            off += take;
            remaining -= take;
        }
    }

    public void update(byte b) {
        if (finished) {
            throw new IllegalStateException("Blake2s instance already finalized");
        }
        if (bufferPos == BLOCK_SIZE) {
            bytesCompressed += BLOCK_SIZE;
            compress(bytesCompressed, false);
            bufferPos = 0;
        }
        buffer[bufferPos++] = b;
    }

    public byte[] doFinal() {
        if (finished) {
            throw new IllegalStateException("Blake2s instance already finalized");
        }
        finished = true;
        bytesCompressed += bufferPos;
        if (bufferPos < BLOCK_SIZE) {
            Arrays.fill(buffer, bufferPos, BLOCK_SIZE, (byte) 0);
        }
        compress(bytesCompressed, true);

        byte[] out = new byte[digestLength];
        for (int i = 0; i < digestLength; i++) {
            out[i] = (byte) (h[i >>> 2] >>> ((i & 3) << 3));
        }

        // Zeroize internal state
        Arrays.fill(buffer, (byte) 0);
        Arrays.fill(h, 0);
        Arrays.fill(m, 0);
        Arrays.fill(v, 0);
        return out;
    }

    private void compress(long totalBytes, boolean isLast) {
        for (int i = 0; i < 16; i++) {
            m[i] = CryptoUtils.getIntLE(buffer, i << 2);
        }
        System.arraycopy(h, 0, v, 0, 8);
        System.arraycopy(IV, 0, v, 8, 8);

        v[12] ^= (int) totalBytes;
        v[13] ^= (int) (totalBytes >>> 32);
        if (isLast) {
            v[14] ^= 0xFFFFFFFF;
        }

        for (int r = 0; r < 10; r++) {
            byte[] s = SIGMA[r];
            g(0, 4,  8, 12, m[s[0]],  m[s[1]]);
            g(1, 5,  9, 13, m[s[2]],  m[s[3]]);
            g(2, 6, 10, 14, m[s[4]],  m[s[5]]);
            g(3, 7, 11, 15, m[s[6]],  m[s[7]]);
            g(0, 5, 10, 15, m[s[8]],  m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7,  8, 13, m[s[12]], m[s[13]]);
            g(3, 4,  9, 14, m[s[14]], m[s[15]]);
        }

        for (int i = 0; i < 8; i++) {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    private void g(int a, int b, int c, int d, int x, int y) {
        v[a] = v[a] + v[b] + x;
        v[d] = Integer.rotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = Integer.rotateRight(v[b] ^ v[c], 12);
        v[a] = v[a] + v[b] + y;
        v[d] = Integer.rotateRight(v[d] ^ v[a], 8);
        v[c] = v[c] + v[d];
        v[b] = Integer.rotateRight(v[b] ^ v[c], 7);
    }

    /**
     * WireGuard {@code Hash(input)} = unkeyed BLAKE2s-256 (32 bytes).
     */
    public static byte[] hash(byte[]... inputs) {
        Blake2s blake2s = new Blake2s(32);
        for (byte[] input : inputs) {
            blake2s.update(input);
        }
        return blake2s.doFinal();
    }

    /**
     * WireGuard {@code Mac(key, input)} = keyed BLAKE2s-128 (16 bytes).
     */
    public static byte[] mac(byte[] key, byte[]... inputs) {
        Blake2s blake2s = new Blake2s(16, key);
        for (byte[] input : inputs) {
            blake2s.update(input);
        }
        return blake2s.doFinal();
    }

    /**
     * Keyed BLAKE2s with configurable digest length (1..32).
     */
    public static byte[] keyedHash(int digestLength, byte[] key, byte[]... inputs) {
        Blake2s blake2s = new Blake2s(digestLength, key);
        for (byte[] input : inputs) {
            blake2s.update(input);
        }
        return blake2s.doFinal();
    }
}
