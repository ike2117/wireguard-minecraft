package com.github.ike2117.wireguard.crypto;

/**
 * HMAC-BLAKE2s (RFC 2104) and WireGuard HKDF constructions ({@code Kdf1}, {@code Kdf2}, {@code Kdf3}).
 */
public final class Hkdf {
    private static final byte[] ONE = { 0x01 };
    private static final byte[] TWO = { 0x02 };
    private static final byte[] THREE = { 0x03 };

    private Hkdf() {}

    /**
     * Computes HMAC-BLAKE2s-256 (RFC 2104) over the concatenation of {@code inputs}.
     */
    public static byte[] hmac(byte[] key, byte[]... inputs) {
        byte[] normalizedKey = new byte[Blake2s.BLOCK_SIZE];
        byte[] ipad = new byte[Blake2s.BLOCK_SIZE];
        byte[] opad = new byte[Blake2s.BLOCK_SIZE];
        byte[] innerHash = null;
        try {
            if (key.length > Blake2s.BLOCK_SIZE) {
                byte[] hashed = Blake2s.hash(key);
                System.arraycopy(hashed, 0, normalizedKey, 0, hashed.length);
                CryptoUtils.zeroize(hashed);
            } else {
                System.arraycopy(key, 0, normalizedKey, 0, key.length);
            }

            for (int i = 0; i < Blake2s.BLOCK_SIZE; i++) {
                ipad[i] = (byte) (normalizedKey[i] ^ 0x36);
                opad[i] = (byte) (normalizedKey[i] ^ 0x5C);
            }

            Blake2s inner = new Blake2s(32);
            inner.update(ipad);
            for (byte[] input : inputs) {
                inner.update(input);
            }
            innerHash = inner.doFinal();

            Blake2s outer = new Blake2s(32);
            outer.update(opad);
            outer.update(innerHash);
            return outer.doFinal();
        } finally {
            CryptoUtils.zeroize(normalizedKey, ipad, opad, innerHash);
        }
    }

    /**
     * WireGuard {@code Kdf1(key, input)} returning {@code tau1}.
     */
    public static byte[] kdf1(byte[] key, byte[] input) {
        byte[] prk = hmac(key, input);
        try {
            return hmac(prk, ONE);
        } finally {
            CryptoUtils.zeroize(prk);
        }
    }

    /**
     * WireGuard {@code Kdf2(key, input)} returning {@code [tau1, tau2]}.
     */
    public static byte[][] kdf2(byte[] key, byte[] input) {
        byte[] prk = hmac(key, input);
        try {
            byte[] t1 = hmac(prk, ONE);
            byte[] t2 = hmac(prk, t1, TWO);
            return new byte[][] { t1, t2 };
        } finally {
            CryptoUtils.zeroize(prk);
        }
    }

    /**
     * WireGuard {@code Kdf3(key, input)} returning {@code [tau1, tau2, tau3]}.
     */
    public static byte[][] kdf3(byte[] key, byte[] input) {
        byte[] prk = hmac(key, input);
        try {
            byte[] t1 = hmac(prk, ONE);
            byte[] t2 = hmac(prk, t1, TWO);
            byte[] t3 = hmac(prk, t2, THREE);
            return new byte[][] { t1, t2, t3 };
        } finally {
            CryptoUtils.zeroize(prk);
        }
    }
}
