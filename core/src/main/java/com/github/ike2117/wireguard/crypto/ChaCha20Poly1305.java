package com.github.ike2117.wireguard.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * ChaCha20-Poly1305 AEAD (RFC 8439) and XChaCha20-Poly1305 (HChaCha20 subkey derivation)
 * as used by WireGuard handshake, transport, and cookie reply messages.
 */
public final class ChaCha20Poly1305 {
    public static final int KEY_SIZE = 32;
    public static final int NONCE_SIZE = 12;
    public static final int XNONCE_SIZE = 24;
    public static final int TAG_SIZE = 16;

    private static final int[] SIGMA = {
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574
    };

    private ChaCha20Poly1305() {}

    /**
     * WireGuard {@code AEAD(key, counter, plaintext, aad)} with 12-byte nonce
     * {@code 0x00000000 || counter_le64}.
     */
    public static byte[] encrypt(byte[] key, long counter, byte[] plaintext, byte[] aad)
        throws GeneralSecurityException {
        return encryptWithNonce(key, buildWireGuardNonce(counter), plaintext, aad);
    }

    /**
     * WireGuard {@code AEAD_decrypt(key, counter, ciphertextWithTag, aad)}.
     */
    public static byte[] decrypt(byte[] key, long counter, byte[] ciphertextWithTag, byte[] aad)
        throws GeneralSecurityException {
        return decryptWithNonce(key, buildWireGuardNonce(counter), ciphertextWithTag, aad);
    }

    /**
     * Standard RFC 8439 ChaCha20-Poly1305 encryption with an explicit 12-byte nonce.
     */
    public static byte[] encryptWithNonce(byte[] key, byte[] nonce12, byte[] plaintext, byte[] aad)
        throws GeneralSecurityException {
        validateKeyAndNonce(key, nonce12, NONCE_SIZE);
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce12));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(plaintext == null ? new byte[0] : plaintext);
    }

    /**
     * Standard RFC 8439 ChaCha20-Poly1305 decryption with an explicit 12-byte nonce.
     */
    public static byte[] decryptWithNonce(byte[] key, byte[] nonce12, byte[] ciphertextWithTag, byte[] aad)
        throws GeneralSecurityException {
        validateKeyAndNonce(key, nonce12, NONCE_SIZE);
        if (ciphertextWithTag == null || ciphertextWithTag.length < TAG_SIZE) {
            throw new GeneralSecurityException("Ciphertext shorter than 16-byte Poly1305 tag");
        }
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce12));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(ciphertextWithTag);
    }

    /**
     * WireGuard {@code XAEAD(key, nonce24, plaintext, aad)} using XChaCha20-Poly1305.
     */
    public static byte[] xEncrypt(byte[] key, byte[] nonce24, byte[] plaintext, byte[] aad)
        throws GeneralSecurityException {
        validateKeyAndNonce(key, nonce24, XNONCE_SIZE);
        byte[] subkey = hChaCha20(key, nonce24);
        byte[] nonce12 = new byte[NONCE_SIZE];
        System.arraycopy(nonce24, 16, nonce12, 4, 8);
        try {
            return encryptWithNonce(subkey, nonce12, plaintext, aad);
        } finally {
            CryptoUtils.zeroize(subkey);
        }
    }

    /**
     * WireGuard {@code XAEAD_decrypt(key, nonce24, ciphertextWithTag, aad)} using XChaCha20-Poly1305.
     */
    public static byte[] xDecrypt(byte[] key, byte[] nonce24, byte[] ciphertextWithTag, byte[] aad)
        throws GeneralSecurityException {
        validateKeyAndNonce(key, nonce24, XNONCE_SIZE);
        byte[] subkey = hChaCha20(key, nonce24);
        byte[] nonce12 = new byte[NONCE_SIZE];
        System.arraycopy(nonce24, 16, nonce12, 4, 8);
        try {
            return decryptWithNonce(subkey, nonce12, ciphertextWithTag, aad);
        } finally {
            CryptoUtils.zeroize(subkey);
        }
    }

    /**
     * HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha §2.2).
     * Uses the first 16 bytes of {@code nonce16}.
     */
    public static byte[] hChaCha20(byte[] key, byte[] nonce16) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("HChaCha20 key must be 32 bytes");
        }
        if (nonce16 == null || nonce16.length < 16) {
            throw new IllegalArgumentException("HChaCha20 nonce must be at least 16 bytes");
        }
        int[] state = new int[16];
        state[0] = SIGMA[0];
        state[1] = SIGMA[1];
        state[2] = SIGMA[2];
        state[3] = SIGMA[3];
        for (int i = 0; i < 8; i++) {
            state[4 + i] = CryptoUtils.getIntLE(key, i * 4);
        }
        for (int i = 0; i < 4; i++) {
            state[12 + i] = CryptoUtils.getIntLE(nonce16, i * 4);
        }

        for (int r = 0; r < 10; r++) {
            quarterRound(state, 0, 4,  8, 12);
            quarterRound(state, 1, 5,  9, 13);
            quarterRound(state, 2, 6, 10, 14);
            quarterRound(state, 3, 7, 11, 15);
            quarterRound(state, 0, 5, 10, 15);
            quarterRound(state, 1, 6, 11, 12);
            quarterRound(state, 2, 7,  8, 13);
            quarterRound(state, 3, 4,  9, 14);
        }

        byte[] out = new byte[32];
        for (int i = 0; i < 4; i++) {
            CryptoUtils.putIntLE(out, i * 4, state[i]);
            CryptoUtils.putIntLE(out, 16 + i * 4, state[12 + i]);
        }
        java.util.Arrays.fill(state, 0);
        return out;
    }

    private static void quarterRound(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] ^ s[c], 7);
    }

    public static byte[] buildWireGuardNonce(long counter) {
        byte[] nonce = new byte[NONCE_SIZE];
        CryptoUtils.putLongLE(nonce, 4, counter);
        return nonce;
    }

    private static void validateKeyAndNonce(byte[] key, byte[] nonce, int expectedNonceLen) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("Key must be 32 bytes");
        }
        if (nonce == null || nonce.length != expectedNonceLen) {
            throw new IllegalArgumentException("Nonce must be " + expectedNonceLen + " bytes");
        }
    }
}
