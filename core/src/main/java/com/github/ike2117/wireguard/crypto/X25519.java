package com.github.ike2117.wireguard.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import javax.crypto.KeyAgreement;

/**
 * RFC 7748 X25519 Diffie-Hellman key generation, public key derivation, and shared secret computation
 * backed by the JDK's constant-time SunEC X25519 implementation.
 */
public final class X25519 {
    public static final int KEY_SIZE = 32;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final BigInteger P_25519 = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final byte[] BASEPOINT = new byte[KEY_SIZE];

    static {
        BASEPOINT[0] = 9;
    }

    private X25519() {}

    /**
     * Generates a fresh 32-byte X25519 private key clamped per RFC 7748 / WireGuard conventions.
     */
    public static byte[] generatePrivateKey() {
        byte[] key = new byte[KEY_SIZE];
        SECURE_RANDOM.nextBytes(key);
        clamp(key);
        return key;
    }

    /**
     * Applies RFC 7748 clamping in-place to a 32-byte scalar.
     */
    public static void clamp(byte[] scalar) {
        validateKeyLength(scalar, "scalar");
        scalar[0] &= (byte) 248;
        scalar[31] &= (byte) 127;
        scalar[31] |= (byte) 64;
    }

    /**
     * Derives the 32-byte X25519 public key corresponding to {@code privateKey}.
     */
    public static byte[] publicKey(byte[] privateKey) {
        try {
            return dhRaw(privateKey, BASEPOINT);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("X25519 public key derivation failed", e);
        }
    }

    /**
     * Computes X25519 Diffie-Hellman shared secret and rejects all-zero outputs (low-order points)
     * as required by RFC 7748 §6.1 and WireGuard §5.4.
     */
    public static byte[] dh(byte[] privateKey, byte[] peerPublicKey) throws GeneralSecurityException {
        byte[] shared = dhRaw(privateKey, peerPublicKey);
        if (CryptoUtils.isAllZero(shared)) {
            CryptoUtils.zeroize(shared);
            throw new InvalidKeyException("X25519 shared secret is all-zero (low-order public key)");
        }
        return shared;
    }

    /**
     * Raw RFC 7748 X25519 scalar multiplication without rejecting all-zero output.
     */
    static byte[] dhRaw(byte[] scalar, byte[] uCoordinate) throws GeneralSecurityException {
        validateKeyLength(scalar, "scalar");
        validateKeyLength(uCoordinate, "uCoordinate");

        byte[] scalarCopy = scalar.clone();
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("X25519");
            PrivateKey priv = keyFactory.generatePrivate(
                new XECPrivateKeySpec(NamedParameterSpec.X25519, scalarCopy)
            );
            BigInteger u = decodeUCoordinate(uCoordinate);
            PublicKey pub = keyFactory.generatePublic(
                new XECPublicKeySpec(NamedParameterSpec.X25519, u)
            );

            KeyAgreement agreement = KeyAgreement.getInstance("X25519");
            agreement.init(priv);
            agreement.doPhase(pub, true);
            return agreement.generateSecret();
        } finally {
            CryptoUtils.zeroize(scalarCopy);
        }
    }

    /**
     * RFC 7748 §5 {@code decodeUCoordinate}: clear MSB, interpret as unsigned little-endian, reduce mod p.
     */
    private static BigInteger decodeUCoordinate(byte[] uBytes) {
        byte[] be = new byte[KEY_SIZE];
        for (int i = 0; i < KEY_SIZE; i++) {
            be[i] = uBytes[KEY_SIZE - 1 - i];
        }
        be[0] &= 0x7F;
        return new BigInteger(1, be).mod(P_25519);
    }

    private static void validateKeyLength(byte[] key, String name) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException(
                name + " must be exactly " + KEY_SIZE + " bytes, got: " + (key == null ? "null" : key.length)
            );
        }
    }
}
