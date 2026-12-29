package com.github.ike2117.wireguard.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.security.InvalidKeyException;
import org.junit.jupiter.api.Test;

class X25519Test {
    @Test
    void rfc7748ScalarMultiplicationVectors() throws Exception {
        // RFC 7748 §5.2 Vector 1
        byte[] scalar1 = CryptoUtils.hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        byte[] u1 = CryptoUtils.hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assertEquals(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            CryptoUtils.bytesToHex(X25519.dh(scalar1, u1))
        );

        // RFC 7748 §5.2 Vector 2
        byte[] scalar2 = CryptoUtils.hexToBytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        byte[] u2 = CryptoUtils.hexToBytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assertEquals(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            CryptoUtils.bytesToHex(X25519.dh(scalar2, u2))
        );
    }

    @Test
    void rfc7748AliceAndBobDiffieHellman() throws Exception {
        byte[] alicePriv = CryptoUtils.hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] expectedAlicePub =
            CryptoUtils.hexToBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        byte[] bobPriv = CryptoUtils.hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        byte[] expectedBobPub =
            CryptoUtils.hexToBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        byte[] expectedShared =
            CryptoUtils.hexToBytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        byte[] alicePub = X25519.publicKey(alicePriv);
        byte[] bobPub = X25519.publicKey(bobPriv);

        assertArrayEquals(expectedAlicePub, alicePub);
        assertArrayEquals(expectedBobPub, bobPub);
        assertArrayEquals(expectedShared, X25519.dh(alicePriv, bobPub));
        assertArrayEquals(expectedShared, X25519.dh(bobPriv, alicePub));
    }

    @Test
    void rejectsLowOrderPublicKeys() {
        byte[] priv = X25519.generatePrivateKey();
        byte[] allZero = new byte[32];
        byte[] orderOne = new byte[32];
        orderOne[0] = 1;
        byte[] orderEight = CryptoUtils.hexToBytes(
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
        );

        assertThrows(InvalidKeyException.class, () -> X25519.dh(priv, allZero));
        assertThrows(InvalidKeyException.class, () -> X25519.dh(priv, orderOne));
        assertThrows(InvalidKeyException.class, () -> X25519.dh(priv, orderEight));
    }
}
