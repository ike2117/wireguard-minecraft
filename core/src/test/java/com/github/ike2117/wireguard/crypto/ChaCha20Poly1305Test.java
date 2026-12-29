package com.github.ike2117.wireguard.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import org.junit.jupiter.api.Test;

class ChaCha20Poly1305Test {
    @Test
    void rfc8439AeadTestVector() throws Exception {
        byte[] key = CryptoUtils.hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        byte[] nonce = CryptoUtils.hexToBytes("070000004041424344454647");
        byte[] aad = CryptoUtils.hexToBytes("50515253c0c1c2c3c4c5c6c7");
        byte[] plaintext = (
            "Ladies and Gentlemen of the class of '99: "
                + "If I could offer you only one tip for the future, sunscreen would be it."
        ).getBytes(StandardCharsets.US_ASCII);

        byte[] expectedCiphertextAndTag = CryptoUtils.hexToBytes(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                + "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                + "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                + "3ff4def08e4b7a9de576d26586cec64b6116"
                + "1ae10b594f09e26a7e902ecbd0600691"
        );

        byte[] encrypted = ChaCha20Poly1305.encryptWithNonce(key, nonce, plaintext, aad);
        assertArrayEquals(expectedCiphertextAndTag, encrypted);

        byte[] decrypted = ChaCha20Poly1305.decryptWithNonce(key, nonce, encrypted, aad);
        assertArrayEquals(plaintext, decrypted);

        // Tampered tag or AAD must fail authentication
        byte[] tampered = encrypted.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertThrows(GeneralSecurityException.class, () -> ChaCha20Poly1305.decryptWithNonce(key, nonce, tampered, aad));
        assertThrows(
            GeneralSecurityException.class,
            () -> ChaCha20Poly1305.decryptWithNonce(key, nonce, encrypted, new byte[] { 1, 2, 3 })
        );
    }

    @Test
    void hChaCha20AndXChaCha20Poly1305() throws Exception {
        // draft-irtf-cfrg-xchacha §2.2.1
        byte[] key = CryptoUtils.hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] nonce16 = CryptoUtils.hexToBytes("000000090000004a0000000031415927");
        assertEquals(
            "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
            CryptoUtils.bytesToHex(ChaCha20Poly1305.hChaCha20(key, nonce16))
        );

        byte[] nonce24 = CryptoUtils.hexToBytes("000102030405060708090a0b0c0d0e0f1011121314151617");
        byte[] cookie = CryptoUtils.hexToBytes("0123456789abcdef0123456789abcdef");
        byte[] mac1 = CryptoUtils.hexToBytes("fedcba9876543210fedcba9876543210");

        byte[] sealed = ChaCha20Poly1305.xEncrypt(key, nonce24, cookie, mac1);
        assertEquals(32, sealed.length);
        assertArrayEquals(cookie, ChaCha20Poly1305.xDecrypt(key, nonce24, sealed, mac1));
    }

    @Test
    void wireGuardCounterNonceEncoding() throws Exception {
        byte[] nonce = ChaCha20Poly1305.buildWireGuardNonce(0x0102030405060708L);
        assertEquals("000000000807060504030201", CryptoUtils.bytesToHex(nonce));

        byte[] key = new byte[32];
        byte[] pt = "hello-wg".getBytes(StandardCharsets.UTF_8);
        byte[] ct = ChaCha20Poly1305.encrypt(key, 42L, pt, new byte[0]);
        assertArrayEquals(pt, ChaCha20Poly1305.decrypt(key, 42L, ct, new byte[0]));
        assertThrows(GeneralSecurityException.class, () -> ChaCha20Poly1305.decrypt(key, 43L, ct, new byte[0]));
    }
}
