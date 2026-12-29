package com.github.ike2117.wireguard.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.github.ike2117.wireguard.protocol.WireGuardConstants;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class Blake2sAndHkdfTest {
    @Test
    void blake2sRfc7693Vectors() {
        // Empty string
        assertEquals(
            "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
            CryptoUtils.bytesToHex(Blake2s.hash(new byte[0]))
        );

        // RFC 7693 Appendix A: BLAKE2s-256("abc")
        assertEquals(
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
            CryptoUtils.bytesToHex(Blake2s.hash("abc".getBytes(StandardCharsets.US_ASCII)))
        );

        // Streaming update across block boundaries equals single-shot hash
        byte[] data = new byte[200];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) i;
        }
        Blake2s streaming = new Blake2s(32);
        streaming.update(data, 0, 17);
        streaming.update(data, 17, 64);
        streaming.update(data, 81, 63);
        streaming.update(data, 144, 56);
        assertArrayEquals(Blake2s.hash(data), streaming.doFinal());
    }

    @Test
    void blake2sKeyedKatVector() {
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) i;
        }
        // Official BLAKE2s-256 KAT for 32-byte key 00..1f and empty input
        assertEquals(
            "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
            CryptoUtils.bytesToHex(Blake2s.keyedHash(32, key, new byte[0]))
        );

        // Keyed BLAKE2s-128 returns 16 bytes
        byte[] mac = Blake2s.mac(key, "wireguard".getBytes(StandardCharsets.US_ASCII));
        assertEquals(16, mac.length);
    }

    @Test
    void wireGuardInitialNoiseConstantsMatchSpecification() {
        // Exact InitialChainKey and InitialHash from Linux kernel drivers/net/wireguard/noise.c
        assertEquals(
            "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36",
            CryptoUtils.bytesToHex(WireGuardConstants.initialChainingKey())
        );
        assertEquals(
            "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3",
            CryptoUtils.bytesToHex(WireGuardConstants.initialHash())
        );
    }

    @Test
    void hkdfKdf1Kdf2Kdf3Consistency() {
        byte[] key = WireGuardConstants.initialChainingKey();
        byte[] input = "test-input".getBytes(StandardCharsets.US_ASCII);

        byte[] k1 = Hkdf.kdf1(key, input);
        byte[][] k2 = Hkdf.kdf2(key, input);
        byte[][] k3 = Hkdf.kdf3(key, input);

        assertEquals(32, k1.length);
        assertArrayEquals(k1, k2[0]);
        assertArrayEquals(k2[0], k3[0]);
        assertArrayEquals(k2[1], k3[1]);

        // Verify HMAC handles keys > 64 bytes cleanly
        byte[] longKey = new byte[100];
        for (int i = 0; i < longKey.length; i++) {
            longKey[i] = (byte) (i * 3);
        }
        assertEquals(32, Hkdf.hmac(longKey, input).length);
    }
}
