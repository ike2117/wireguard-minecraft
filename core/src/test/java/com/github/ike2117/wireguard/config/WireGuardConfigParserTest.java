package com.github.ike2117.wireguard.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;

class WireGuardConfigParserTest {
    @Test
    void parsesAndRoundTripsStandardWireGuardConfig() {
        WireGuardKey priv = WireGuardKey.generatePrivateKey();
        WireGuardKey peerPub = WireGuardKey.generatePrivateKey().derivePublicKey();
        WireGuardKey psk = WireGuardKey.generatePrivateKey();

        String conf = """
            # WireGuard client config
            [Interface]
            PrivateKey = %s
            Address = 10.66.66.2/32, fd00:1234::2/128 # dual stack
            ListenPort = 51821
            MTU = 1380

            [Peer]
            PublicKey = %s
            PresharedKey = %s
            Endpoint = [2001:db8::1]:51820 ; IPv6 endpoint
            AllowedIPs = 10.66.66.0/24, fd00:1234::/64
            PersistentKeepalive = 25

            [Minecraft]
            AutoStart = false
            Forward = 25565 -> 10.66.66.1:25565
            """.formatted(priv.toBase64(), peerPub.toBase64(), psk.toBase64());

        WireGuardConfig parsed = WireGuardConfigParser.parse(conf);
        assertEquals(priv.toBase64(), parsed.privateKeyBase64());
        assertEquals(List.of("10.66.66.2/32", "fd00:1234:0:0:0:0:0:2/128"), parsed.interfaceAddresses());
        assertEquals(51821, parsed.listenPort());
        assertEquals(1380, parsed.mtu());
        assertEquals(peerPub.toBase64(), parsed.peer().publicKeyBase64());
        assertEquals(psk.toBase64(), parsed.peer().presharedKeyBase64());
        assertEquals("[2001:db8::1]:51820", parsed.peer().endpoint());
        assertEquals(25, parsed.peer().persistentKeepaliveSeconds());
        assertFalse(parsed.minecraft().autoStart());
        assertEquals(1, parsed.minecraft().forwardRules().size());
        assertEquals(25565, parsed.minecraft().forwardRules().get(0).localPort());

        String serialized = WireGuardConfigParser.serialize(parsed);
        WireGuardConfig reparsed = WireGuardConfigParser.parse(serialized);
        assertEquals(parsed, reparsed);

        // Ensure WireGuardKey.toString never leaks key bytes
        assertFalse(priv.toString().contains(priv.toBase64()));
        assertNotEquals(priv.toBase64(), priv.toString());
    }

    @Test
    void cidrMatchingIpv4AndIpv6() throws Exception {
        CidrPrefix v4 = CidrPrefix.parse("10.66.66.0/24");
        assertTrue(v4.isIpv4());
        assertTrue(v4.contains(InetAddress.getByName("10.66.66.1")));
        assertTrue(v4.contains(InetAddress.getByName("10.66.66.254")));
        assertFalse(v4.contains(InetAddress.getByName("10.66.67.1")));
        assertFalse(v4.contains(InetAddress.getByName("fd00::1")));

        CidrPrefix v6 = CidrPrefix.parse("fd00:abcd::/32");
        assertTrue(v6.isIpv6());
        assertTrue(v6.contains(InetAddress.getByName("fd00:abcd:1234::9")));
        assertFalse(v6.contains(InetAddress.getByName("fd00:abce::1")));
    }

    @Test
    void rejectsInvalidConfigInputs() {
        assertThrows(IllegalArgumentException.class, () -> WireGuardConfigParser.parse("[Interface]\nPrivateKey = bad"));
        assertThrows(IllegalArgumentException.class, () -> CidrPrefix.parse("10.0.0.1/33"));
        assertThrows(IllegalArgumentException.class, () -> CidrPrefix.parse("not-an-ip/24"));
        assertThrows(IllegalArgumentException.class, () -> EndpointAddress.parse("host:99999"));
        assertThrows(IllegalArgumentException.class, () -> EndpointAddress.parse("2001:db8::1:51820"));
    }
}
