package com.github.ike2117.wireguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.github.ike2117.wireguard.config.WireGuardConfig;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

class WireGuardClientTest {
    private static final WireGuardPlatform NOOP_PLATFORM = new WireGuardPlatform() {
        @Override
        public String platformName() {
            return "test";
        }

        @Override
        public Path configDirectory() {
            return Path.of(".");
        }

        @Override
        public WireGuardLogger logger() {
            return new WireGuardLogger() {
                @Override
                public void info(String message) {}

                @Override
                public void warn(String message) {}

                @Override
                public void error(String message, Throwable throwable) {}
            };
        }
    };

    @Test
    void startAndStopTransitionsState() {
        WireGuardConfig config = new WireGuardConfig(
            "PRIVATE_KEY_PLACEHOLDER",
            List.of("10.0.0.2/32"),
            WireGuardConfig.DEFAULT_MTU,
            new WireGuardConfig.PeerConfig(
                "PUBLIC_KEY_PLACEHOLDER",
                null,
                "wg.example.com:51820",
                List.of("10.0.0.0/24"),
                WireGuardConfig.DEFAULT_PERSISTENT_KEEPALIVE_SECONDS
            )
        );

        try (WireGuardClient client = new WireGuardClient(NOOP_PLATFORM)) {
            assertEquals(WireGuardTunnelState.STOPPED, client.state());
            client.start(config);
            assertEquals(WireGuardTunnelState.HANDSHAKING, client.state());
            assertThrows(IllegalStateException.class, () -> client.start(config));
            client.stop();
            assertEquals(WireGuardTunnelState.STOPPED, client.state());
        }
    }
}
