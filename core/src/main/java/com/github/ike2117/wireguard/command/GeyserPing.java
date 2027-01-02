package com.github.ike2117.wireguard.command;

import java.util.UUID;

/**
 * Asks a Geyser in the same server for the ping of a Bedrock player.
 *
 * <p>Unless {@code forward-player-ping} is on, Geyser answers the keep-alives of the server itself. The ping that the
 * server knows then ends at Geyser, and is about 0 ms.
 */
final class GeyserPing {
    private GeyserPing() {}

    /** @return the ping in milliseconds, or {@code 0} if this is not a Bedrock player or Geyser does not know */
    static int of(UUID player) {
        if (player == null) {
            return 0;
        }
        try {
            // Calls through the API types, since the classes behind them need not be accessible.
            Class<?> api = Class.forName("org.geysermc.geyser.api.GeyserApi");
            Object connection = api.getMethod("connectionByUuid", UUID.class)
                .invoke(api.getMethod("api").invoke(null), player);
            return connection == null ? 0 : (int) Class.forName(
                "org.geysermc.geyser.api.connection.GeyserConnection", true, api.getClassLoader()
            ).getMethod("ping").invoke(connection);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError e) {
            return 0; // No Geyser, which is the normal case, or one that is not ready.
        }
    }
}
