package org.geysermc.geyser.api;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.geysermc.geyser.api.connection.GeyserConnection;

/** Test stand-in for the Geyser API. Only players in {@link #PINGS} are Bedrock players. */
public interface GeyserApi {
    Map<UUID, Integer> PINGS = new ConcurrentHashMap<>();

    GeyserConnection connectionByUuid(UUID uuid);

    static GeyserApi api() {
        return uuid -> {
            Integer ping = PINGS.get(uuid);
            return ping == null ? null : () -> ping;
        };
    }
}
