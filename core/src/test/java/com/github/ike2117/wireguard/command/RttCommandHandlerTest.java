package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.geysermc.geyser.api.GeyserApi;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RttCommandHandlerTest {
    @TempDir
    Path tempDir;

    private static final Supplier<List<String>> NEVER_ASKED = () -> {
        throw new AssertionError("collected the players for nothing");
    };

    private final class FakeCaller implements RttCommandHandler.Caller {
        final List<String> replies = new ArrayList<>();
        final List<String> lookups = new ArrayList<>();
        RttCommandHandler.PlayerRtt self;
        boolean others;
        boolean details;

        @Override
        public RttCommandHandler.PlayerRtt self() {
            return self;
        }

        @Override
        public RttCommandHandler.PlayerRtt find(String name) {
            lookups.add(name);
            return name.equalsIgnoreCase("alex") ? player("Alex", 58) : null;
        }

        @Override
        public boolean mayCheckOthers() {
            return others;
        }

        @Override
        public boolean maySeeDetails() {
            return details;
        }

        @Override
        public void reply(String message) {
            replies.add(message);
        }

        List<String> run(String... args) {
            replies.clear();
            handler.execute(args, this);
            return List.copyOf(replies);
        }
    }

    private final RttCommandHandler handler = new RttCommandHandler(new WireProxyManager(new WireGuardPlatform() {
        @Override
        public String platformName() {
            return "test-rtt";
        }

        @Override
        public Path configDirectory() {
            return tempDir;
        }

        @Override
        public WireGuardLogger logger() {
            throw new AssertionError("nothing to log");
        }
    }));

    private static RttCommandHandler.PlayerRtt player(String name, long millis) {
        return new RttCommandHandler.PlayerRtt(name, new UUID(1, 1), millis, "secret path");
    }

    @Test
    void playersSeeOnlyTheirOwnRtt() {
        FakeCaller caller = new FakeCaller();
        caller.self = player("Steve", 42);
        assertEquals(List.of("Your RTT: 42 ms"), caller.run());
        caller.self = player("Steve", 0);
        assertEquals(List.of("Your RTT: 0 ms (may still be measuring)"), caller.run());
        caller.self = player("Steve", RttCommandHandler.UNKNOWN);
        assertEquals(List.of("Your RTT: unavailable (try again soon)"), caller.run());

        // The same reply for everybody, and no lookup at all, so this does not tell who is online.
        List<String> denied = List.of("No permission to check other players.");
        assertEquals(denied, caller.run("Alex"));
        assertEquals(denied, caller.run("Nobody"));
        assertEquals(denied, caller.run("Alex", "extra"));
        assertEquals(List.of(), caller.lookups);
    }

    @Test
    void othersAndDetailsAreSeparatePermissions() {
        FakeCaller caller = new FakeCaller();
        caller.self = player("Steve", 42);
        caller.others = true;
        assertEquals(List.of("Alex's RTT: 58 ms"), caller.run("aLEX"));
        assertEquals(List.of("That player is not online."), caller.run("Nobody"));
        assertEquals(List.of("Usage: /rtt [player]"), caller.run("Alex", "extra"));
        assertEquals(List.of("Your RTT: 42 ms"), caller.run());

        caller.others = false;
        caller.details = true;
        assertEquals(
            List.of("Your RTT: 42 ms", "  Path: secret path", "Tunnel RTT: unavailable", "  WireGuard is stopped"),
            caller.run()
        );

        caller.self = null; // console
        assertEquals(List.of("Usage: /rtt <player>", "Tunnel RTT: unavailable", "  WireGuard is stopped"), caller.run());
    }

    @Test
    void asksGeyserForBedrockPlayers() {
        FakeCaller caller = new FakeCaller();
        UUID bedrock = new UUID(0, 7);
        caller.self = new RttCommandHandler.PlayerRtt("Bedrock", bedrock, 0, null);
        GeyserApi.PINGS.put(bedrock, 73);
        try {
            assertEquals(List.of("Your RTT: 73 ms"), caller.run());
            GeyserApi.PINGS.put(bedrock, 0); // not known to Geyser
            assertEquals(List.of("Your RTT: 0 ms (may still be measuring)"), caller.run());
        } finally {
            GeyserApi.PINGS.clear();
        }
    }

    @Test
    void completesNamesOnlyForThoseWhoMayCheckOthers() {
        List<String> names = List.of("Steve", "alex", "Alice");
        assertEquals(List.of("Alice", "alex"), RttCommandHandler.tabComplete(new String[] { "AL" }, true, () -> names));
        assertEquals(List.of(), RttCommandHandler.tabComplete(new String[] { "AL" }, false, NEVER_ASKED));
        assertEquals(List.of(), RttCommandHandler.tabComplete(new String[] { "Alice", "" }, true, NEVER_ASKED));
        assertFalse(RttCommandHandler.tabComplete(new String[0], true, () -> names).isEmpty());
    }
}
