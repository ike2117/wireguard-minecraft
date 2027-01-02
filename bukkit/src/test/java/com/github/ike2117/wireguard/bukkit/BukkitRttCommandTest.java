package com.github.ike2117.wireguard.bukkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Function;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ProxiedCommandSender;
import org.bukkit.command.RemoteConsoleCommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.player.PlayerCommandSendEvent;
import org.bukkit.permissions.Permission;
import org.bukkit.permissions.PermissionDefault;
import org.bukkit.plugin.PluginDescriptionFile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;
import org.mockito.invocation.InvocationOnMock;

class BukkitRttCommandTest {
    private static final String TUNNEL = "Tunnel RTT: unavailable";
    private static final String REASON = "  WireGuard is stopped";

    @TempDir
    Path tempDir;

    private final List<Player> online = new ArrayList<>();
    private final AtomicInteger enumerations = new AtomicInteger();

    /** Not a {@code java.lang.reflect.Proxy}, which would initialize Paper classes that need a running server. */
    private static <T> T fake(Class<T> type, Function<InvocationOnMock, Object> handler) {
        return Mockito.mock(type, call -> handler.apply(call));
    }

    /** Nobody but operators can see a player called "Vanished". */
    private static Player player(String name, int ping, boolean op, String... permissions) {
        return fake(Player.class, call -> switch (call.getMethod().getName()) {
            case "getName" -> name;
            case "getUniqueId" -> new UUID(0, name.hashCode());
            case "getPing" -> ping;
            case "isOp" -> op;
            case "hasPermission" -> List.of(permissions).contains((String) call.getArgument(0));
            case "canSee" -> op || !call.<Player>getArgument(0).getName().equals("Vanished");
            default -> throw new UnsupportedOperationException(call.toString());
        });
    }

    private BukkitRttCommand command(List<String> replies) {
        WireGuardPlatform platform = new WireGuardPlatform() {
            @Override
            public String platformName() {
                return "test-bukkit";
            }

            @Override
            public Path configDirectory() {
                return tempDir;
            }

            @Override
            public WireGuardLogger logger() {
                throw new AssertionError("nothing to log");
            }
        };
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        return new BukkitRttCommand(
            name -> online.stream().filter(p -> p.getName().equalsIgnoreCase(name)).findFirst().orElse(null),
            () -> {
                enumerations.incrementAndGet();
                return online;
            },
            handler.rtt(),
            "WireGuardMinecraft",
            (sender, command) -> BukkitWireGuardBootstrap.respond(
                sender, (recipient, message) -> replies.add(message), late -> {}, command)
        );
    }

    private List<String> run(CommandSender sender, String... args) {
        List<String> replies = new ArrayList<>();
        assertTrue(command(replies).onCommand(sender, null, "rtt", args));
        return replies;
    }

    private List<String> complete(CommandSender sender, String... args) {
        return command(new ArrayList<>()).onTabComplete(sender, null, "rtt", args);
    }

    @Test
    void permissionsAndVanishedPlayersAreRespected() {
        online.add(player("Alex", 58, false));
        online.add(player("Vanished", 7, false));

        Player steve = player("Steve", 42, false);
        assertEquals(List.of("Your RTT: 42 ms"), run(steve));
        List<String> denied = List.of("No permission to check other players.");
        assertEquals(denied, run(steve, "Alex"));
        assertEquals(denied, run(steve, "Nobody"));
        assertEquals(List.of(), complete(steve, ""));
        assertEquals(0, enumerations.get(), "collected the players for nothing");

        Player helper = player("Helper", 5, false, "wireguard.rtt.others");
        assertEquals(List.of("Your RTT: 5 ms"), run(helper));
        assertEquals(List.of("Alex's RTT: 58 ms"), run(helper, "alex"));
        assertEquals(run(helper, "Nobody"), run(helper, "Vanished"));
        assertEquals(List.of("Alex"), complete(helper, ""));

        assertEquals(List.of("Your RTT: 5 ms", TUNNEL, REASON), run(player("Viewer", 5, false, "wireguard.rtt.details")));

        for (Player admin : List.of(player("Op", 5, true), player("Admin", 5, false, "wireguard.admin"))) {
            assertEquals(List.of("Your RTT: 5 ms", TUNNEL, REASON), run(admin));
            assertEquals(List.of("Alex's RTT: 58 ms"), run(admin, "Alex"));
        }
        assertEquals(List.of("Vanished's RTT: 7 ms"), run(player("Op", 5, true), "Vanished"));

        CommandSender console = fake(ConsoleCommandSender.class, call -> {
            throw new UnsupportedOperationException(call.toString());
        });
        assertEquals(List.of("Usage: /rtt <player>", TUNNEL, REASON), run(console));
        assertEquals(List.of("Vanished's RTT: 7 ms"), run(console, "Vanished"));
        assertEquals(List.of("Alex", "Vanished"), complete(console, ""));
    }

    @Test
    void completionShowsThePluginNameOnlyToAdmins() {
        List<String> all = List.of("rtt", "wireguardminecraft:rtt", "other:rtt");
        List<String> commands = new ArrayList<>(all);
        command(new ArrayList<>()).onCommandsSent(new PlayerCommandSendEvent(player("Steve", 1, false), commands));
        assertEquals(List.of("rtt", "other:rtt"), commands);

        commands = new ArrayList<>(all);
        command(new ArrayList<>()).onCommandsSent(new PlayerCommandSendEvent(player("Op", 1, true), commands));
        assertEquals(all, commands);
    }

    @Test
    void descriptorOpensOnlyTheOwnRttToEveryone() throws Exception {
        try (InputStream in = BukkitWireGuardBootstrap.class.getResourceAsStream("/plugin.yml")) {
            PluginDescriptionFile descriptor = new PluginDescriptionFile(in);
            assertEquals("WireGuardMinecraft", descriptor.getName());
            assertEquals("wireguard.rtt", descriptor.getCommands().get("rtt").get("permission"));
            assertEquals("wireguard.admin", descriptor.getCommands().get("wireguard").get("permission"));
            for (Permission permission : descriptor.getPermissions()) {
                boolean open = permission.getName().equals("wireguard.rtt");
                assertEquals(open ? PermissionDefault.TRUE : PermissionDefault.OP, permission.getDefault());
                if (permission.getName().equals("wireguard.admin")) {
                    assertEquals(
                        Set.of("wireguard.rtt", "wireguard.rtt.others", "wireguard.rtt.details"),
                        permission.getChildren().keySet()
                    );
                    assertFalse(permission.getChildren().containsValue(false));
                }
            }
        }
    }

    @Test
    void rconGetsOneResponseAndNothingLater() {
        List<String> received = new ArrayList<>();
        List<String> log = new ArrayList<>();
        Function<InvocationOnMock, Object> receive = call -> switch (call.getMethod().getName()) {
            case "sendMessage" -> received.add(call.getArgument(0)) ? null : null;
            default -> throw new UnsupportedOperationException(call.toString());
        };
        RemoteConsoleCommandSender rcon = fake(RemoteConsoleCommandSender.class, receive);
        ProxiedCommandSender proxied = fake(ProxiedCommandSender.class, call ->
            call.getMethod().getName().equals("getCaller") ? rcon : receive.apply(call));
        for (CommandSender sender : List.of(rcon, proxied)) {
            received.clear();
            log.clear();
            List<Consumer<String>> late = new ArrayList<>();
            BukkitWireGuardBootstrap.respond(sender, (recipient, message) -> {
                throw new AssertionError("scheduled: " + message);
            }, log::add, reply -> {
                reply.accept("one");
                reply.accept("  two");
                late.add(reply);
                return new CompletableFuture<>();
            });
            assertEquals(1, received.size());
            assertTrue(received.get(0).startsWith("one\n  two\nAny further replies go to the server log."), received.get(0));
            late.get(0).accept("three");
            assertEquals(1, received.size());
            assertEquals(List.of("three"), log);
        }
    }
}
