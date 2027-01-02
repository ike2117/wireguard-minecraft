package com.github.ike2117.wireguard.velocity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyState;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.inject.Inject;
import com.velocitypowered.api.command.Command;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.permission.Tristate;
import com.velocitypowered.api.plugin.PluginDescription;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VelocityWireGuardBootstrapTest {

    @TempDir
    Path tempDir;

    /** Managers under test read System.getenv(); abort rather than launch a real tunnel (Gradle strips these). */
    @BeforeAll
    static void requireIsolatedEnvironment() {
        assertTrue(
            System.getenv().keySet().stream().noneMatch(k -> k.startsWith("WG_") || k.equals("WIREPROXY_BIN")),
            "Unset WG_* and WIREPROXY_BIN before running these tests"
        );
    }

    @Test
    void descriptorMatchesVelocitySpecAndAnnotations() throws Exception {
        try (InputStream in = VelocityWireGuardBootstrap.class.getClassLoader()
                .getResourceAsStream("velocity-plugin.json")) {
            assertNotNull(in, "velocity-plugin.json must be on the classpath");
            JsonObject json = JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8))
                .getAsJsonObject();
            String id = json.get("id").getAsString();
            assertEquals("wireguard_minecraft", id);
            assertTrue(PluginDescription.ID_PATTERN.matcher(id).matches(), "Plugin id must match Velocity ID_PATTERN");
            assertEquals("WireGuard Minecraft", json.get("name").getAsString());
            assertFalse(json.get("version").getAsString().isBlank());
            assertFalse(json.get("description").getAsString().isBlank());
            JsonArray authors = json.getAsJsonArray("authors");
            assertNotNull(authors);
            assertFalse(authors.isEmpty());
            assertEquals(VelocityWireGuardBootstrap.class.getName(), json.get("main").getAsString());
        }

        Constructor<VelocityWireGuardBootstrap> ctor = VelocityWireGuardBootstrap.class.getConstructor(
            ProxyServer.class, org.slf4j.Logger.class, Path.class
        );
        assertTrue(ctor.isAnnotationPresent(Inject.class), "Public constructor must have @Inject");
        assertTrue(
            ctor.getParameters()[2].isAnnotationPresent(DataDirectory.class),
            "Path parameter must have @DataDirectory"
        );

        Method initMethod = VelocityWireGuardBootstrap.class.getMethod("onProxyInitialize", ProxyInitializeEvent.class);
        assertTrue(initMethod.isAnnotationPresent(Subscribe.class));

        Method shutdownMethod = VelocityWireGuardBootstrap.class.getMethod("onProxyShutdown", ProxyShutdownEvent.class);
        assertTrue(shutdownMethod.isAnnotationPresent(Subscribe.class));
    }

    @Test
    void platformMetadataDefaultConfigDirAndSlf4jBridge() {
        List<String> logged = new ArrayList<>();
        org.slf4j.Logger slf4j = (org.slf4j.Logger) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {org.slf4j.Logger.class},
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "info" -> logged.add("INFO:" + args[0]);
                    case "warn" -> logged.add("WARN:" + args[0]);
                    case "error" -> {
                        if (args.length == 2 && args[1] instanceof Throwable t) {
                            logged.add("ERROR_EX:" + args[0] + ":" + t.getClass().getSimpleName());
                        } else {
                            logged.add("ERROR:" + args[0]);
                        }
                    }
                    default -> {}
                }
                return null;
            }
        );

        VelocityWireGuardBootstrap withDir = new VelocityWireGuardBootstrap(null, slf4j, tempDir);
        assertEquals("velocity", withDir.platformName());
        assertEquals(tempDir, withDir.configDirectory());
        assertNotNull(withDir.logger());
        withDir.logger().info("hello");
        withDir.logger().warn("careful");
        withDir.logger().error("no-throwable", null);
        withDir.logger().error("with-throwable", new IllegalStateException("fail"));
        assertEquals(
            List.of("INFO:hello", "WARN:careful", "ERROR:no-throwable", "ERROR_EX:with-throwable:IllegalStateException"),
            logged
        );

        VelocityWireGuardBootstrap withNullDir = new VelocityWireGuardBootstrap(null, null, null);
        assertEquals(Path.of("plugins", "wireguard_minecraft"), withNullDir.configDirectory());
        assertNotNull(withNullDir.logger());
    }

    @Test
    void lifecycleRegistersCommandOnInitAndUnregistersOnShutdown() {
        FakeCommandManager cm = new FakeCommandManager();
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityWireGuardBootstrap platformStub = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(platformStub);
        WireGuardCommandHandler handler = new WireGuardCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertTrue(cm.registeredCommand instanceof VelocityRttCommand);
        assertEquals(List.of("wireguard", "wg", "rtt"), cm.registeredAliases);

        // Idempotent second initialize does not double-register.
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(2, cm.registerCalls);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, support.manager().state());
        assertEquals(List.of("wireguard", "wg", "rtt"), cm.unregisteredAliases);
        assertEquals(Set.of(), cm.commandNodes);

        // Idempotent second shutdown does not double-unregister.
        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wireguard", "wg", "rtt"), cm.unregisteredAliases);
    }

    @Test
    void defaultLifecycleInitializesLazilyAndShutdownBeforeInitPreventsStart() {
        FakeCommandManager cm = new FakeCommandManager();
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityWireGuardBootstrap lazy = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        assertNull(lazy.support());
        assertNull(lazy.commandHandler());
        lazy.onProxyInitialize(new ProxyInitializeEvent());
        assertNotNull(lazy.support());
        assertNotNull(lazy.commandHandler());
        assertEquals(List.of("wireguard", "wg", "rtt"), cm.registeredAliases);
        lazy.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, lazy.support().manager().state());
        assertEquals(List.of("wireguard", "wg", "rtt"), cm.unregisteredAliases);

        FakeCommandManager cm2 = new FakeCommandManager();
        VelocityWireGuardBootstrap earlyShutdown = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm2.proxy()), null, tempDir
        );
        earlyShutdown.onProxyShutdown(new ProxyShutdownEvent());
        earlyShutdown.onProxyInitialize(new ProxyInitializeEvent());
        assertNull(earlyShutdown.support());
        assertNull(earlyShutdown.commandHandler());
        assertEquals(0, cm2.registerCalls);
    }

    @Test
    void commandRegistrationSkipsExistingAliasesWithoutClobbering() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.registerForeign("wg");
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityWireGuardBootstrap platformStub = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(platformStub);
        WireGuardCommandHandler handler = new WireGuardCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("wireguard", "rtt"), cm.registeredAliases);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wireguard", "rtt"), cm.unregisteredAliases);
        assertFalse(cm.unregisteredAliases.contains("wg"));

        FakeCommandManager cmBothTaken = new FakeCommandManager();
        cmBothTaken.registerForeign("wireguard");
        cmBothTaken.registerForeign("wg");
        VelocityWireGuardBootstrap skipped = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cmBothTaken.proxy()), null, tempDir
        );
        skipped.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("rtt"), cmBothTaken.registeredAliases);
        skipped.onProxyShutdown(new ProxyShutdownEvent());
    }

    @Test
    void commandRegistrationFallsBackToWgWhenOnlyPrimaryIsTaken() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.registerForeign("wireguard");
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("wg", "rtt"), cm.registeredAliases);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wg", "rtt"), cm.unregisteredAliases);
        assertEquals(Set.of("wireguard"), cm.commandNodes, "The other plugin's command must survive");
    }

    @Test
    void registrationFailureBeforeAnyNodeIsNonFatalAndLeavesNothingBehind() {
        FakeCommandManager cm = new FakeCommandManager();
        initializeAndShutdownWithFailure(cm, RegisterFailure.BEFORE_NODES, Set.of());

        assertEquals(List.of("rtt"), cm.unregisteredAliases);
        assertEquals(Set.of(), cm.commandNodes);
    }

    @Test
    void registrationFailureAfterFirstAliasLeavesUnownedNodeAlone() {
        FakeCommandManager cm = new FakeCommandManager();
        initializeAndShutdownWithFailure(cm, RegisterFailure.AFTER_FIRST_NODE, Set.of("wireguard"));

        // Cleanup is best-effort: without published metadata, ownership of the node cannot be proven.
        assertEquals(List.of("rtt"), cm.unregisteredAliases);
        assertEquals(Set.of("wireguard"), cm.commandNodes);
    }

    @Test
    void registrationFailureAfterMetadataPublicationIsCleanedUpOnShutdown() {
        FakeCommandManager cm = new FakeCommandManager();
        initializeAndShutdownWithFailure(cm, RegisterFailure.AFTER_METADATA, Set.of("wireguard", "wg"));

        assertEquals(List.of("wireguard", "wg", "rtt"), cm.unregisteredAliases);
        assertEquals(Set.of(), cm.commandNodes);
        assertEquals(Map.of(), cm.commandMetas);
    }

    private void initializeAndShutdownWithFailure(
            FakeCommandManager cm, RegisterFailure failure, Set<String> nodesAfterInit) {
        cm.failure = failure;
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(2, cm.registerCalls, "/rtt is registered on its own");
        assertNotNull(bootstrap.commandHandler());
        Set<String> expectedNodes = new HashSet<>(nodesAfterInit);
        expectedNodes.add("rtt");
        assertEquals(expectedNodes, cm.commandNodes);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, bootstrap.support().manager().state());
    }

    @Test
    void shutdownPreservesReplacementCommandWithEqualMetadata() {
        FakeCommandManager cm = new FakeCommandManager();
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());

        // Another plugin takes over /wg with metadata Velocity considers equal to ours.
        CommandMeta ours = cm.commandMetas.get("wg");
        CommandMeta replacement = FakeCommandManager.createMeta(List.of("wireguard", "wg"));
        assertEquals(ours, replacement);
        assertNotSame(ours, replacement);
        cm.commandMetas.put("wg", replacement);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wireguard", "rtt"), cm.unregisteredAliases);
        assertEquals(Set.of("wg"), cm.commandNodes, "The replacement command must survive");
        assertSame(replacement, cm.commandMetas.get("wg"));
    }

    @Test
    void shutdownStillUnregistersSecondAliasWhenFirstThrows() {
        FakeCommandManager cm = new FakeCommandManager();
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        cm.unregisterFailureAlias = "wireguard";

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wg", "rtt"), cm.unregisteredAliases);
        assertEquals(Set.of("wireguard"), cm.commandNodes);
        assertEquals(WireProxyState.STOPPED, bootstrap.support().manager().state());
    }

    @Test
    void authorizationFailsClosedAndAllowsConsoleAndPermissionedPlayers() {
        assertFalse(VelocityWireGuardCommand.isAuthorized(null));

        CommandSource unprivileged = createCommandSource(SourceKind.GENERIC, false, new ArrayList<>(), null);
        assertFalse(VelocityWireGuardCommand.isAuthorized(unprivileged));

        CommandSource unprivilegedPlayer = createCommandSource(SourceKind.PLAYER, false, new ArrayList<>(), null);
        assertFalse(VelocityWireGuardCommand.isAuthorized(unprivilegedPlayer));

        CommandSource throwing = createCommandSource(SourceKind.PLAYER, false, new ArrayList<>(), new RuntimeException("boom"));
        assertFalse(VelocityWireGuardCommand.isAuthorized(throwing));

        CommandSource adminPlayer = createCommandSource(SourceKind.PLAYER, true, new ArrayList<>(), null);
        assertTrue(VelocityWireGuardCommand.isAuthorized(adminPlayer));

        CommandSource console = createCommandSource(SourceKind.CONSOLE, false, new ArrayList<>(), null);
        assertTrue(VelocityWireGuardCommand.isAuthorized(console));
    }

    @Test
    void commandExecutesAllFiveSubcommandsAndTabCompletes() throws Exception {
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(null, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(bootstrap);
        try (WireGuardCommandHandler handler = new WireGuardCommandHandler(bootstrap, support.manager(), Runnable::run)) {
            VelocityWireGuardCommand command = new VelocityWireGuardCommand(handler, bootstrap.logger());

            // Null-safety checks
            assertFalse(command.hasPermission(null));
            assertEquals(List.of(), command.suggest(null));
            command.execute(null);
            command.execute(invocation(null, "status"));

            // Uninitialized handler message
            List<String> uninitReplies = new CopyOnWriteArrayList<>();
            CommandSource consoleForUninit = createCommandSource(SourceKind.CONSOLE, true, uninitReplies, null);
            VelocityWireGuardCommand uninitCmd = new VelocityWireGuardCommand(null, bootstrap.logger());
            uninitCmd.execute(invocation(consoleForUninit, "status"));
            assertEquals(1, uninitReplies.size());
            assertTrue(uninitReplies.get(0).toLowerCase().contains("not initialized"));

            // Denied player
            List<String> deniedReplies = new CopyOnWriteArrayList<>();
            CommandSource deniedSource = createCommandSource(SourceKind.PLAYER, false, deniedReplies, null);
            assertFalse(command.hasPermission(invocation(deniedSource, "status")));
            assertEquals(List.of(), command.suggest(invocation(deniedSource, "")));
            assertEquals(List.of(), command.suggestAsync(invocation(deniedSource, "")).get());
            command.execute(invocation(deniedSource, "status"));
            assertEquals(1, deniedReplies.size());
            assertTrue(deniedReplies.get(0).toLowerCase().contains("permission"));

            // Admin player: tab completion & all 5 subcommands + empty + invalid
            List<String> adminReplies = new CopyOnWriteArrayList<>();
            CommandSource adminSource = createCommandSource(SourceKind.PLAYER, true, adminReplies, null);
            assertTrue(command.hasPermission(invocation(adminSource, "status")));
            assertEquals(WireGuardCommandHandler.SUBCOMMANDS, command.suggest(invocation(adminSource)));
            assertEquals(WireGuardCommandHandler.SUBCOMMANDS, command.suggestAsync(invocation(adminSource)).get());
            assertEquals(List.of("restart", "reload"), command.suggest(invocation(adminSource, "re")));
            assertEquals(List.of(), command.suggest(invocation(adminSource, "status", "extra")));

            // Empty args defaults to status
            command.execute(invocation(adminSource));
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("WireGuard (velocity)")));

            // 1. status
            adminReplies.clear();
            command.execute(invocation(adminSource, "status"));
            assertEquals(List.of("WireGuard (velocity): stopped"), adminReplies);

            // 2. start (placeholder config -> UNCONFIGURED gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "start"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("not configured")));

            // 3. reload (placeholder config -> halted gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "reload"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.equals("WireGuard stopped: not configured.")));

            // 4. restart (placeholder config -> stopped/not restarted gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "restart"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("not configured")));

            // 5. stop
            adminReplies.clear();
            command.execute(invocation(adminSource, "stop"));
            assertEquals(WireProxyState.STOPPED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("stopped")));

            // Unknown subcommand returns usage
            adminReplies.clear();
            command.execute(invocation(adminSource, "invalid"));
            assertEquals(List.of(WireGuardCommandHandler.USAGE, "  start, stop, restart, status, reload, rtt"), adminReplies);

            // Usage names the alias that was actually invoked
            adminReplies.clear();
            command.execute(invocationAs("wg", adminSource, "invalid"));
            assertEquals(List.of("Usage: /wg <command>", "  start, stop, restart, status, reload, rtt"), adminReplies);
        } finally {
            support.close();
        }
    }

    @Test
    void failingReplyCallbackDoesNotCrashLifecycleAndNeverLogsMessageContent() {
        List<String> warnLogs = new CopyOnWriteArrayList<>();
        WireGuardLogger recordingLogger = new WireGuardLogger() {
            @Override
            public void info(String message) {}

            @Override
            public void warn(String message) {
                warnLogs.add(message);
            }

            @Override
            public void error(String message, Throwable throwable) {}
        };
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(null, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(bootstrap);
        try (WireGuardCommandHandler handler = new WireGuardCommandHandler(bootstrap, support.manager(), Runnable::run)) {
            VelocityWireGuardCommand command = new VelocityWireGuardCommand(handler, recordingLogger);
            CommandSource failingConsole = createFailingSendMessageSource();

            command.execute(invocation(failingConsole, "status"));
            command.execute(invocation(failingConsole, "start"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            command.execute(invocation(failingConsole, "reload"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            command.execute(invocation(failingConsole, "stop"));
            assertEquals(WireProxyState.STOPPED, support.manager().state());

            assertFalse(warnLogs.isEmpty());
            for (String line : warnLogs) {
                assertFalse(line.contains(tempDir.toString()), "Warning log must not leak config paths");
                assertFalse(line.contains("WireGuard (velocity)"), "Warning log must not leak command output");
                assertFalse(line.contains("wireproxy.conf"), "Warning log must not leak config filenames");
            }
        } finally {
            support.close();
        }
    }

    @Test
    void rttIsSkippedWhenTakenWithoutAffectingWireguard() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.registerForeign("rtt");
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("wireguard", "wg"), cm.registeredAliases);
        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(Set.of("rtt"), cm.commandNodes, "The other plugin's command must survive");
    }

    /** A player whose permissions are {@code UNDEFINED} unless given. */
    private static Player createPlayer(String name, long ping, Map<String, Tristate> permissions, List<String> replies) {
        return (Player) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {Player.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getUsername" -> name;
                case "getUniqueId" -> new java.util.UUID(0, name.hashCode());
                case "getPing" -> ping;
                case "getPermissionValue" -> permissions.getOrDefault((String) args[0], Tristate.UNDEFINED);
                case "hasPermission" -> permissions.get((String) args[0]) == Tristate.TRUE;
                case "sendMessage" -> {
                    replies.add(PlainTextComponentSerializer.plainText().serialize((Component) args[0]));
                    yield null;
                }
                default -> null;
            }
        );
    }

    @Test
    void rttIsOpenToAllPlayersButShowsMoreOnlyWithPermission() {
        List<String> replies = new ArrayList<>();
        Player alex = createPlayer("Alex", 58, Map.of(), replies);
        AtomicInteger enumerations = new AtomicInteger();
        Player joining = createPlayer("Joining", -1, Map.of(), replies);
        ProxyServer proxyServer = (ProxyServer) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {ProxyServer.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getPlayer" -> "alex".equalsIgnoreCase((String) args[0])
                    ? java.util.Optional.of(alex) : java.util.Optional.empty();
                case "getAllPlayers" -> {
                    enumerations.incrementAndGet();
                    yield List.of(joining, alex);
                }
                default -> null;
            }
        );
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(null, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(bootstrap);
        try (WireGuardCommandHandler handler = new WireGuardCommandHandler(bootstrap, support.manager(), Runnable::run)) {
            VelocityRttCommand command = new VelocityRttCommand(proxyServer, handler.rtt(), bootstrap.logger());

            assertTrue(command.hasPermission(invocation(alex)));
            command.execute(invocation(alex));
            command.execute(invocation(joining));
            command.execute(invocation(alex, "Joining"));
            assertEquals(List.of(
                "Your RTT: 58 ms",
                "Your RTT: unavailable (try again soon)",
                "No permission to check other players."
            ), replies);
            assertEquals(List.of(), command.suggest(invocation(alex, "")));
            assertEquals(0, enumerations.get(), "collected the players for nothing");

            Player denied = createPlayer("Denied", 1, Map.of("wireguard.rtt", Tristate.FALSE), replies);
            assertFalse(command.hasPermission(invocation(denied)));

            replies.clear();
            Player helper = createPlayer("Helper", 7, Map.of("wireguard.rtt.others", Tristate.TRUE), replies);
            command.execute(invocation(helper, "alex"));
            command.execute(invocation(helper));
            assertEquals(List.of("Alex's RTT: 58 ms", "Your RTT: 7 ms"), replies);
            assertEquals(List.of("Alex"), command.suggest(invocation(helper, "a")));

            for (String permission : List.of("wireguard.rtt.details", "wireguard.admin")) {
                replies.clear();
                command.execute(invocation(createPlayer("Op", 7, Map.of(permission, Tristate.TRUE), replies)));
                assertEquals(List.of(
                    "Your RTT: 7 ms", "  Path: client <-> proxy", "Tunnel RTT: unavailable", "  WireGuard is stopped"), replies);
            }

            replies.clear();
            CommandSource console = createCommandSource(SourceKind.CONSOLE, false, replies, null);
            assertTrue(command.hasPermission(invocation(console)));
            command.execute(invocation(console, "Alex"));
            assertEquals(List.of("Alex's RTT: 58 ms", "  Path: client <-> proxy"), replies);
        } finally {
            support.close();
        }
    }

    private enum SourceKind {
        GENERIC,
        PLAYER,
        CONSOLE
    }

    private static SimpleCommand.Invocation invocation(CommandSource source, String... args) {
        return invocationAs("wireguard", source, args);
    }

    private static SimpleCommand.Invocation invocationAs(String alias, CommandSource source, String... args) {
        return new SimpleCommand.Invocation() {
            @Override
            public CommandSource source() {
                return source;
            }

            @Override
            public String[] arguments() {
                return args;
            }

            @Override
            public String alias() {
                return alias;
            }
        };
    }

    private static CommandSource createCommandSource(
            SourceKind kind,
            boolean hasPermission,
            List<String> replies,
            RuntimeException permissionError) {
        Class<?>[] interfaces = switch (kind) {
            case CONSOLE -> new Class<?>[] {ConsoleCommandSource.class};
            case PLAYER -> new Class<?>[] {Player.class};
            case GENERIC -> new Class<?>[] {CommandSource.class};
        };
        return (CommandSource) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            interfaces,
            (proxy, method, args) -> switch (method.getName()) {
                case "hasPermission" -> {
                    if (permissionError != null) {
                        throw permissionError;
                    }
                    yield hasPermission && VelocityWireGuardCommand.ADMIN_PERMISSION.equals(args[0]);
                }
                case "getPermissionValue" -> hasPermission ? Tristate.TRUE : Tristate.FALSE;
                case "sendMessage" -> {
                    if (args != null && args.length > 0 && args[0] instanceof Component c) {
                        replies.add(PlainTextComponentSerializer.plainText().serialize(c));
                    }
                    yield null;
                }
                case "equals" -> proxy == args[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> "Fake" + kind.name();
                default -> null;
            }
        );
    }

    private static CommandSource createFailingSendMessageSource() {
        return (CommandSource) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {ConsoleCommandSource.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "hasPermission" -> true;
                case "getPermissionValue" -> Tristate.TRUE;
                case "sendMessage" -> throw new IllegalStateException("disconnected");
                case "equals" -> proxy == args[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> "FailingConsole";
                default -> null;
            }
        );
    }

    private enum RegisterFailure {
        NONE,
        BEFORE_NODES,
        AFTER_FIRST_NODE,
        AFTER_METADATA
    }

    /**
     * Mirrors Velocity's command manager: {@code register} adds every command node first and publishes
     * metadata afterwards, {@code hasCommand} looks at nodes, and {@code unregister(CommandMeta)} matches
     * published metadata by equality.
     */
    private static final class FakeCommandManager {
        final Set<String> commandNodes = new HashSet<>();
        final Map<String, CommandMeta> commandMetas = new HashMap<>();
        final List<String> registeredAliases = new ArrayList<>();
        final List<String> unregisteredAliases = new ArrayList<>();
        Command registeredCommand;
        int registerCalls;
        RegisterFailure failure = RegisterFailure.NONE;
        String unregisterFailureAlias;

        void registerForeign(String alias) {
            commandNodes.add(alias);
            commandMetas.put(alias, createMeta(List.of(alias)));
        }

        CommandManager proxy() {
            return (CommandManager) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandManager.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "hasCommand" -> {
                            return commandNodes.contains((String) args[0]);
                        }
                        case "getCommandMeta" -> {
                            return commandMetas.get((String) args[0]);
                        }
                        case "metaBuilder" -> {
                            return createMetaBuilder((String) args[0]);
                        }
                        case "register" -> register((CommandMeta) args[0], (Command) args[1]);
                        case "unregister" -> {
                            if (args[0] instanceof CommandMeta meta) {
                                for (String alias : meta.getAliases()) {
                                    if (meta.equals(commandMetas.get(alias))) {
                                        unregister(alias);
                                    }
                                }
                            } else {
                                unregister((String) args[0]);
                            }
                        }
                        default -> throw new UnsupportedOperationException(method.toString());
                    }
                    return null;
                }
            );
        }

        private void register(CommandMeta meta, Command command) {
            registerCalls++;
            failIf(RegisterFailure.BEFORE_NODES);
            for (String alias : meta.getAliases()) {
                commandNodes.add(alias);
                failIf(RegisterFailure.AFTER_FIRST_NODE);
            }
            for (String alias : meta.getAliases()) {
                commandMetas.put(alias, meta);
            }
            failIf(RegisterFailure.AFTER_METADATA);
            registeredCommand = command;
            registeredAliases.addAll(meta.getAliases());
        }

        private void unregister(String alias) {
            if (alias.equals(unregisterFailureAlias)) {
                throw new IllegalStateException("unregistration failed");
            }
            unregisteredAliases.add(alias);
            commandNodes.remove(alias);
            commandMetas.remove(alias);
        }

        private void failIf(RegisterFailure point) {
            if (failure == point) {
                failure = RegisterFailure.NONE; // Only the first command fails.
                throw new IllegalStateException("registration failed");
            }
        }

        static CommandMeta createMeta(List<String> aliases) {
            return (CommandMeta) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAliases" -> aliases;
                    case "equals" -> args[0] instanceof CommandMeta other && aliases.equals(other.getAliases());
                    case "hashCode" -> aliases.hashCode();
                    case "toString" -> "FakeMeta" + aliases;
                    default -> null;
                }
            );
        }

        private static CommandMeta.Builder createMetaBuilder(String primaryAlias) {
            List<String> aliases = new ArrayList<>(List.of(primaryAlias));
            return (CommandMeta.Builder) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.Builder.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "aliases" -> {
                        aliases.addAll(Arrays.asList((String[]) args[0]));
                        yield proxy;
                    }
                    case "build" -> createMeta(List.copyOf(aliases));
                    default -> proxy;
                }
            );
        }
    }

    private static ProxyServer createProxyServerProxy(CommandManager commandManager) {
        return (ProxyServer) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {ProxyServer.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "getCommandManager" -> commandManager;
                default -> null;
            }
        );
    }
}
