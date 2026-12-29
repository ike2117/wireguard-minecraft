package com.github.ike2117.wireguard.velocity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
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
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VelocityWireGuardBootstrapTest {

    @TempDir
    Path tempDir;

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
    void lifecycleRegistersCommandOnInitAndUnregistersMetaOnShutdown() {
        FakeCommandManager cm = new FakeCommandManager();
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityWireGuardBootstrap platformStub = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(platformStub);
        WireGuardCommandHandler handler = new WireGuardCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertTrue(cm.registeredCommand instanceof SimpleCommand);
        assertEquals(List.of("wireguard", "wg"), cm.registeredAliases);

        // Idempotent second initialize does not double-register.
        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(1, cm.registerCalls);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, support.manager().state());
        assertEquals(List.of("wireguard", "wg"), cm.unregisteredAliases);
        assertEquals(1, cm.unregisterMetaCalls);

        // Idempotent second shutdown does not double-unregister.
        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(1, cm.unregisterMetaCalls);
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
        assertEquals(List.of("wireguard", "wg"), cm.registeredAliases);
        lazy.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, lazy.support().manager().state());
        assertEquals(List.of("wireguard", "wg"), cm.unregisteredAliases);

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
        cm.existingCommands.add("wg");
        ProxyServer proxyServer = createProxyServerProxy(cm.proxy());

        VelocityWireGuardBootstrap platformStub = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(platformStub);
        WireGuardCommandHandler handler = new WireGuardCommandHandler(platformStub, support.manager(), Runnable::run);
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("wireguard"), cm.registeredAliases);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wireguard"), cm.unregisteredAliases);
        assertFalse(cm.unregisteredAliases.contains("wg"));

        FakeCommandManager cmBothTaken = new FakeCommandManager();
        cmBothTaken.existingCommands.add("wireguard");
        cmBothTaken.existingCommands.add("wg");
        VelocityWireGuardBootstrap skipped = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cmBothTaken.proxy()), null, tempDir
        );
        skipped.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(0, cmBothTaken.registerCalls);
        skipped.onProxyShutdown(new ProxyShutdownEvent());
    }

    @Test
    void commandRegistrationFallsBackToWgWhenOnlyPrimaryIsTaken() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.existingCommands.add("wireguard");
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertEquals(List.of("wg"), cm.registeredAliases);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(List.of("wg"), cm.unregisteredAliases);
        assertEquals(Set.of("wireguard"), cm.existingCommands, "The other plugin's command must survive");
    }

    @Test
    void failedCommandRegistrationIsNonFatalAndStillCleanedUpOnShutdown() {
        FakeCommandManager cm = new FakeCommandManager();
        cm.failAfterRegister = true;
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(
            createProxyServerProxy(cm.proxy()), null, tempDir
        );

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertNotNull(bootstrap.commandHandler());
        assertEquals(Set.of("wireguard", "wg"), cm.existingCommands);

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, bootstrap.support().manager().state());
        assertEquals(1, cm.unregisterMetaCalls);
        assertEquals(Set.of(), cm.existingCommands);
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
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("WireGuard [velocity]")));

            // 1. status
            adminReplies.clear();
            command.execute(invocation(adminSource, "status"));
            assertEquals(1, adminReplies.size());
            assertTrue(adminReplies.get(0).contains("WireGuard [velocity]"));

            // 2. start (placeholder config -> UNCONFIGURED gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "start"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("configuration incomplete")));

            // 3. reload (placeholder config -> halted gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "reload"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("halted gracefully")));

            // 4. restart (placeholder config -> stopped/not restarted gracefully)
            adminReplies.clear();
            command.execute(invocation(adminSource, "restart"));
            assertEquals(WireProxyState.UNCONFIGURED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("configuration incomplete")));

            // 5. stop
            adminReplies.clear();
            command.execute(invocation(adminSource, "stop"));
            assertEquals(WireProxyState.STOPPED, support.manager().state());
            assertTrue(adminReplies.stream().anyMatch(m -> m.contains("stopped")));

            // Unknown subcommand returns usage
            adminReplies.clear();
            command.execute(invocation(adminSource, "invalid"));
            assertEquals(List.of(WireGuardCommandHandler.USAGE), adminReplies);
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
                assertFalse(line.contains("WireGuard [velocity]"), "Warning log must not leak command output");
                assertFalse(line.contains("wireproxy.conf"), "Warning log must not leak config filenames");
            }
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
                return "wireguard";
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

    private static final class FakeCommandManager {
        final Set<String> existingCommands = new HashSet<>();
        final List<String> registeredAliases = new ArrayList<>();
        final List<String> unregisteredAliases = new ArrayList<>();
        Command registeredCommand;
        int registerCalls;
        int unregisterMetaCalls;
        boolean failAfterRegister;

        CommandManager proxy() {
            return (CommandManager) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandManager.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "hasCommand" -> args != null && args.length == 1
                        && existingCommands.contains(((String) args[0]).toLowerCase());
                    case "metaBuilder" -> {
                        List<String> aliases = new ArrayList<>();
                        if (args != null && args.length > 0 && args[0] instanceof String primary) {
                            aliases.add(primary);
                        }
                        yield createMetaBuilder(aliases);
                    }
                    case "register" -> {
                        if (args != null && args.length == 2
                                && args[0] instanceof CommandMeta meta
                                && args[1] instanceof Command cmd) {
                            registerCalls++;
                            registeredCommand = cmd;
                            registeredAliases.addAll(meta.getAliases());
                            for (String a : meta.getAliases()) {
                                existingCommands.add(a.toLowerCase());
                            }
                            if (failAfterRegister) {
                                throw new IllegalStateException("registration failed");
                            }
                        }
                        yield null;
                    }
                    case "unregister" -> {
                        if (args != null && args.length == 1) {
                            if (args[0] instanceof CommandMeta meta) {
                                unregisterMetaCalls++;
                                unregisteredAliases.addAll(meta.getAliases());
                                for (String a : meta.getAliases()) {
                                    existingCommands.remove(a.toLowerCase());
                                }
                            } else if (args[0] instanceof String alias) {
                                unregisteredAliases.add(alias);
                                existingCommands.remove(alias.toLowerCase());
                            }
                        }
                        yield null;
                    }
                    default -> null;
                }
            );
        }

        private static CommandMeta.Builder createMetaBuilder(List<String> aliases) {
            CommandMeta meta = (CommandMeta) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getAliases" -> List.copyOf(aliases);
                    default -> null;
                }
            );
            return (CommandMeta.Builder) Proxy.newProxyInstance(
                VelocityWireGuardBootstrapTest.class.getClassLoader(),
                new Class<?>[] {CommandMeta.Builder.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "aliases" -> {
                        if (args != null && args.length > 0 && args[0] instanceof String[] arr) {
                            aliases.addAll(Arrays.asList(arr));
                        }
                        yield proxy;
                    }
                    case "plugin" -> proxy;
                    case "build" -> meta;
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
