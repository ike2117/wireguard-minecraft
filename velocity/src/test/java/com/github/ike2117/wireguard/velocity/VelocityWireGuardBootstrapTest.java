package com.github.ike2117.wireguard.velocity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyState;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.velocitypowered.api.command.Command;
import com.velocitypowered.api.command.CommandManager;
import com.velocitypowered.api.command.CommandMeta;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.permission.Tristate;
import com.velocitypowered.api.proxy.ConsoleCommandSource;
import com.velocitypowered.api.proxy.ProxyServer;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class VelocityWireGuardBootstrapTest {

    @TempDir
    Path tempDir;

    @Test
    void descriptorMatchesVelocitySpec() throws Exception {
        try (InputStream in = VelocityWireGuardBootstrap.class.getClassLoader()
                .getResourceAsStream("velocity-plugin.json")) {
            assertNotNull(in, "velocity-plugin.json must be on the classpath");
            JsonObject json = JsonParser.parseReader(new InputStreamReader(in, StandardCharsets.UTF_8))
                .getAsJsonObject();
            assertEquals("wireguard_minecraft", json.get("id").getAsString());
            assertEquals("WireGuard Minecraft", json.get("name").getAsString());
            assertFalse(json.get("version").getAsString().isBlank());
            assertFalse(json.get("description").getAsString().isBlank());
            JsonArray authors = json.getAsJsonArray("authors");
            assertNotNull(authors);
            assertFalse(authors.isEmpty());
            assertEquals(VelocityWireGuardBootstrap.class.getName(), json.get("main").getAsString());
        }
    }

    @Test
    void platformMetadataAndDefaultConfigDirFallback() {
        VelocityWireGuardBootstrap withDir = new VelocityWireGuardBootstrap(null, null, tempDir);
        assertEquals("velocity", withDir.platformName());
        assertEquals(tempDir, withDir.configDirectory());
        assertNotNull(withDir.logger());

        VelocityWireGuardBootstrap withNullDir = new VelocityWireGuardBootstrap(null, null, null);
        assertEquals(Path.of("plugins", "wireguard-minecraft"), withNullDir.configDirectory());
    }

    @Test
    void lifecycleRegistersCommandOnInitAndUnregistersOnShutdown() {
        List<String> registeredAliases = new ArrayList<>();
        List<String> unregisteredAliases = new ArrayList<>();
        Command[] registeredCommand = new Command[1];
        List<String> capturedAliases = new ArrayList<>();

        CommandMeta.Builder metaBuilder = createMetaBuilderProxy(capturedAliases);
        CommandManager commandManager = createCommandManagerProxy(
            metaBuilder, registeredAliases, unregisteredAliases, registeredCommand, capturedAliases
        );
        ProxyServer proxyServer = createProxyServerProxy(commandManager);

        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(bootstrap);
        WireGuardCommandHandler handler = new WireGuardCommandHandler(bootstrap, support.manager(), Runnable::run);
        bootstrap = new VelocityWireGuardBootstrap(proxyServer, null, tempDir, support, handler);

        bootstrap.onProxyInitialize(new ProxyInitializeEvent());
        assertTrue(registeredCommand[0] instanceof SimpleCommand);
        assertTrue(registeredAliases.contains("wireguard"));
        assertTrue(registeredAliases.contains("wg"));

        bootstrap.onProxyShutdown(new ProxyShutdownEvent());
        assertEquals(WireProxyState.STOPPED, support.manager().state());
        assertTrue(unregisteredAliases.contains("wireguard"));
        assertTrue(unregisteredAliases.contains("wg"));
    }

    @Test
    void authorizationFailsClosedAndAllowsConsoleAndPermissionedSources() {
        assertFalse(VelocityWireGuardCommand.isAuthorized(null));

        CommandSource unprivileged = createCommandSource(false, false, new ArrayList<>(), null);
        assertFalse(VelocityWireGuardCommand.isAuthorized(unprivileged));

        CommandSource throwing = createCommandSource(false, false, new ArrayList<>(), new RuntimeException("boom"));
        assertFalse(VelocityWireGuardCommand.isAuthorized(throwing));

        CommandSource admin = createCommandSource(false, true, new ArrayList<>(), null);
        assertTrue(VelocityWireGuardCommand.isAuthorized(admin));

        CommandSource console = createCommandSource(true, false, new ArrayList<>(), null);
        assertTrue(VelocityWireGuardCommand.isAuthorized(console));
    }

    @Test
    void commandExecutesSubcommandsAndTabCompletes() {
        VelocityWireGuardBootstrap bootstrap = new VelocityWireGuardBootstrap(null, null, tempDir);
        WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(bootstrap);
        try (WireGuardCommandHandler handler = new WireGuardCommandHandler(bootstrap, support.manager(), Runnable::run)) {
            VelocityWireGuardCommand command = new VelocityWireGuardCommand(handler, bootstrap.logger());

            List<String> deniedReplies = new CopyOnWriteArrayList<>();
            CommandSource deniedSource = createCommandSource(false, false, deniedReplies, null);
            assertFalse(command.hasPermission(invocation(deniedSource, "status")));
            assertEquals(List.of(), command.suggest(invocation(deniedSource, "")));
            command.execute(invocation(deniedSource, "status"));
            assertEquals(1, deniedReplies.size());
            assertTrue(deniedReplies.get(0).toLowerCase().contains("permission"));

            List<String> adminReplies = new CopyOnWriteArrayList<>();
            CommandSource adminSource = createCommandSource(false, true, adminReplies, null);
            assertTrue(command.hasPermission(invocation(adminSource, "status")));
            assertEquals(WireGuardCommandHandler.SUBCOMMANDS, command.suggest(invocation(adminSource)));
            assertEquals(List.of("restart", "reload"), command.suggest(invocation(adminSource, "re")));
            assertEquals(List.of(), command.suggest(invocation(adminSource, "status", "extra")));

            command.execute(invocation(adminSource, "status"));
            assertEquals(1, adminReplies.size());
            assertTrue(adminReplies.get(0).contains("WireGuard [velocity]"));

            command.execute(invocation(adminSource, "invalid"));
            assertEquals(2, adminReplies.size());
            assertTrue(adminReplies.get(1).contains("Usage: /wireguard"));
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
            assertFalse(warnLogs.isEmpty());
            for (String line : warnLogs) {
                assertFalse(line.contains(tempDir.toString()), "Warning log must not leak config paths");
                assertFalse(line.contains("WireGuard [velocity]"), "Warning log must not leak command output");
            }
        } finally {
            support.close();
        }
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
            boolean console,
            boolean hasPermission,
            List<String> replies,
            RuntimeException permissionError) {
        Class<?>[] interfaces = console
            ? new Class<?>[] {ConsoleCommandSource.class}
            : new Class<?>[] {CommandSource.class};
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
                case "toString" -> console ? "FakeConsole" : "FakeSource";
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

    private static CommandMeta.Builder createMetaBuilderProxy(List<String> aliases) {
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

    private static CommandManager createCommandManagerProxy(
            CommandMeta.Builder metaBuilder,
            List<String> registeredAliases,
            List<String> unregisteredAliases,
            Command[] registeredCommand,
            List<String> builderAliases) {
        return (CommandManager) Proxy.newProxyInstance(
            VelocityWireGuardBootstrapTest.class.getClassLoader(),
            new Class<?>[] {CommandManager.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "metaBuilder" -> {
                    builderAliases.clear();
                    if (args != null && args.length > 0 && args[0] instanceof String primary) {
                        builderAliases.add(primary);
                    }
                    yield metaBuilder;
                }
                case "register" -> {
                    if (args != null && args.length == 2 && args[1] instanceof Command cmd) {
                        registeredCommand[0] = cmd;
                        registeredAliases.addAll(builderAliases);
                    }
                    yield null;
                }
                case "unregister" -> {
                    if (args != null && args.length == 1 && args[0] instanceof String alias) {
                        unregisteredAliases.add(alias);
                    }
                    yield null;
                }
                default -> null;
            }
        );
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
