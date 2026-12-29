package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import com.mojang.brigadier.exceptions.CommandSyntaxException;
import com.mojang.brigadier.tree.CommandNode;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import net.minecraft.server.permissions.PermissionCheck;
import net.minecraft.server.permissions.PermissionProviderCheck;
import net.minecraft.server.permissions.PermissionSet;
import net.minecraft.server.permissions.PermissionSetSupplier;
import net.minecraft.server.permissions.Permissions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReflectiveBrigadierRegistrarTest {
    @TempDir
    Path tempDir;

    /** Mojang names (Forge 1.20.6+, NeoForge). */
    public record MojangSource(int level) {
        public boolean hasPermission(int required) {
            return level >= required;
        }
    }

    /** SRG names (Forge up to 1.20.4). */
    public record SrgSource(int level) {
        public boolean m_6761_(int required) {
            return level >= required;
        }
    }

    /** Fabric intermediary names. */
    public record IntermediarySource(int level) {
        public boolean method_9259(int required) {
            return level >= required;
        }
    }

    /** Permission sets (MC 1.21.11+). */
    public record PermissionSetSource(PermissionSet permissions) implements PermissionSetSupplier {}

    private static final PermissionSetSource GAMEMASTER =
        new PermissionSetSource(permission -> permission == Permissions.COMMANDS_GAMEMASTER);
    private static final PermissionSetSource UNPRIVILEGED = new PermissionSetSource(permission -> false);

    /** Class loader for a Minecraft version that lacks the given permission API class. */
    private static ClassLoader minecraftWithout(String simpleName) {
        return new ClassLoader(ReflectiveBrigadierRegistrarTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (name.equals("net.minecraft.server.permissions." + simpleName)) {
                    throw new ClassNotFoundException(name);
                }
                return super.loadClass(name, resolve);
            }
        };
    }

    /** Registers as on Minecraft versions predating {@code PermissionProviderCheck}. */
    private static boolean registerLegacy(
        CommandDispatcher<Object> dispatcher,
        WireGuardCommandHandler handler,
        WireGuardLogger logger
    ) {
        return ReflectiveBrigadierRegistrar.register(
            dispatcher, handler, logger, minecraftWithout("PermissionProviderCheck"));
    }

    public record UnknownSource() {}

    public static final class FakeServer {
        final AtomicInteger executed = new AtomicInteger();

        public void execute(Runnable task) {
            executed.incrementAndGet();
            task.run();
        }
    }

    public static final class ServerBoundSource {
        private final int level;
        private final FakeServer server;

        ServerBoundSource(int level, FakeServer server) {
            this.level = level;
            this.server = server;
        }

        public boolean hasPermission(int required) {
            return level >= required;
        }

        public FakeServer getServer() {
            return server;
        }
    }

    private WireGuardPlatform testPlatform(List<String> infos, List<String> warns) {
        WireGuardLogger logger = new WireGuardLogger() {
            @Override
            public void info(String message) {
                infos.add(message);
            }

            @Override
            public void warn(String message) {
                warns.add(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                warns.add(message);
            }
        };
        return new WireGuardPlatform() {
            @Override
            public String platformName() {
                return "test-brig";
            }

            @Override
            public Path configDirectory() {
                return tempDir;
            }

            @Override
            public WireGuardLogger logger() {
                return logger;
            }
        };
    }

    @Test
    void checksOperatorLevelAcrossMappings() {
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(4)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(0)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(GAMEMASTER));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(UNPRIVILEGED));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new UnknownSource()));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(null));
    }

    @Test
    void registersGatedCommandsAndRechecksAuthorizationInsideExecutionCallback() throws Exception {
        List<String> infos = new ArrayList<>();
        List<String> warns = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, warns);
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        for (String command : new String[] { "wireguard", "wireguard status", "wg status" }) {
            infos.clear();
            assertEquals(1, dispatcher.execute(command, new MojangSource(2)));
            assertTrue(infos.get(0).contains("state=STOPPED"), infos.toString());
        }
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("wg stop", new MojangSource(1)));

        // Even if a caller invokes the subcommand's Command callback directly, bypassing requires(...),
        // the callback itself rechecks OP authorization and denies execution.
        var root = dispatcher.getRoot();
        var stopNode = root.getChild("wireguard").getChild("stop");
        infos.clear();
        CommandContext<Object> forgedContext = new CommandContext<>(
            new MojangSource(1),
            "wireguard stop",
            java.util.Map.of(),
            stopNode.getCommand(),
            root,
            List.of(),
            com.mojang.brigadier.context.StringRange.at(0),
            null,
            null,
            false
        );
        assertEquals(0, stopNode.getCommand().run(forgedContext));
        assertTrue(infos.stream().anyMatch(m -> m.contains("do not have permission")), infos.toString());

        // Feedback dispatches onto source.getServer().execute(...) when available
        FakeServer server = new FakeServer();
        infos.clear();
        assertEquals(1, dispatcher.execute("wireguard status", new ServerBoundSource(2, server)));
        assertTrue(server.executed.get() >= 1);

        // Brigadier compares and hashes nodes, which reaches the command proxies.
        assertFalse(root.getChild("wg").getChild("start").equals(root.getChild("wireguard").getChild("start")));
        assertEquals(root.getChild("wg").hashCode(), root.getChild("wg").hashCode());
    }

    @Test
    void usesPermissionProviderCheckRequirementWhenMinecraftHasIt() throws Exception {
        List<String> infos = new ArrayList<>();
        List<String> warns = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, warns);
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));
        assertTrue(warns.isEmpty(), warns.toString());

        // MC 26.4.1 validates every node in the tree, not only the roots.
        PermissionProviderCheck<?> expected =
            new PermissionProviderCheck<>(new PermissionCheck.Require(Permissions.COMMANDS_GAMEMASTER));
        for (String rootName : new String[] { "wireguard", "wg" }) {
            CommandNode<Object> root = dispatcher.getRoot().getChild(rootName);
            assertEquals(expected, root.getRequirement());
            assertEquals(WireGuardCommandHandler.SUBCOMMANDS.size(), root.getChildren().size());
            for (CommandNode<Object> child : root.getChildren()) {
                assertEquals(expected, child.getRequirement());
            }
        }

        assertEquals(1, dispatcher.execute("wg status", GAMEMASTER));
        assertTrue(infos.get(0).contains("state=STOPPED"), infos.toString());
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("wireguard", UNPRIVILEGED));
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("wg stop", UNPRIVILEGED));

        // The callback rechecks authorization even when requires(...) is bypassed.
        infos.clear();
        var stop = dispatcher.getRoot().getChild("wg").getChild("stop").getCommand();
        assertEquals(0, stop.run(new CommandContext<>(
            UNPRIVILEGED, "wg stop", java.util.Map.of(), stop, dispatcher.getRoot(), List.of(),
            com.mojang.brigadier.context.StringRange.at(0), null, null, false)));
        assertEquals(List.of("You do not have permission to manage WireGuard."), infos);
    }

    @Test
    void registersNothingWhenPermissionProviderCheckCannotBeBuilt() {
        for (String missing : new String[] { "Permissions", "Permission", "PermissionCheck", "PermissionCheck$Require" }) {
            List<String> warns = new ArrayList<>();
            WireGuardPlatform platform = testPlatform(new ArrayList<>(), warns);
            WireGuardCommandHandler handler =
                new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
            CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();

            assertFalse(ReflectiveBrigadierRegistrar.register(
                dispatcher, handler, platform.logger(), minecraftWithout(missing)));
            assertTrue(dispatcher.getRoot().getChildren().isEmpty());
            assertEquals(1, warns.size(), warns.toString());
        }
    }

    @Test
    void skipsPreExistingCommandAliasInsteadOfMergingIntoWeakerNode() throws Exception {
        List<String> infos = new ArrayList<>();
        List<String> warns = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, warns);
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();

        // Simulate WorldGuard or another plugin already owning /wg with a permissive predicate.
        dispatcher.register(LiteralArgumentBuilder.literal("wg").requires(s -> true).executes(ctx -> 99));

        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));
        assertTrue(warns.stream().anyMatch(w -> w.contains("'/wg'")), warns.toString());

        // /wg must NOT have received WireGuard subcommands
        assertNull(dispatcher.getRoot().getChild("wg").getChild("stop"));
        assertEquals(99, dispatcher.execute("wg", new MojangSource(0)));

        // /wireguard must still be registered and properly gated
        assertEquals(1, dispatcher.execute("wireguard status", new MojangSource(2)));
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("wireguard status", new MojangSource(0)));
    }

    /** Source whose server getter and feedback method record the calling thread; {@code server} may be missing or broken. */
    public static final class FeedbackSource {
        final List<Thread> feedbackThreads = new CopyOnWriteArrayList<>();
        final List<Thread> getServerThreads = new CopyOnWriteArrayList<>();
        private final Object server;

        FeedbackSource(Object server) {
            this.server = server;
        }

        public boolean hasPermission(int required) {
            return true;
        }

        public Object getServer() {
            getServerThreads.add(Thread.currentThread());
            return server;
        }

        public void sendSuccess(Supplier<?> message, boolean broadcast) {
            feedbackThreads.add(Thread.currentThread());
        }
    }

    public static final class RejectingServer {
        public void execute(Runnable task) {
            throw new RejectedExecutionException("server stopped");
        }
    }

    public static final class QueueingServer {
        final List<Runnable> queue = new CopyOnWriteArrayList<>();

        public void execute(Runnable task) {
            queue.add(task);
        }
    }

    @Test
    void repliesThroughLoggerWhenServerExecutorIsUnavailable() throws Exception {
        List<String> infos = new CopyOnWriteArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, new CopyOnWriteArrayList<>());
        List<Thread> workers = new ArrayList<>();
        WireGuardCommandHandler handler = new WireGuardCommandHandler(platform, new WireProxyManager(platform), task -> {
            Thread worker = new Thread(task, "async-worker");
            workers.add(worker);
            worker.start();
        });
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        // No server, a server without execute(Runnable), a server refusing the task, and one running it on the worker.
        for (Object server : new Object[] { null, new Object(), new RejectingServer(), new FakeServer() }) {
            infos.clear();
            FeedbackSource source = new FeedbackSource(server);
            dispatcher.execute("wireguard stop", source);
            for (Thread worker : workers) {
                worker.join(5000);
            }
            assertTrue(source.feedbackThreads.isEmpty(), "Source must not be touched off the server thread");
            assertEquals(List.of(Thread.currentThread()), source.getServerThreads);
            assertFalse(infos.isEmpty());
        }

        // Control: the same source does receive feedback once the server thread runs the task.
        QueueingServer server = new QueueingServer();
        FeedbackSource source = new FeedbackSource(server);
        dispatcher.execute("wireguard stop", source);
        for (Thread worker : workers) {
            worker.join(5000);
        }
        assertEquals(List.of(Thread.currentThread()), source.getServerThreads);
        assertTrue(source.feedbackThreads.isEmpty());
        assertFalse(server.queue.isEmpty());
        server.queue.forEach(Runnable::run);
        assertTrue(source.feedbackThreads.stream().allMatch(Thread.currentThread()::equals));
        assertEquals(server.queue.size(), source.feedbackThreads.size());
    }
}
