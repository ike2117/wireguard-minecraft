package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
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
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import net.minecraft.commands.CommandSource;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.permissions.PermissionCheck;
import net.minecraft.server.permissions.PermissionProviderCheck;
import net.minecraft.server.permissions.PermissionSet;
import net.minecraft.server.permissions.PermissionSetSupplier;
import net.minecraft.server.permissions.Permissions;
import net.minecraft.server.rcon.RconConsoleSource;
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
            assertTrue(infos.get(0).contains(": stopped"), infos.toString());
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
        assertTrue(infos.get(0).contains(": stopped"), infos.toString());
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

    /** Mojang names of MC 1.20.2+ (NeoForge, Forge 1.20.6+, MC 26.4.1). */
    public static final class Mojang {
        public record Connection(int latency) {}

        public static final class Player {
            public final Connection connection = new Connection(42);
            private final int level;

            Player(int level) {
                this.level = level;
            }

            public Source createCommandSourceStack() {
                return new Source(level, true);
            }

            public UUID getUUID() {
                return new UUID(1, 1);
            }
        }

        public static final class Players {
            public Player getPlayerByName(String name) {
                return name.equalsIgnoreCase("Steve") ? new Player(0) : null;
            }

            public String[] getPlayerNamesArray() {
                return new String[] { "Steve", "Alex" };
            }
        }

        public static final class Server {
            public Players getPlayerList() {
                return new Players();
            }
        }

        public record Source(int level, boolean isPlayer) {
            public Player getPlayerOrException() {
                if (!isPlayer) {
                    throw new IllegalStateException("A player is required to run this command here");
                }
                return new Player(level);
            }

            public Server getServer() {
                return new Server();
            }

            public boolean hasPermission(int required) {
                return level >= required;
            }
        }
    }

    /** SRG names of MC 1.18.2, where the latency is a field of the player. */
    public static final class Srg {
        public static final class Connection {}

        public static final class Player {
            public final Connection f_8906_ = new Connection();
            public int f_8943_ = 42;
            private final int level;

            Player(int level) {
                this.level = level;
            }

            public Source m_20203_() {
                return new Source(level);
            }

            public UUID m_142081_() {
                return new UUID(1, 1);
            }
        }

        public static final class Players {
            public Player m_11255_(String name) {
                return name.equalsIgnoreCase("Steve") ? new Player(0) : null;
            }

            public String[] m_11291_() {
                return new String[] { "Steve", "Alex" };
            }
        }

        public static final class Server {
            public Players m_6846_() {
                return new Players();
            }
        }

        public record Source(int level) {
            public Player m_81375_() {
                return new Player(level);
            }

            public Server m_81377_() {
                return new Server();
            }

            public boolean m_6761_(int required) {
                return level >= required;
            }
        }
    }

    /** Intermediary names of MC 1.20.2+. */
    public static final class Intermediary {
        public static final class Connection {
            public int method_52405() {
                return 42;
            }
        }

        public static final class Player {
            public final Connection field_13987 = new Connection();
            private final int level;

            Player(int level) {
                this.level = level;
            }

            public Source method_5671() {
                return new Source(level);
            }

            public UUID method_5667() {
                return new UUID(1, 1);
            }
        }

        public static final class Players {
            public Player method_14566(String name) {
                return name.equalsIgnoreCase("Steve") ? new Player(0) : null;
            }

            public String[] method_14580() {
                return new String[] { "Steve", "Alex" };
            }
        }

        public static final class Server {
            public Players method_3760() {
                return new Players();
            }
        }

        public record Source(int level) {
            public Player method_9207() {
                return new Player(level);
            }

            public Server method_9211() {
                return new Server();
            }

            public boolean method_9259(int required) {
                return level >= required;
            }
        }
    }

    @Test
    void rttIsOpenToEveryoneAndItsArgumentToOperatorsAcrossMappings() throws Exception {
        List<String> infos = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, new ArrayList<>());
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));
        String tunnel = "Tunnel RTT: unavailable";
        String reason = "  WireGuard is stopped";

        for (Object[] sources : new Object[][] {
            { new Mojang.Source(0, true), new Mojang.Source(2, true) },
            { new Srg.Source(0), new Srg.Source(2) },
            { new Intermediary.Source(0), new Intermediary.Source(2) }
        }) {
            infos.clear();
            dispatcher.execute("rtt", sources[0]);
            assertEquals(List.of("Your RTT: 42 ms"), infos);
            assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("rtt Steve", sources[0]));
            assertEquals(List.of(), suggestions(dispatcher, sources[0]));

            infos.clear();
            dispatcher.execute("rtt", sources[1]);
            dispatcher.execute("rtt steve", sources[1]);
            dispatcher.execute("rtt Nobody", sources[1]);
            assertEquals(
                List.of("Your RTT: 42 ms", tunnel, reason, "Steve's RTT: 42 ms", "That player is not online."), infos);
            assertEquals(List.of("Alex", "Steve"), suggestions(dispatcher, sources[1]));
        }

        infos.clear();
        dispatcher.execute("rtt", new Mojang.Source(4, false)); // console
        assertEquals(List.of("Usage: /rtt <player>", tunnel, reason), infos);
    }

    /** A source on a server with the game rule {@code sendCommandFeedback} turned off. */
    public static final class SilencedSource {
        private final CommandSource source;
        private final boolean silent;
        private final int playerLevel;
        final List<Object> executingPlayer = new ArrayList<>();

        SilencedSource(CommandSource source, boolean silent, int playerLevel) {
            this.source = source;
            this.silent = silent;
            this.playerLevel = playerLevel;
        }

        public Mojang.Player getPlayerOrException() {
            return new Mojang.Player(playerLevel);
        }

        public FakeServer getServer() {
            return new FakeServer();
        }

        public boolean hasPermission(int required) {
            return true;
        }

        public void sendSuccess(Supplier<?> message, boolean broadcast) {
            // Minecraft drops the message.
        }

        /** With {@code /execute as}, this is not who runs the command. */
        public void sendSystemMessage(Component message) {
            executingPlayer.add(message);
        }
    }

    @Test
    void rttRepliesWithoutCommandFeedbackAndOnlyToWhoeverRunsIt() throws Exception {
        List<String> infos = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, new ArrayList<>());
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        List<Component> received = new ArrayList<>();
        SilencedSource source = new SilencedSource(ServerPlayer.commandSource(received::add), false, 2);
        dispatcher.execute("rtt", source);
        assertEquals(List.of(
            Component.literal("Your RTT: 42 ms"),
            Component.literal("Tunnel RTT: unavailable"),
            Component.literal("  WireGuard is stopped")
        ), received);
        received.clear();
        for (String command : new String[] { "wireguard status", "wireguard rtt", "wireguard stop" }) {
            dispatcher.execute(command, source);
        }
        assertEquals(List.of(
            Component.literal("WireGuard (test-brig): stopped"),
            Component.literal("Tunnel RTT: unavailable"),
            Component.literal("  WireGuard is stopped"),
            Component.literal("WireGuard is already stopped.")
        ), received);
        assertEquals(List.of(), source.executingPlayer);
        assertEquals(List.of(), infos);

        // A function that rewards an advancement: the permissions of an operator, but no output.
        received.clear();
        SilencedSource silent = new SilencedSource(ServerPlayer.commandSource(received::add), true, 2);
        dispatcher.execute("rtt", silent);
        dispatcher.execute("rtt Steve", silent);
        dispatcher.execute("wireguard status", silent);
        dispatcher.execute("wireguard rtt", silent);
        assertEquals(List.of(), received);
        assertEquals(List.of(), silent.executingPlayer);
        assertEquals(List.of(), infos);
    }

    @Test
    void onlyPeopleAndTheConsoleGetRepliesWithoutCommandFeedback() throws Exception {
        List<String> infos = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, new ArrayList<>());
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        List<Component> received = new ArrayList<>();
        // Of any other class, like that of a command block, which shows its last output to others.
        SilencedSource commandBlock = new SilencedSource(received::add, false, 2);
        for (String command : new String[] { "rtt", "rtt Steve", "wireguard status", "wireguard rtt" }) {
            dispatcher.execute(command, commandBlock);
        }
        assertEquals(List.of(), received);
        assertEquals(List.of(), infos);

        MinecraftServer console = new MinecraftServer() {
            @Override
            public void sendSystemMessage(Component message) {
                received.add(message);
            }
        };
        dispatcher.execute("wireguard status", new SilencedSource(console, false, 2));
        assertEquals(List.of(Component.literal("WireGuard (test-brig): stopped")), received);
    }

    @Test
    void rttShowsNoMoreThanThePlayerMaySeeEvenIfTheSourceMayDoMore() throws Exception {
        WireGuardPlatform platform = testPlatform(new ArrayList<>(), new ArrayList<>());
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        List<Component> received = new ArrayList<>();
        SilencedSource elevated = new SilencedSource(ServerPlayer.commandSource(received::add), false, 0);
        dispatcher.execute("rtt", elevated);
        assertEquals(List.of(Component.literal("Your RTT: 42 ms")), received);
        received.clear();
        dispatcher.execute("rtt Steve", elevated);
        assertEquals(1, received.size());
        assertFalse(received.toString().contains("42 ms"), received.toString());
        assertEquals(List.of(), suggestions(dispatcher, elevated));
    }

    public static final class RconSource {
        private final RconConsoleSource source = new RconConsoleSource();
        private final boolean silent;
        private final QueueingServer server = new QueueingServer();

        RconSource(boolean silent) {
            this.silent = silent;
        }

        public Object getPlayerOrException() {
            throw new IllegalStateException("not a player");
        }

        /** Like Minecraft, runs submitted tasks only after the command. */
        public QueueingServer getServer() {
            return server;
        }

        public boolean hasPermission(int required) {
            return true;
        }

        public void sendSuccess(Supplier<?> message, boolean broadcast) {
            if (!silent) {
                source.sendSystemMessage((Component) message.get());
            }
        }
    }

    @Test
    void rconGetsOneResponseWithLinesAndNothingLater() throws Exception {
        List<String> infos = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(infos, new ArrayList<>());
        List<Runnable> queue = new ArrayList<>();
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), queue::add);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(registerLegacy(dispatcher, handler, platform.logger()));

        RconSource rcon = new RconSource(false);
        dispatcher.execute("wireguard rtt", rcon);
        assertEquals("Tunnel RTT: unavailable\n  WireGuard is stopped\n", rcon.source.getCommandResponse());
        rcon.source.prepareForCommand();
        dispatcher.execute("rtt", rcon);
        assertEquals(
            "Usage: /rtt <player>\nTunnel RTT: unavailable\n  WireGuard is stopped\n", rcon.source.getCommandResponse());

        rcon.source.prepareForCommand();
        dispatcher.execute("wireguard stop", rcon);
        assertEquals(SingleResponse.MAY_CONTINUE + "\n", rcon.source.getCommandResponse());
        rcon.source.prepareForCommand(); // for another command
        queue.forEach(Runnable::run);
        rcon.server.queue.forEach(Runnable::run);
        assertEquals("", rcon.source.getCommandResponse());
        assertEquals(List.of("WireGuard is already stopped."), infos);

        RconSource silent = new RconSource(true);
        dispatcher.execute("wireguard rtt", silent);
        assertEquals("", silent.source.getCommandResponse());
    }

    private static List<String> suggestions(CommandDispatcher<Object> dispatcher, Object source) throws Exception {
        return dispatcher.getCompletionSuggestions(dispatcher.parse("rtt ", source)).get().getList().stream()
            .map(suggestion -> suggestion.getText()).toList();
    }

    @Test
    void rttUsesRequirementsThatMinecraftAcceptsAndIsSkippedWhenTaken() {
        List<String> warns = new ArrayList<>();
        WireGuardPlatform platform = testPlatform(new ArrayList<>(), warns);
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, platform.logger()));
        CommandNode<Object> rtt = dispatcher.getRoot().getChild("rtt");
        // MC 26.4.1 compares with this instance.
        assertSame(LiteralArgumentBuilder.literal("x").getRequirement(), rtt.getRequirement());
        assertEquals(
            new PermissionProviderCheck<>(new PermissionCheck.Require(Permissions.COMMANDS_GAMEMASTER)),
            rtt.getChild("player").getRequirement()
        );

        CommandDispatcher<Object> taken = new CommandDispatcher<>();
        taken.register(LiteralArgumentBuilder.literal("rtt").executes(ctx -> 99));
        assertTrue(ReflectiveBrigadierRegistrar.register(taken, handler, platform.logger()));
        assertNull(taken.getRoot().getChild("rtt").getChild("player"));
        assertEquals(List.of("Skipping Brigadier command '/rtt' because another mod/plugin already registered it."), warns);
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
