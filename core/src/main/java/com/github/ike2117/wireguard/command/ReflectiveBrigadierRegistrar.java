package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.platform.PublicReflection;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Zero-NMS reflective Brigadier command registrar for Fabric, Forge, and NeoForge.
 *
 * <p>Registers {@code /wireguard <start|stop|restart|status|reload|rtt>} and alias {@code /wg}
 * gated to console or OP level {@code >= 2}, and {@code /rtt} for everyone, whose argument is gated.
 * Skips any command name already registered by another mod/plugin (never merging into a weaker node), and
 * rechecks OP/console authorization inside every execution callback in addition to the root
 * {@code requires(...)} predicate.
 */
public final class ReflectiveBrigadierRegistrar {
    private static final int REQUIRED_OP_LEVEL = 2;
    private static final String PLAYER_ARGUMENT = "player";
    // Who gets the replies to a command, by Mojang (also in SRG), Intermediary and Yarn names.
    private static final List<String> PLAYER_CLASSES = List.of(
        "net.minecraft.server.level.ServerPlayer",
        "net.minecraft.class_3222",
        "net.minecraft.server.network.ServerPlayerEntity"
    );
    private static final List<String> CONSOLE_CLASSES = List.of("net.minecraft.server.MinecraftServer");
    private static final List<String> RCON_CLASSES = List.of(
        "net.minecraft.server.rcon.RconConsoleSource",
        "net.minecraft.class_3350",
        "net.minecraft.server.rcon.RconCommandOutput"
    );

    private ReflectiveBrigadierRegistrar() {}

    /**
     * Reflectively registers {@code /wireguard}, {@code /wg} and {@code /rtt} onto a Brigadier {@code CommandDispatcher},
     * skipping any root literal that already exists on the dispatcher.
     *
     * @return {@code true} if at least one root command was registered; {@code false} otherwise.
     */
    public static boolean register(Object dispatcher, WireGuardCommandHandler handler, WireGuardLogger logger) {
        // Not the dispatcher's loader: on Forge/NeoForge, Brigadier's module layer need not see Minecraft's classes.
        return register(dispatcher, handler, logger, ReflectiveBrigadierRegistrar.class.getClassLoader());
    }

    static boolean register(
        Object dispatcher,
        WireGuardCommandHandler handler,
        WireGuardLogger logger,
        ClassLoader minecraftLoader
    ) {
        if (dispatcher == null) {
            return false;
        }
        try {
            ClassLoader cl = dispatcher.getClass().getClassLoader();
            Class<?> literalBuilderClass = Class.forName("com.mojang.brigadier.builder.LiteralArgumentBuilder", true, cl);
            Class<?> argBuilderClass = Class.forName("com.mojang.brigadier.builder.ArgumentBuilder", true, cl);
            Class<?> commandClass = Class.forName("com.mojang.brigadier.Command", true, cl);

            Method literalMethod = literalBuilderClass.getMethod("literal", String.class);
            Method requiresMethod = argBuilderClass.getMethod("requires", Predicate.class);
            Method thenMethod = argBuilderClass.getMethod("then", argBuilderClass);
            Method executesMethod = argBuilderClass.getMethod("executes", commandClass);
            Method registerMethod = dispatcher.getClass().getMethod("register", literalBuilderClass);

            Object rootNode = dispatcher.getClass().getMethod("getRoot").invoke(dispatcher);
            Method getChildMethod = rootNode.getClass().getMethod("getChild", String.class);

            Predicate<?> opOrConsoleCheck = createRequirement(minecraftLoader);

            int registered = 0;
            for (String rootName : new String[] { "wireguard", "wg", "rtt" }) {
                if (getChildMethod.invoke(rootNode, rootName) != null) {
                    logger.warn(
                        "Skipping Brigadier command '/" + rootName
                            + "' because another mod/plugin already registered it."
                    );
                    continue;
                }
                if (rootName.equals("rtt")) {
                    Object root = literalMethod.invoke(null, rootName);
                    // No requires(...): MC 26.4.1 refuses a predicate of our own, but accepts Brigadier's default.
                    executesMethod.invoke(root, createRttProxy(commandClass, handler.rtt(), false, logger));
                    thenMethod.invoke(root, createPlayerArgument(
                        cl, requiresMethod, opOrConsoleCheck, executesMethod,
                        createRttProxy(commandClass, handler.rtt(), true, logger)
                    ));
                    registerMethod.invoke(dispatcher, root);
                    registered++;
                    continue;
                }

                Object root = literalMethod.invoke(null, rootName);
                requiresMethod.invoke(root, opOrConsoleCheck);
                executesMethod.invoke(root, createCommandProxy(commandClass, handler, "status", logger));

                for (String sub : WireGuardCommandHandler.SUBCOMMANDS) {
                    Object child = literalMethod.invoke(null, sub);
                    requiresMethod.invoke(child, opOrConsoleCheck);
                    executesMethod.invoke(child, createCommandProxy(commandClass, handler, sub, logger));
                    thenMethod.invoke(root, child);
                }
                registerMethod.invoke(dispatcher, root);
                registered++;
            }
            return registered > 0;
        } catch (Throwable t) {
            logger.warn("Could not register Brigadier /wireguard and /rtt commands reflectively: " + PublicReflection.describe(t));
            return false;
        }
    }

    /**
     * Creates the {@code requires(...)} predicate. MC 26.4.1 refuses to start with any predicate other than its own
     * {@code PermissionProviderCheck}, so that type is used wherever it exists under its Mojang name (MC 1.21.11+);
     * versions without it (or with it obfuscated) accept arbitrary predicates.
     *
     * @throws ReflectiveOperationException if the type exists but cannot be built. Callers must then not register
     *     anything: a plain predicate could crash the server, and a weaker check would expose the commands.
     */
    private static Predicate<?> createRequirement(ClassLoader minecraftLoader) throws ReflectiveOperationException {
        String pkg = "net.minecraft.server.permissions.";
        Class<?> providerCheckClass;
        try {
            providerCheckClass = Class.forName(pkg + "PermissionProviderCheck", true, minecraftLoader);
        } catch (ClassNotFoundException e) {
            return ReflectiveBrigadierRegistrar::hasOperatorPermission;
        }
        // new PermissionProviderCheck<>(new PermissionCheck.Require(Permissions.COMMANDS_GAMEMASTER))
        Object gamemaster = Class.forName(pkg + "Permissions", true, minecraftLoader)
            .getField("COMMANDS_GAMEMASTER").get(null);
        Object require = Class.forName(pkg + "PermissionCheck$Require", true, minecraftLoader)
            .getConstructor(Class.forName(pkg + "Permission", true, minecraftLoader))
            .newInstance(gamemaster);
        return (Predicate<?>) providerCheckClass
            .getConstructor(Class.forName(pkg + "PermissionCheck", true, minecraftLoader))
            .newInstance(require);
    }

    private static Object createCommandProxy(
        Class<?> commandClass,
        WireGuardCommandHandler handler,
        String subcommand,
        WireGuardLogger logger
    ) {
        return PublicReflection.proxy(commandClass, (proxy, method, args) -> {
            if ("run".equals(method.getName()) && args != null && args.length == 1) {
                Object context = args[0];
                Object source = context.getClass().getMethod("getSource").invoke(context);
                boolean operator = hasOperatorPermission(source);
                respond(source, logger, reply -> {
                    if (operator) {
                        return handler.execute(new String[] { subcommand }, reply);
                    }
                    reply.accept("You do not have permission to manage WireGuard.");
                    return CompletableFuture.completedFuture(null);
                });
                return operator ? 1 : 0;
            }
            return 0;
        });
    }

    /** Builds the {@code <player>} argument of {@code /rtt}, which is hidden from players who may not use it. */
    private static Object createPlayerArgument(
        ClassLoader brigadier,
        Method requires,
        Predicate<?> opOrConsoleCheck,
        Method executes,
        Object command
    ) throws ReflectiveOperationException {
        Object word = Class.forName("com.mojang.brigadier.arguments.StringArgumentType", true, brigadier)
            .getMethod("word").invoke(null);
        Class<?> builderClass = Class.forName(
            "com.mojang.brigadier.builder.RequiredArgumentBuilder", true, brigadier);
        Class<?> providerClass = Class.forName("com.mojang.brigadier.suggestion.SuggestionProvider", true, brigadier);
        Object argument = builderClass.getMethod(
            "argument", String.class, Class.forName("com.mojang.brigadier.arguments.ArgumentType", true, brigadier)
        ).invoke(null, PLAYER_ARGUMENT, word);
        requires.invoke(argument, opOrConsoleCheck);
        executes.invoke(argument, command);
        builderClass.getMethod("suggests", providerClass).invoke(
            argument,
            PublicReflection.proxy(providerClass, (proxy, method, args) -> {
                Object source = args[0].getClass().getMethod("getSource").invoke(args[0]);
                Object suggestions = args[1];
                String typed = (String) suggestions.getClass().getMethod("getRemaining").invoke(suggestions);
                for (String name : RttCommandHandler.tabComplete(
                    new String[] { typed }, mayCheckOthers(source), () -> MinecraftPlayers.onlineNames(source)
                )) {
                    suggestions.getClass().getMethod("suggest", String.class).invoke(suggestions, name);
                }
                return suggestions.getClass().getMethod("buildFuture").invoke(suggestions);
            })
        );
        return argument;
    }

    private static Object createRttProxy(
        Class<?> commandClass,
        RttCommandHandler handler,
        boolean hasArgument,
        WireGuardLogger logger
    ) {
        return PublicReflection.proxy(commandClass, (proxy, method, args) -> {
            Object context = args[0];
            Object source = context.getClass().getMethod("getSource").invoke(context);
            String[] arguments = hasArgument
                ? new String[] {
                    (String) context.getClass().getMethod("getArgument", String.class, Class.class)
                        .invoke(context, PLAYER_ARGUMENT, String.class)
                }
                : new String[0];
            boolean operator = mayCheckOthers(source);
            respond(source, logger, reply -> handler.execute(arguments, new RttCommandHandler.Caller() {
                @Override
                public RttCommandHandler.PlayerRtt self() {
                    return MinecraftPlayers.self(source);
                }

                @Override
                public RttCommandHandler.PlayerRtt find(String name) {
                    return MinecraftPlayers.find(source, name);
                }

                @Override
                public boolean mayCheckOthers() {
                    return operator;
                }

                @Override
                public boolean maySeeDetails() {
                    return operator;
                }

                @Override
                public void reply(String message) {
                    reply.accept(message);
                }
            }));
            return 1;
        });
    }

    /**
     * Whether {@code /rtt} may show more than the own RTT. Functions and {@code /execute as} can run a command as a
     * player with more permissions than that player has, so the player needs them as well.
     */
    private static boolean mayCheckOthers(Object source) {
        if (!hasOperatorPermission(source)) {
            return false;
        }
        try {
            Object player = MinecraftPlayers.player(source);
            return player == null || hasOperatorPermission(MinecraftPlayers.ownSource(player));
        } catch (ReflectiveOperationException e) {
            return false;
        }
    }

    /**
     * Reads players through their Mojang (Forge 1.20.6+, NeoForge, MC 26+), SRG (Forge up to 1.20.4), Intermediary
     * (Fabric runtime) and Yarn (Fabric dev) names, in this order. Only to be used on the server thread.
     */
    static final class MinecraftPlayers {
        private MinecraftPlayers() {}

        /** The player that runs the command, or {@code null} for the console, command blocks and the like. */
        static RttCommandHandler.PlayerRtt self(Object source) {
            try {
                Object player = player(source);
                return player == null ? null : read(player, "");
            } catch (ReflectiveOperationException e) {
                return null;
            }
        }

        /** @throws NoSuchMethodException if this Minecraft version is not known, so that there may be a player */
        static Object player(Object source) throws ReflectiveOperationException {
            try {
                return call(source, new String[] {
                    "getPlayerOrException", "m_81375_", "method_9207", "getPlayerOrThrow", "getPlayer"
                });
            } catch (InvocationTargetException e) {
                return null; // Minecraft throws if the source is not a player.
            }
        }

        /** The command source of what a player types, with the permissions of that player. */
        static Object ownSource(Object player) throws ReflectiveOperationException {
            // Intermediary has another name since MC 1.21.2.
            return call(player, new String[] {
                "createCommandSourceStack", "m_20203_", "method_5671", "method_64396", "getCommandSource"
            });
        }

        static RttCommandHandler.PlayerRtt find(Object source, String name) {
            try {
                Object player = call(
                    playerList(source),
                    new String[] { "getPlayerByName", "m_11255_", "method_14566", "getPlayer" },
                    name
                );
                // The lookup ignores case, so show the name as it is written.
                return player == null ? null : read(
                    player, onlineNames(source).stream().filter(name::equalsIgnoreCase).findFirst().orElse(name));
            } catch (ReflectiveOperationException e) {
                return null;
            }
        }

        static List<String> onlineNames(Object source) {
            try {
                return Arrays.asList((String[]) call(
                    playerList(source),
                    new String[] { "getPlayerNamesArray", "m_11291_", "method_14580", "getPlayerNames" }
                ));
            } catch (ReflectiveOperationException e) {
                return List.of();
            }
        }

        private static Object playerList(Object source) throws ReflectiveOperationException {
            Object server = call(source, new String[] { "getServer", "m_81377_", "method_9211" });
            return call(server, new String[] { "getPlayerList", "m_6846_", "method_3760", "getPlayerManager" });
        }

        private static RttCommandHandler.PlayerRtt read(Object player, String name) {
            long millis = RttCommandHandler.UNKNOWN;
            UUID id = null;
            try {
                millis = latency(player);
                // m_142081_ is the SRG name in MC 1.18.
                id = (UUID) call(
                    player, new String[] { "getUUID", "m_20148_", "m_142081_", "method_5667", "getUuid" });
            } catch (ReflectiveOperationException e) {
                // Shown as not available, or without the ping of Geyser.
            }
            return new RttCommandHandler.PlayerRtt(name, id, millis, null);
        }

        /** The average that Minecraft keeps of its keep-alives, in milliseconds. */
        private static int latency(Object player) throws ReflectiveOperationException {
            Object connection = field(
                player, new String[] { "connection", "f_8906_", "field_13987", "networkHandler" });
            try {
                // MC 1.20.2+
                return (int) call(
                    connection, new String[] { "latency", "m_293018_", "method_52405", "getLatency" });
            } catch (NoSuchMethodException e) {
                return (int) field(
                    player, new String[] { "latency", "f_8943_", "field_13967", "pingMilliseconds" });
            }
        }

        private static Object call(Object target, String[] names, String... args) throws ReflectiveOperationException {
            Class<?>[] types = new Class<?>[args.length];
            Arrays.fill(types, String.class);
            for (String name : names) {
                Method method;
                try {
                    method = PublicReflection.findMethod(target.getClass(), name, types);
                } catch (NoSuchMethodException e) {
                    continue;
                }
                return method.invoke(target, (Object[]) args);
            }
            throw new NoSuchMethodException(target.getClass().getName() + "#" + names[0]);
        }

        private static Object field(Object target, String[] names) throws ReflectiveOperationException {
            for (String name : names) {
                try {
                    return target.getClass().getField(name).get(target);
                } catch (NoSuchFieldException e) {
                    // Try the next mapping.
                }
            }
            throw new NoSuchFieldException(target.getClass().getName() + "#" + names[0]);
        }
    }

    /**
     * Checks OP level {@code >= 2} across Mojang (Forge 1.20.6+/NeoForge), SRG (Forge up to 1.20.4), Yarn (Fabric dev)
     * and Intermediary (Fabric runtime) names, including the permission-set API that replaced numeric levels in
     * MC 1.21.11. Fails closed ({@code false}) if no known permission method can be resolved.
     */
    static boolean hasOperatorPermission(Object source) {
        if (source == null) {
            return false;
        }
        String[] candidateMethods = {
            "hasPermission",       // Mojang mappings (Forge 1.20.6+ / NeoForge)
            "m_6761_",             // SRG (Forge 1.17-1.20.4 production runtime)
            "hasPermissionLevel",  // Fabric Yarn mappings
            "method_9259"          // Fabric Intermediary (ServerCommandSource#hasPermissionLevel)
        };
        for (String name : candidateMethods) {
            try {
                Method m = source.getClass().getMethod(name, int.class);
                return Boolean.TRUE.equals(m.invoke(source, REQUIRED_OP_LEVEL));
            } catch (NoSuchMethodException ignored) {
                // Try next mapping name
            } catch (Throwable ignored) {
                return false;
            }
        }
        // MC 1.21.11+: source.permissions().hasPermission(Permissions.COMMANDS_GAMEMASTER)
        return hasGamemasterPermission(
                source, "permissions", "net.minecraft.server.permissions.Permissions", "COMMANDS_GAMEMASTER")
            || hasGamemasterPermission(source, "method_75037", "net.minecraft.class_12099", "field_63210");
    }

    private static boolean hasGamemasterPermission(
        Object source,
        String permissionsMethod,
        String permissionsClass,
        String gamemasterField
    ) {
        try {
            Method accessor = source.getClass().getMethod(permissionsMethod);
            Object permissionSet = accessor.invoke(source);
            Object gamemaster = Class.forName(permissionsClass, true, source.getClass().getClassLoader())
                .getField(gamemasterField).get(null);
            // Resolve on the declared interface; the runtime permission set is typically a lambda.
            for (Method m : accessor.getReturnType().getMethods()) {
                if (m.getName().equals("hasPermission")
                    && m.getParameterCount() == 1
                    && m.getParameterTypes()[0].isInstance(gamemaster)) {
                    return Boolean.TRUE.equals(m.invoke(permissionSet, gamemaster));
                }
            }
        } catch (Throwable ignored) {
            // Not this Minecraft version; fail closed.
        }
        return false;
    }

    /**
     * Creates the reply channel for one command invocation. Must be called on the server thread: it captures the
     * server executor up front, because command sources are not thread-safe and replies may be sent from the async
     * command worker. Replies go to the platform logger whenever they cannot be delivered on the calling thread.
     */
    private static Consumer<String> createReply(Object source, WireGuardLogger logger) {
        Thread serverThread = Thread.currentThread();
        Consumer<Runnable> serverExecutor = resolveServerExecutor(source);
        if (serverExecutor == null) {
            return logger::info;
        }
        return message -> {
            Runnable deliver = () -> {
                // A stopped Minecraft server runs tasks inline on the submitting thread.
                if (Thread.currentThread() != serverThread) {
                    logger.info(message);
                    return;
                }
                deliver(source, message, logger);
            };
            try {
                serverExecutor.accept(deliver);
            } catch (Throwable t) {
                logger.info(message);
            }
        };
    }

    /**
     * Not as command feedback where somebody waits for the reply: a server can turn that off with a game rule, and then
     * these commands would seem to do nothing, even if they fail. Others keep to the rule, above all command blocks:
     * the last output of one in a minecart is sent to all players nearby.
     */
    private static void deliver(Object source, String message, WireGuardLogger logger) {
        try {
            if (isSilent(source) || !isPersonOrConsole(source) || !sendSystemMessage(source, message)) {
                sendFeedbackDirect(source, message, logger);
            }
        } catch (Throwable t) {
            logger.info(message);
        }
    }

    /** Runs a command with the kind of replies that its source can take. */
    private static void respond(
        Object source,
        WireGuardLogger logger,
        Function<Consumer<String>, CompletableFuture<?>> command
    ) {
        if (isRcon(source)) {
            // At once, since the server would only run a submitted task after it has taken the response.
            SingleResponse.run(message -> deliver(source, message + "\n", logger), logger::info, command);
        } else {
            command.apply(createReply(source, logger));
        }
    }

    private static boolean isRcon(Object source) {
        return recipientIsA(source, RCON_CLASSES);
    }

    private static boolean isPersonOrConsole(Object source) {
        return recipientIsA(source, PLAYER_CLASSES) || recipientIsA(source, CONSOLE_CLASSES) || isRcon(source);
    }

    /** Whether the replies to a source go to an instance of one of these classes, or of a class nested in one. */
    private static boolean recipientIsA(Object source, List<String> names) {
        try {
            Object recipient = recipientField(source).get(source);
            for (Class<?> type = recipient == null ? null : recipient.getClass(); type != null; type = type.getSuperclass()) {
                // The source of a player is an anonymous class in the one of the player since MC 1.21.2.
                if (names.contains(type.getName().replaceFirst("\\$.*", ""))) {
                    return true;
                }
            }
            return false;
        } catch (ReflectiveOperationException | RuntimeException e) {
            return false;
        }
    }

    /** Resolves {@code source.getServer().execute(Runnable)}, or returns {@code null} if it is unavailable. */
    private static Consumer<Runnable> resolveServerExecutor(Object source) {
        if (source == null) {
            return null;
        }
        for (String getter : new String[] { "getServer", "m_81377_", "method_9211" }) {
            try {
                Object server = source.getClass().getMethod(getter).invoke(source);
                if (server != null) {
                    Method execute = PublicReflection.findMethod(server.getClass(), "execute", Runnable.class);
                    return task -> {
                        try {
                            execute.invoke(server, task);
                        } catch (ReflectiveOperationException e) {
                            throw new IllegalStateException("Server executor did not accept the task", e);
                        }
                    };
                }
            } catch (Throwable ignored) {
                // Try next mapping or fall back to the logger.
            }
        }
        return null;
    }

    /**
     * Whether Minecraft suppresses all output of a source, as it does for functions that reward an advancement or run
     * on every tick. Those may have more permissions than the player that they run for. The normal feedback method
     * respects this by itself, so {@code true} if unknown.
     */
    private static boolean isSilent(Object source) {
        for (String name : new String[] { "silent", "f_81295_", "field_9823" }) {
            try {
                Field field = source.getClass().getDeclaredField(name);
                field.setAccessible(true);
                return field.getBoolean(source);
            } catch (NoSuchFieldException e) {
                // Try the next mapping.
            } catch (ReflectiveOperationException | RuntimeException e) {
                return true;
            }
        }
        return true;
    }

    /**
     * Sends to whoever runs the command, which is a private field. The public {@code sendSystemMessage} of the source
     * must not be used instead: with {@code /execute as <player>}, it sends to that player, who may not see everything
     * that the operator may.
     */
    static boolean sendSystemMessage(Object source, String message) {
        try {
            Field field = recipientField(source);
            Object text = createTextComponent(source.getClass().getClassLoader(), message);
            return text != null && sendSystemMessage(field.getType(), field.get(source), text);
        } catch (ReflectiveOperationException | RuntimeException e) {
            return false;
        }
    }

    private static Field recipientField(Object source) throws NoSuchFieldException {
        for (String name : new String[] { "source", "f_81288_", "field_9819", "output" }) {
            try {
                Field field = source.getClass().getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (NoSuchFieldException e) {
                // Try the next mapping.
            }
        }
        throw new NoSuchFieldException(source.getClass().getName() + "#source");
    }

    private static boolean sendSystemMessage(Class<?> commandSource, Object recipient, Object text)
        throws ReflectiveOperationException {
        // sendSystemMessage(Component) in MC 1.19+, sendMessage(Component, UUID) in MC 1.18
        List<String> names = List.of(
            "sendSystemMessage", "m_213846_", "method_43496", "sendMessage", "m_6352_", "method_9203");
        for (Method method : commandSource.getMethods()) {
            Class<?>[] types = method.getParameterTypes();
            if (names.contains(method.getName()) && types.length > 0 && types[0].isInstance(text)) {
                if (types.length == 1) {
                    method.invoke(recipient, text);
                    return true;
                }
                if (types.length == 2 && types[1] == UUID.class) {
                    method.invoke(recipient, text, new UUID(0, 0));
                    return true;
                }
            }
        }
        return false;
    }

    private static void sendFeedbackDirect(Object source, String message, WireGuardLogger logger) {
        if (source == null) {
            logger.info(message);
            return;
        }
        ClassLoader cl = source.getClass().getClassLoader();
        Object textComponent = createTextComponent(cl, message);
        if (textComponent != null) {
            // Mojang, SRG, Yarn and Intermediary names of sendSuccess(Supplier<Component>, boolean) (MC 1.20+)
            for (String name : new String[] { "sendSuccess", "m_288197_", "sendFeedback", "method_9226" }) {
                if (tryInvokeSupplierFeedback(source, name, textComponent)) {
                    return;
                }
            }
            // Same for sendSuccess(Component, boolean) (MC 1.18-1.19)
            for (String name : new String[] { "sendSuccess", "m_81354_", "sendFeedback", "method_9226" }) {
                if (tryInvokeDirectFeedback(source, name, textComponent)) {
                    return;
                }
            }
        }
        logger.info(message);
    }

    private static Object createTextComponent(ClassLoader cl, String message) {
        String[][] factories = {
            { "net.minecraft.network.chat.Component", "literal" },      // Mojang 1.19+
            { "net.minecraft.network.chat.Component", "m_237113_" },    // SRG 1.19-1.20.4
            { "net.minecraft.text.Text", "literal" },                   // Fabric Yarn 1.19+
            { "net.minecraft.class_2561", "method_43470" },             // Fabric Intermediary 1.19+
            { "net.minecraft.network.chat.TextComponent", "<init>" },   // Mojang/SRG 1.18
            { "net.minecraft.text.LiteralText", "<init>" },             // Fabric Yarn 1.18
            { "net.minecraft.class_2585", "<init>" }                    // Fabric Intermediary 1.18
        };
        for (String[] pair : factories) {
            try {
                Class<?> cls = Class.forName(pair[0], true, cl);
                if ("<init>".equals(pair[1])) {
                    return cls.getConstructor(String.class).newInstance(message);
                }
                Method m = cls.getMethod(pair[1], String.class);
                return m.invoke(null, message);
            } catch (Throwable ignored) {
                // Try next component class
            }
        }
        return null;
    }

    private static boolean tryInvokeSupplierFeedback(Object source, String methodName, Object component) {
        try {
            Method m = source.getClass().getMethod(methodName, Supplier.class, boolean.class);
            Supplier<Object> supplier = () -> component;
            m.invoke(source, supplier, false);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean tryInvokeDirectFeedback(Object source, String methodName, Object component) {
        for (Method m : source.getClass().getMethods()) {
            if (!m.getName().equals(methodName)) {
                continue;
            }
            Class<?>[] params = m.getParameterTypes();
            if (params.length == 2
                && params[0].isAssignableFrom(component.getClass())
                && params[1] == boolean.class) {
                try {
                    m.invoke(source, component, false);
                    return true;
                } catch (Throwable ignored) {
                    return false;
                }
            }
        }
        return false;
    }
}
