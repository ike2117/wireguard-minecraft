package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.platform.PublicReflection;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.lang.reflect.Method;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Zero-NMS reflective Brigadier command registrar for Fabric, Forge, and NeoForge.
 *
 * <p>Registers {@code /wireguard <start|stop|restart|status|reload>} and alias {@code /wg}
 * gated to console or OP level {@code >= 2}. Skips any command name already registered by another
 * mod/plugin (never merging into a weaker node), and rechecks OP/console authorization inside every
 * execution callback in addition to the root {@code requires(...)} predicate.
 */
public final class ReflectiveBrigadierRegistrar {
    private static final int REQUIRED_OP_LEVEL = 2;

    private ReflectiveBrigadierRegistrar() {}

    /**
     * Reflectively registers {@code /wireguard} and {@code /wg} onto a Brigadier {@code CommandDispatcher},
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
            for (String rootName : new String[] { "wireguard", "wg" }) {
                if (getChildMethod.invoke(rootNode, rootName) != null) {
                    logger.warn(
                        "Skipping Brigadier command '/" + rootName
                            + "' because another mod/plugin already registered it."
                    );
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
            logger.warn("Could not register Brigadier /wireguard commands reflectively: " + PublicReflection.describe(t));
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
                Consumer<String> reply = createReply(source, logger);
                if (!hasOperatorPermission(source)) {
                    reply.accept("You do not have permission to manage WireGuard.");
                    return 0;
                }
                handler.execute(new String[] { subcommand }, reply);
                return 1;
            }
            return 0;
        });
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
                try {
                    sendFeedbackDirect(source, message, logger);
                } catch (Throwable t) {
                    logger.info(message);
                }
            };
            try {
                serverExecutor.accept(deliver);
            } catch (Throwable t) {
                logger.info(message);
            }
        };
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
