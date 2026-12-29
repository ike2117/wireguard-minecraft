package com.github.ike2117.wireguard.command;

import com.github.ike2117.wireguard.platform.WireGuardLogger;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Zero-NMS reflective Brigadier command registrar for Fabric, Forge, and NeoForge.
 *
 * <p>Registers {@code /wireguard <start|stop|restart|status|reload>} and alias {@code /wg}
 * gated to console or OP level {@code >= 2}. Fails closed if permission inspection methods
 * cannot be resolved on an unrecognized Minecraft version.
 */
public final class ReflectiveBrigadierRegistrar {
    private static final int REQUIRED_OP_LEVEL = 2;

    private ReflectiveBrigadierRegistrar() {}

    /**
     * Reflectively registers {@code /wireguard} and {@code /wg} onto a Brigadier {@code CommandDispatcher}.
     *
     * @return {@code true} if registration succeeded; {@code false} if Brigadier was unavailable.
     */
    public static boolean register(Object dispatcher, WireGuardCommandHandler handler, WireGuardLogger logger) {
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

            Predicate<Object> opOrConsoleCheck = source -> hasOperatorPermission(source);

            for (String rootName : new String[] { "wireguard", "wg" }) {
                Object root = literalMethod.invoke(null, rootName);
                requiresMethod.invoke(root, opOrConsoleCheck);
                executesMethod.invoke(root, createCommandProxy(cl, commandClass, handler, "status", logger));

                for (String sub : WireGuardCommandHandler.SUBCOMMANDS) {
                    Object child = literalMethod.invoke(null, sub);
                    executesMethod.invoke(child, createCommandProxy(cl, commandClass, handler, sub, logger));
                    thenMethod.invoke(root, child);
                }
                registerMethod.invoke(dispatcher, root);
            }
            return true;
        } catch (Throwable t) {
            logger.warn("Could not register Brigadier /wireguard commands reflectively: " + t.getMessage());
            return false;
        }
    }

    private static Object createCommandProxy(
        ClassLoader cl,
        Class<?> commandClass,
        WireGuardCommandHandler handler,
        String subcommand,
        WireGuardLogger logger
    ) {
        return Proxy.newProxyInstance(cl, new Class<?>[] { commandClass }, (proxy, method, args) -> {
            if ("run".equals(method.getName()) && args != null && args.length == 1) {
                Object context = args[0];
                Object source = context.getClass().getMethod("getSource").invoke(context);
                Consumer<String> reply = message -> sendFeedback(source, message, logger);
                handler.execute(new String[] { subcommand }, reply);
                return 1;
            }
            return 0;
        });
    }

    /**
     * Checks OP level {@code >= 2} across Mojang (Forge/NeoForge), Yarn (Fabric dev), and Intermediary (Fabric runtime)
     * mappings. Fails closed ({@code false}) if no known permission method can be resolved.
     */
    private static boolean hasOperatorPermission(Object source) {
        if (source == null) {
            return false;
        }
        String[] candidateMethods = {
            "hasPermission",       // Mojang mappings (Forge / NeoForge)
            "hasPermissionLevel",  // Fabric Yarn mappings
            "method_9259"          // Fabric Intermediary (ServerCommandSource#hasPermissionLevel)
        };
        for (String name : candidateMethods) {
            try {
                Method m = source.getClass().getMethod(name, int.class);
                Object result = m.invoke(source, REQUIRED_OP_LEVEL);
                if (result instanceof Boolean allowed) {
                    return allowed;
                }
            } catch (NoSuchMethodException ignored) {
                // Try next mapping name
            } catch (Throwable ignored) {
                return false;
            }
        }
        return false;
    }

    private static void sendFeedback(Object source, String message, WireGuardLogger logger) {
        if (source == null) {
            logger.info(message);
            return;
        }
        ClassLoader cl = source.getClass().getClassLoader();
        Object textComponent = createTextComponent(cl, message);
        if (textComponent != null) {
            // Mojang 1.20+: CommandSourceStack#sendSuccess(Supplier<Component>, boolean)
            if (tryInvokeSupplierFeedback(source, "sendSuccess", textComponent)) {
                return;
            }
            // Fabric Yarn 1.20+: ServerCommandSource#sendFeedback(Supplier<Text>, boolean)
            if (tryInvokeSupplierFeedback(source, "sendFeedback", textComponent)) {
                return;
            }
            // Fabric Intermediary 1.20+: ServerCommandSource#method_9226(Supplier<Text>, boolean)
            if (tryInvokeSupplierFeedback(source, "method_9226", textComponent)) {
                return;
            }
            // Mojang 1.18-1.19: CommandSourceStack#sendSuccess(Component, boolean)
            if (tryInvokeDirectFeedback(source, "sendSuccess", textComponent)) {
                return;
            }
            // Fabric Yarn 1.18-1.19: ServerCommandSource#sendFeedback(Text, boolean)
            if (tryInvokeDirectFeedback(source, "sendFeedback", textComponent)) {
                return;
            }
            // Fabric Intermediary 1.18-1.19: ServerCommandSource#method_9226(Text, boolean)
            if (tryInvokeDirectFeedback(source, "method_9226", textComponent)) {
                return;
            }
        }
        logger.info(message);
    }

    private static Object createTextComponent(ClassLoader cl, String message) {
        String[][] factories = {
            { "net.minecraft.network.chat.Component", "literal" },      // Mojang 1.19+
            { "net.minecraft.text.Text", "literal" },                   // Fabric Yarn 1.19+
            { "net.minecraft.class_2561", "method_43470" },             // Fabric Intermediary 1.19+
            { "net.minecraft.network.chat.TextComponent", "<init>" },   // Mojang 1.18
            { "net.minecraft.text.LiteralText", "<init>" }              // Fabric Yarn 1.18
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
