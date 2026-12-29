package com.github.ike2117.wireguard.platform;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.function.Consumer;

/**
 * Reflection helpers for calling loader APIs whose runtime implementation classes are package-private or live in
 * non-exported module packages (e.g. Fabric's {@code ArrayBackedEvent}, Forge EventBus 7 internals).
 */
public final class PublicReflection {
    private PublicReflection() {}

    /**
     * Finds {@code name(params)} on the first class or interface in {@code type}'s hierarchy through which it is
     * actually invocable, unlike {@link Class#getMethod} which may return a method of an inaccessible class.
     */
    public static Method findMethod(Class<?> type, String name, Class<?>... params) throws NoSuchMethodException {
        Deque<Class<?>> pending = new ArrayDeque<>();
        pending.add(type);
        while (!pending.isEmpty()) {
            Class<?> candidate = pending.poll();
            if (isAccessible(candidate)) {
                try {
                    Method method = candidate.getDeclaredMethod(name, params);
                    if (Modifier.isPublic(method.getModifiers())) {
                        return method;
                    }
                } catch (NoSuchMethodException ignored) {
                    // Keep walking up the hierarchy.
                }
            }
            if (candidate.getSuperclass() != null) {
                pending.add(candidate.getSuperclass());
            }
            pending.addAll(List.of(candidate.getInterfaces()));
        }
        throw new NoSuchMethodException(type.getName() + "#" + name);
    }

    private static boolean isAccessible(Class<?> type) {
        return Modifier.isPublic(type.getModifiers())
            && type.getModule().isExported(type.getPackageName(), PublicReflection.class.getModule());
    }

    /**
     * Creates an interface proxy that answers {@link Object} methods itself, so callers which compare, hash or print
     * the callback never reach {@code handler}.
     */
    public static Object proxy(Class<?> iface, InvocationHandler handler) {
        return Proxy.newProxyInstance(iface.getClassLoader(), new Class<?>[] { iface }, (self, method, args) -> {
            if (method.getDeclaringClass() == Object.class) {
                return switch (method.getName()) {
                    case "equals" -> self == args[0];
                    case "hashCode" -> System.identityHashCode(self);
                    default -> iface.getSimpleName() + "[wireguard-minecraft]";
                };
            }
            return handler.invoke(self, method, args);
        });
    }

    /** Registers {@code callback} on a Fabric API {@code Event}. */
    public static void registerFabricCallback(Object event, Object callback) throws ReflectiveOperationException {
        findMethod(event.getClass(), "register", Object.class).invoke(event, callback);
    }

    /**
     * Registers a listener for a Forge event class, supporting both EventBus 7 (MC 1.21.6+, one static {@code BUS}
     * per event class) and the older global {@code MinecraftForge.EVENT_BUS}.
     */
    @SuppressWarnings({ "unchecked", "rawtypes" })
    public static void registerForgeListener(Class<?> eventClass, Consumer<Object> listener)
        throws ReflectiveOperationException {
        Object perEventBus;
        try {
            perEventBus = eventClass.getField("BUS").get(null);
        } catch (NoSuchFieldException e) {
            perEventBus = null;
        }
        if (perEventBus != null) {
            findMethod(perEventBus.getClass(), "addListener", Consumer.class).invoke(perEventBus, listener);
            return;
        }

        ClassLoader loader = eventClass.getClassLoader();
        Object bus = Class.forName("net.minecraftforge.common.MinecraftForge", true, loader)
            .getField("EVENT_BUS").get(null);
        Class<?> priorityClass = Class.forName("net.minecraftforge.eventbus.api.EventPriority", true, loader);
        Object normal = Enum.valueOf((Class<? extends Enum>) priorityClass, "NORMAL");
        findMethod(bus.getClass(), "addListener", priorityClass, boolean.class, Class.class, Consumer.class)
            .invoke(bus, normal, false, eventClass, listener);
    }

    /**
     * Whether an FML {@code FMLEnvironment} class explicitly reports {@code DEDICATED_SERVER}
     * ({@code getDist()} on recent NeoForge, the {@code dist} field elsewhere).
     * Fails closed ({@code false}) for physical clients and unresolvable/unknown environments.
     */
    public static boolean isDedicatedServer(String fmlEnvironmentClass) {
        try {
            Class<?> environment = Class.forName(fmlEnvironmentClass);
            Object dist;
            try {
                dist = environment.getMethod("getDist").invoke(null);
            } catch (NoSuchMethodException e) {
                dist = environment.getField("dist").get(null);
            }
            return dist instanceof Enum<?> value && "DEDICATED_SERVER".equals(value.name());
        } catch (ReflectiveOperationException | LinkageError e) {
            return false;
        }
    }

    /** Describes a reflection failure, unwrapping {@link InvocationTargetException}. */
    public static String describe(Throwable failure) {
        Throwable cause = failure instanceof InvocationTargetException && failure.getCause() != null
            ? failure.getCause()
            : failure;
        return cause.toString();
    }
}
