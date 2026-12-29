package com.github.ike2117.wireguard.fabric;

import com.github.ike2117.wireguard.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.loader.api.FabricLoader;

/**
 * Fabric (and Quilt) dedicated server entrypoint.
 * Zero Minecraft/NMS imports so a single build works across MC 1.18–1.21+.
 */
public final class FabricWireGuardBootstrap implements DedicatedServerModInitializer, WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-fabric");

    private final WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(this);
    private final WireGuardCommandHandler commandHandler = new WireGuardCommandHandler(this, support);

    @Override
    public void onInitializeServer() {
        registerFabricApiStoppingHook();
        registerFabricApiCommandHook();
        support.startFromConfig();
    }

    public WireGuardBootstrapSupport support() {
        return support;
    }

    public WireGuardCommandHandler commandHandler() {
        return commandHandler;
    }

    @Override
    public String platformName() {
        return "fabric";
    }

    @Override
    public Path configDirectory() {
        try {
            return FabricLoader.getInstance().getConfigDir().resolve("wireguard-minecraft");
        } catch (Throwable ignored) {
            return Path.of("config", "wireguard-minecraft");
        }
    }

    @Override
    public WireGuardLogger logger() {
        return new WireGuardLogger() {
            @Override
            public void info(String message) {
                LOGGER.info(message);
            }

            @Override
            public void warn(String message) {
                LOGGER.warning(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                LOGGER.log(Level.SEVERE, message, throwable);
            }
        };
    }

    /**
     * Reflectively hooks Fabric API's {@code ServerLifecycleEvents.SERVER_STOPPING} when present,
     * without requiring Fabric API as a hard dependency.
     */
    private void registerFabricApiStoppingHook() {
        try {
            Class<?> eventsClass = Class.forName("net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents");
            Class<?> callbackClass = Class.forName(
                "net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents$ServerStopping"
            );
            Field stoppingField = eventsClass.getField("SERVER_STOPPING");
            Object eventObj = stoppingField.get(null);
            Method registerMethod = eventObj.getClass().getMethod("register", Object.class);
            Object proxy = Proxy.newProxyInstance(
                callbackClass.getClassLoader(),
                new Class<?>[] { callbackClass },
                (p, method, args) -> {
                    if ("onServerStopping".equals(method.getName())) {
                        support.stop();
                        commandHandler.close();
                    }
                    return null;
                }
            );
            registerMethod.invoke(eventObj, proxy);
        } catch (Throwable ignored) {
            // Fabric API is optional; JVM shutdown hook in WireProxyManager handles cleanup.
        }
    }

    /**
     * Reflectively hooks Fabric API's {@code CommandRegistrationCallback.EVENT} (v2) when present
     * to register OP/console-gated {@code /wireguard} and {@code /wg} commands.
     */
    private void registerFabricApiCommandHook() {
        try {
            Class<?> callbackClass = Class.forName("net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback");
            Field eventField = callbackClass.getField("EVENT");
            Object eventObj = eventField.get(null);
            Method registerMethod = eventObj.getClass().getMethod("register", Object.class);
            Object proxy = Proxy.newProxyInstance(
                callbackClass.getClassLoader(),
                new Class<?>[] { callbackClass },
                (p, method, args) -> {
                    if ("register".equals(method.getName()) && args != null && args.length >= 1) {
                        ReflectiveBrigadierRegistrar.register(args[0], commandHandler, logger());
                    }
                    return null;
                }
            );
            registerMethod.invoke(eventObj, proxy);
        } catch (Throwable ignored) {
            // Fabric API command-api-v2 is optional.
        }
    }
}
