package com.github.ike2117.wireguard.fabric;

import com.github.ike2117.wireguard.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.PublicReflection;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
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
        commandHandler.startAsync();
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
            Object callback = PublicReflection.proxy(callbackClass, (proxy, method, args) -> {
                support.close();
                commandHandler.close();
                return null;
            });
            PublicReflection.registerFabricCallback(eventsClass.getField("SERVER_STOPPING").get(null), callback);
        } catch (ClassNotFoundException ignored) {
            // Fabric API is optional; JVM shutdown hook in WireProxyManager handles cleanup.
        } catch (Throwable t) {
            logger().warn("Could not hook Fabric server shutdown: " + PublicReflection.describe(t));
        }
    }

    /**
     * Reflectively hooks Fabric API's {@code CommandRegistrationCallback.EVENT} (v2 on MC 1.19+, v1 on MC 1.18)
     * when present to register OP/console-gated {@code /wireguard} and {@code /wg} commands, and {@code /rtt}.
     */
    private void registerFabricApiCommandHook() {
        for (String version : new String[] { "v2", "v1" }) {
            try {
                Class<?> callbackClass = Class.forName(
                    "net.fabricmc.fabric.api.command." + version + ".CommandRegistrationCallback"
                );
                // The dispatcher is the first argument in both API versions.
                Object callback = PublicReflection.proxy(callbackClass, (proxy, method, args) -> {
                    ReflectiveBrigadierRegistrar.register(args[0], commandHandler, logger());
                    return null;
                });
                PublicReflection.registerFabricCallback(callbackClass.getField("EVENT").get(null), callback);
                return;
            } catch (ClassNotFoundException ignored) {
                // Try the older API; without Fabric API there are simply no commands.
            } catch (Throwable t) {
                logger().warn("Could not register Fabric commands: " + PublicReflection.describe(t));
                return;
            }
        }
        logger().info("Fabric API not found; /wireguard and /rtt are unavailable.");
    }
}
