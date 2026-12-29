package com.github.ike2117.wireguard.forge;

import com.github.ike2117.wireguard.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.PublicReflection;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.logging.Level;
import java.util.logging.Logger;
import net.minecraftforge.fml.common.Mod;

/**
 * Forge mod entrypoint (MC 1.18–1.21+).
 * Uses reflection for FMLPaths, EventBus lifecycle hooks, and Brigadier command registration so
 * a single Java 17 bytecode build survives across Forge versions with zero NMS dependencies.
 */
@Mod("wireguard_minecraft")
public final class ForgeWireGuardBootstrap implements WireGuardPlatform {
    private static final Logger LOGGER = Logger.getLogger("wireguard-minecraft-forge");

    private final WireGuardBootstrapSupport support = new WireGuardBootstrapSupport(this);
    private final WireGuardCommandHandler commandHandler = new WireGuardCommandHandler(this, support);

    public ForgeWireGuardBootstrap() {
        if (!PublicReflection.isDedicatedServer("net.minecraftforge.fml.loading.FMLEnvironment")) {
            logger().warn(
                "WireGuard Minecraft disabled on Forge: physical dedicated server environment not confirmed."
            );
            return;
        }
        if (!registerForgeServerEvents()) {
            logger().warn(
                "WireGuard Minecraft disabled on Forge: server lifecycle hooks could not be registered; "
                    + "refusing to launch wireproxy from mod constructor."
            );
        }
    }

    public WireGuardBootstrapSupport support() {
        return support;
    }

    public WireGuardCommandHandler commandHandler() {
        return commandHandler;
    }

    @Override
    public String platformName() {
        return "forge";
    }

    @Override
    public Path configDirectory() {
        try {
            Class<?> fmlPaths = Class.forName("net.minecraftforge.fml.loading.FMLPaths");
            Object configDirEnum = fmlPaths.getField("CONFIGDIR").get(null);
            Method getMethod = configDirEnum.getClass().getMethod("get");
            Path base = (Path) getMethod.invoke(configDirEnum);
            return base.resolve("wireguard-minecraft");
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

    private boolean registerForgeServerEvents() {
        try {
            Class<?> startingClass = Class.forName("net.minecraftforge.event.server.ServerStartingEvent");
            Class<?> stoppingClass = Class.forName("net.minecraftforge.event.server.ServerStoppingEvent");
            PublicReflection.registerForgeListener(stoppingClass, event -> {
                support.close();
                commandHandler.close();
            });
            PublicReflection.registerForgeListener(startingClass, event -> commandHandler.startAsync());
        } catch (Throwable t) {
            logger().warn("Could not register server lifecycle listeners: " + PublicReflection.describe(t));
            return false;
        }
        try {
            PublicReflection.registerForgeListener(
                Class.forName("net.minecraftforge.event.RegisterCommandsEvent"),
                this::registerCommands
            );
        } catch (Throwable t) {
            logger().warn("Could not register /wireguard commands: " + PublicReflection.describe(t));
        }
        return true;
    }

    private void registerCommands(Object event) {
        try {
            Object dispatcher = event.getClass().getMethod("getDispatcher").invoke(event);
            ReflectiveBrigadierRegistrar.register(dispatcher, commandHandler, logger());
        } catch (Throwable t) {
            logger().warn("Could not register /wireguard commands: " + PublicReflection.describe(t));
        }
    }
}
