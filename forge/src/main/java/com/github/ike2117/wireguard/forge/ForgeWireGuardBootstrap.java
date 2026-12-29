package com.github.ike2117.wireguard.forge;

import com.github.ike2117.wireguard.command.ReflectiveBrigadierRegistrar;
import com.github.ike2117.wireguard.command.WireGuardCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardBootstrapSupport;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.function.Consumer;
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
        if (!registerForgeServerEvents()) {
            // Fallback if EventBus API differs or running in an isolated context.
            support.startFromConfig();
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
            Class<?> mcForge = Class.forName("net.minecraftforge.common.MinecraftForge");
            Field busField = mcForge.getField("EVENT_BUS");
            Object eventBus = busField.get(null);

            Class<?> startingClass = Class.forName("net.minecraftforge.event.server.ServerStartingEvent");
            Class<?> stoppingClass = Class.forName("net.minecraftforge.event.server.ServerStoppingEvent");

            registerTypedListener(eventBus, startingClass, event -> support.startFromConfig());
            registerTypedListener(eventBus, stoppingClass, event -> {
                support.stop();
                commandHandler.close();
            });

            try {
                Class<?> registerCommandsClass = Class.forName("net.minecraftforge.event.RegisterCommandsEvent");
                registerTypedListener(eventBus, registerCommandsClass, event -> {
                    try {
                        Object dispatcher = event.getClass().getMethod("getDispatcher").invoke(event);
                        ReflectiveBrigadierRegistrar.register(dispatcher, commandHandler, logger());
                    } catch (Throwable ignored) {
                        // Best-effort command registration.
                    }
                });
            } catch (Throwable ignored) {
                // Command registration event optional.
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings({ "unchecked", "rawtypes" })
    private static void registerTypedListener(Object eventBus, Class<?> eventClass, Consumer<Object> handler)
        throws Exception {
        Class<?> priorityClass = Class.forName("net.minecraftforge.eventbus.api.EventPriority");
        Object normalPriority = Enum.valueOf((Class<? extends Enum>) priorityClass, "NORMAL");
        Method addListener = eventBus.getClass().getMethod(
            "addListener",
            priorityClass,
            boolean.class,
            Class.class,
            Consumer.class
        );
        addListener.invoke(eventBus, normalPriority, false, eventClass, handler);
    }
}
