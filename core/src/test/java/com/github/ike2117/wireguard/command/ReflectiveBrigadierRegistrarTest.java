package com.github.ike2117.wireguard.command;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.ike2117.wireguard.WireProxyManager;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.github.ike2117.wireguard.platform.WireGuardPlatform;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.exceptions.CommandSyntaxException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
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

    public interface PermissionSet {
        boolean hasPermission(Object permission);
    }

    /** Permission sets (MC 1.21.11+). */
    public record PermissionSetSource(PermissionSet permissions) {}

    public record UnknownSource() {}

    @Test
    void checksOperatorLevelAcrossMappings() {
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new MojangSource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(4)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new SrgSource(0)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(2)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new IntermediarySource(1)));
        assertTrue(ReflectiveBrigadierRegistrar.hasOperatorPermission(
            new PermissionSetSource("commands.gamemaster"::equals)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new PermissionSetSource(p -> false)));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(new UnknownSource()));
        assertFalse(ReflectiveBrigadierRegistrar.hasOperatorPermission(null));
    }

    @Test
    void registersGatedCommandsOnRealBrigadierDispatcher() throws Exception {
        List<String> log = new ArrayList<>();
        WireGuardLogger logger = new WireGuardLogger() {
            @Override
            public void info(String message) {
                log.add(message);
            }

            @Override
            public void warn(String message) {
                log.add(message);
            }

            @Override
            public void error(String message, Throwable throwable) {
                log.add(message);
            }
        };
        WireGuardPlatform platform = new WireGuardPlatform() {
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
        WireGuardCommandHandler handler =
            new WireGuardCommandHandler(platform, new WireProxyManager(platform), Runnable::run);
        CommandDispatcher<Object> dispatcher = new CommandDispatcher<>();
        assertTrue(ReflectiveBrigadierRegistrar.register(dispatcher, handler, logger));

        for (String command : new String[] { "wireguard", "wireguard status", "wg status" }) {
            log.clear();
            assertEquals(1, dispatcher.execute(command, new MojangSource(2)));
            assertTrue(log.get(0).contains("state=STOPPED"), log.toString());
        }
        assertThrows(CommandSyntaxException.class, () -> dispatcher.execute("wg stop", new MojangSource(1)));
        // Brigadier compares and hashes nodes, which reaches the command proxies.
        var root = dispatcher.getRoot();
        assertFalse(root.getChild("wg").getChild("start").equals(root.getChild("wireguard").getChild("start")));
        assertEquals(root.getChild("wg").hashCode(), root.getChild("wg").hashCode());
    }
}
