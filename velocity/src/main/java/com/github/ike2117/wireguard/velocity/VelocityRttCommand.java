package com.github.ike2117.wireguard.velocity;

import com.github.ike2117.wireguard.command.RttCommandHandler;
import com.github.ike2117.wireguard.platform.WireGuardLogger;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.permission.Tristate;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import java.util.List;

/**
 * Velocity {@link SimpleCommand} adapter for {@code /rtt}.
 *
 * <p>Velocity has no default permissions, so {@code wireguard.rtt} counts as granted unless it is denied. Everything
 * beyond the own round-trip time has to be granted.
 */
final class VelocityRttCommand implements SimpleCommand {
    static final String PERMISSION = "wireguard.rtt";
    static final String OTHERS_PERMISSION = "wireguard.rtt.others";
    static final String DETAILS_PERMISSION = "wireguard.rtt.details";

    private final ProxyServer proxyServer;
    private final RttCommandHandler handler;
    private final WireGuardLogger logger;

    VelocityRttCommand(ProxyServer proxyServer, RttCommandHandler handler, WireGuardLogger logger) {
        this.proxyServer = proxyServer;
        this.handler = handler;
        this.logger = logger;
    }

    @Override
    public void execute(Invocation invocation) {
        CommandSource source = invocation.source();
        this.handler.execute(invocation.arguments(), new RttCommandHandler.Caller() {
            @Override
            public RttCommandHandler.PlayerRtt self() {
                return source instanceof Player player ? read(player) : null;
            }

            @Override
            public RttCommandHandler.PlayerRtt find(String name) {
                return proxyServer.getPlayer(name).map(VelocityRttCommand::read).orElse(null);
            }

            @Override
            public boolean mayCheckOthers() {
                return isGranted(source, OTHERS_PERMISSION);
            }

            @Override
            public boolean maySeeDetails() {
                return isGranted(source, DETAILS_PERMISSION);
            }

            @Override
            public void reply(String message) {
                VelocityWireGuardCommand.deliverReplySafely(source, logger, message);
            }
        });
    }

    @Override
    public List<String> suggest(Invocation invocation) {
        return RttCommandHandler.tabComplete(
            invocation.arguments(),
            isGranted(invocation.source(), OTHERS_PERMISSION),
            () -> this.proxyServer.getAllPlayers().stream().map(Player::getUsername).toList()
        );
    }

    /** If this is {@code false}, Velocity passes the command on to the backend. */
    @Override
    public boolean hasPermission(Invocation invocation) {
        CommandSource source = invocation.source();
        return VelocityWireGuardCommand.isAuthorized(source)
            || source.getPermissionValue(PERMISSION) != Tristate.FALSE;
    }

    private static boolean isGranted(CommandSource source, String permission) {
        return VelocityWireGuardCommand.isAuthorized(source)
            || VelocityWireGuardCommand.isAuthorized(source, permission);
    }

    /** Velocity only measures its own connection to the player, not the way to the backend. */
    private static RttCommandHandler.PlayerRtt read(Player player) {
        return new RttCommandHandler.PlayerRtt(
            player.getUsername(), player.getUniqueId(), player.getPing(), "client <-> proxy");
    }
}
