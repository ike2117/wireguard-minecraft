package net.minecraft.server.level;

import java.util.function.Consumer;
import net.minecraft.commands.CommandSource;
import net.minecraft.network.chat.Component;

/** Minimal stand-in for Mojang's class, whose command source is an anonymous class since MC 1.21.2. */
public final class ServerPlayer {
    private ServerPlayer() {}

    public static CommandSource commandSource(Consumer<Component> chat) {
        return new CommandSource() {
            @Override
            public void sendSystemMessage(Component message) {
                chat.accept(message);
            }
        };
    }
}
