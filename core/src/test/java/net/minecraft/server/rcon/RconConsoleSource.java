package net.minecraft.server.rcon;

import net.minecraft.network.chat.Component;

/** Minimal stand-in for Mojang's class, which also puts messages together without line breaks. */
public final class RconConsoleSource {
    private final StringBuffer buffer = new StringBuffer();

    public void prepareForCommand() {
        buffer.setLength(0);
    }

    public String getCommandResponse() {
        return buffer.toString();
    }

    public void sendSystemMessage(Component message) {
        buffer.append(message.text());
    }
}
