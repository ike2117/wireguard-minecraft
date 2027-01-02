package net.minecraft.commands;

import net.minecraft.network.chat.Component;

/** Minimal stand-in for Mojang's interface of whoever gets the replies to a command. */
public interface CommandSource {
    void sendSystemMessage(Component message);
}
