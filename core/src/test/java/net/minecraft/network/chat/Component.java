package net.minecraft.network.chat;

/** Minimal stand-in for Mojang's class, so tests exercise real feedback delivery. */
public record Component(String text) {
    public static Component literal(String text) {
        return new Component(text);
    }
}
