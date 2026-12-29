package net.minecraft.server.permissions;

/** Test stand-in for the MC 1.21.11+ interface implemented by command sources. */
public interface PermissionSetSupplier {
    PermissionSet permissions();
}
