package net.minecraft.server.permissions;

/** Test stand-in for the MC 1.21.11+ permission set. */
public interface PermissionSet {
    boolean hasPermission(Permission permission);
}
