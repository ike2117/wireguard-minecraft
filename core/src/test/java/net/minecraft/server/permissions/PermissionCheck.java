package net.minecraft.server.permissions;

/** Test stand-in for the MC 1.21.11+ permission check. */
public interface PermissionCheck {
    boolean check(PermissionSet permissions);

    record Require(Permission permission) implements PermissionCheck {
        @Override
        public boolean check(PermissionSet permissions) {
            return permissions.hasPermission(permission);
        }
    }
}
