package net.minecraft.server.permissions;

import java.util.function.Predicate;

/** Test stand-in for the only command requirement type MC 26.4.1 accepts. */
public record PermissionProviderCheck<T extends PermissionSetSupplier>(PermissionCheck test) implements Predicate<T> {
    @Override
    public boolean test(T source) {
        return test.check(source.permissions());
    }
}
