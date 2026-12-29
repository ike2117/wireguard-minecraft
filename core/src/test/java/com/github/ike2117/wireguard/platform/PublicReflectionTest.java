package com.github.ike2117.wireguard.platform;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

class PublicReflectionTest {
    /** Mirrors Fabric's public abstract Event with its package-private ArrayBackedEvent implementation. */
    public abstract static class FakeFabricEvent<T> {
        public abstract void register(T listener);
    }

    private static final class HiddenEvent<T> extends FakeFabricEvent<T> {
        final List<Object> listeners = new ArrayList<>();

        @Override
        public void register(T listener) {
            listeners.add(listener);
        }
    }

    /** Mirrors a Forge EventBus 7 per-event bus, whose implementation class is internal. */
    public interface FakeEventBus {
        void addListener(Consumer<Object> listener);
    }

    private static final class HiddenEventBus implements FakeEventBus {
        final List<Consumer<Object>> listeners = new ArrayList<>();

        @Override
        public void addListener(Consumer<Object> listener) {
            listeners.add(listener);
        }
    }

    public static final class FakeForgeEvent {
        public static final FakeEventBus BUS = new HiddenEventBus();
    }

    public enum Dist { CLIENT, DEDICATED_SERVER }

    public static final class ClientFieldEnvironment {
        public static final Dist dist = Dist.CLIENT;
    }

    public static final class ClientMethodEnvironment {
        public static Dist getDist() {
            return Dist.CLIENT;
        }
    }

    public static final class ServerFieldEnvironment {
        public static final Dist dist = Dist.DEDICATED_SERVER;
    }

    public static final class ServerMethodEnvironment {
        public static Dist getDist() {
            return Dist.DEDICATED_SERVER;
        }
    }

    @Test
    void registersOnFabricEventWithNonPublicImplementation() throws Exception {
        HiddenEvent<Runnable> event = new HiddenEvent<>();
        Object callback = PublicReflection.proxy(Runnable.class, (proxy, method, args) -> null);
        PublicReflection.registerFabricCallback(event, callback);
        assertEquals(List.of(callback), event.listeners);
    }

    @Test
    void registersOnForgePerEventBus() throws Exception {
        List<Object> received = new ArrayList<>();
        PublicReflection.registerForgeListener(FakeForgeEvent.class, received::add);
        ((HiddenEventBus) FakeForgeEvent.BUS).listeners.get(0).accept("event");
        assertEquals(List.of("event"), received);
    }

    @Test
    void proxiesAnswerObjectMethodsThemselves() {
        Object callback = PublicReflection.proxy(Runnable.class, (proxy, method, args) -> {
            throw new AssertionError(method);
        });
        assertTrue(callback.equals(callback));
        assertFalse(callback.equals("other"));
        assertEquals(System.identityHashCode(callback), callback.hashCode());
        assertTrue(callback.toString().startsWith("Runnable"));
    }

    @Test
    void detectsDedicatedServerAndFailsClosedOnClientOrUnknownEnvironment() {
        assertTrue(PublicReflection.isDedicatedServer(ServerFieldEnvironment.class.getName()));
        assertTrue(PublicReflection.isDedicatedServer(ServerMethodEnvironment.class.getName()));
        assertFalse(PublicReflection.isDedicatedServer(ClientFieldEnvironment.class.getName()));
        assertFalse(PublicReflection.isDedicatedServer(ClientMethodEnvironment.class.getName()));
        assertFalse(PublicReflection.isDedicatedServer("does.not.Exist"));
    }

    @Test
    void missingMethodIsReported() {
        assertThrows(NoSuchMethodException.class, () -> PublicReflection.findMethod(String.class, "nope"));
    }
}
