import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.Map;
import org.springframework.beans.factory.FactoryBean;
import org.springframework.web.method.HandlerMethod;

public final class SpringControllerOriginTest {
    public static final class Controller implements Runnable {
        public void run() {}
    }

    public static final class Handler implements InvocationHandler {
        private final Object advised;

        public Handler(Object advised) {
            this.advised = advised;
        }

        public Object invoke(Object proxy, Method method, Object[] args) {
            throw new AssertionError("scanner invoked the proxy");
        }
    }

    public static void main(String[] args) throws Exception {
        Method resolve = GuardianFrameworkRegistry.class.getDeclaredMethod(
                "springController", Object.class, Object.class, Object.class);
        resolve.setAccessible(true);
        Map<?, ?> empty = Collections.emptyMap();
        Controller disk = new Controller();
        Object memory = withoutSource(Controller.class).getConstructor().newInstance();
        Object cleanProxy = proxy(new Handler(advised(disk)));
        Object memoryTargetProxy = proxy(new Handler(advised(memory)));
        Object memoryHandlerProxy = proxy((InvocationHandler) withoutSource(Handler.class)
                .getConstructor(Object.class).newInstance(advised(disk)));

        same(Controller.class, resolve.invoke(null, new HandlerMethod(cleanProxy, cleanProxy.getClass()), empty, empty));
        same(memoryTargetProxy, resolve.invoke(null, new HandlerMethod(memoryTargetProxy, Controller.class), empty, empty));
        same(memoryHandlerProxy, resolve.invoke(null, new HandlerMethod(memoryHandlerProxy, Controller.class), empty, empty));
        Object metadataOnly = proxy(new Handler(null));
        same(Controller.class, resolve.invoke(null, new HandlerMethod(metadataOnly, Controller.class), empty, empty));
        same(metadataOnly, resolve.invoke(null, new HandlerMethod(metadataOnly, Runnable.class), empty, empty));

        FactoryBean factory = () -> { throw new AssertionError("scanner instantiated a factory product"); };
        Map<?, ?> singletons = Collections.singletonMap("controller", factory);
        HandlerMethod named = new HandlerMethod("controller", Controller.class);
        same(memory, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", memory)));
        same(Controller.class, resolve.invoke(null, named, singletons, empty));
        same(Controller.class, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", cleanProxy)));
        same(memoryHandlerProxy, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", memoryHandlerProxy)));
        same(null, resolve.invoke(null, new HandlerMethod("absent", null), empty, empty));
    }

    private static Object advised(Object value) {
        return new Object() {
            private final Object targetSource = new Object() {
                private final Object target = value;
            };
        };
    }

    private static Object proxy(InvocationHandler handler) {
        return Proxy.newProxyInstance(Controller.class.getClassLoader(), new Class<?>[]{Runnable.class}, handler);
    }

    private static Class<?> withoutSource(Class<?> type) throws Exception {
        String resource = "/" + type.getName().replace('.', '/') + ".class";
        byte[] bytes = Files.readAllBytes(Paths.get(type.getResource(resource).toURI()));
        return new ClassLoader(type.getClassLoader()) {
            Class<?> define() { return defineClass(type.getName(), bytes, 0, bytes.length); }
        }.define();
    }

    private static void same(Object expected, Object actual) {
        if (expected != actual) throw new AssertionError("expected a different controller origin");
    }
}
