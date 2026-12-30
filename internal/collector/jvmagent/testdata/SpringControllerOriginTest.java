import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.List;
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

        same(cleanProxy, resolve.invoke(null, new HandlerMethod(cleanProxy, cleanProxy.getClass()), empty, empty));
        same(memoryTargetProxy, resolve.invoke(null, new HandlerMethod(memoryTargetProxy, Controller.class), empty, empty));
        same(memoryHandlerProxy, resolve.invoke(null, new HandlerMethod(memoryHandlerProxy, Controller.class), empty, empty));
        Object metadataOnly = proxy(new Handler(null));
        same(metadataOnly, resolve.invoke(null, new HandlerMethod(metadataOnly, Controller.class), empty, empty));
        same(metadataOnly, resolve.invoke(null, new HandlerMethod(metadataOnly, Runnable.class), empty, empty));

        FactoryBean factory = () -> { throw new AssertionError("scanner instantiated a factory product"); };
        Map<?, ?> singletons = Collections.singletonMap("controller", factory);
        HandlerMethod named = new HandlerMethod("controller", Controller.class);
        same(memory, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", memory)));
        same(Controller.class, resolve.invoke(null, named, singletons, empty));
        same(cleanProxy, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", cleanProxy)));
        same(memoryHandlerProxy, resolve.invoke(null, named, singletons, Collections.singletonMap("controller", memoryHandlerProxy)));
        same(null, resolve.invoke(null, new HandlerMethod("absent", null), empty, empty));

        Constructor<?> create = GuardianFrameworkRegistry.class.getDeclaredConstructor(boolean.class);
        create.setAccessible(true);
        Object scanner = create.newInstance(false);
        Method finding = GuardianFrameworkRegistry.class.getDeclaredMethod(
                "finding", Object.class, String.class, String.class, String.class, List.class);
        finding.setAccessible(true);
        Field results = GuardianFrameworkRegistry.class.getDeclaredField("findings");
        results.setAccessible(true);
        Map<?, ?> findings = (Map<?, ?>) results.get(scanner);
        Method method = Controller.class.getMethod("run");
        Runnable cleanAdvice = () -> { throw new AssertionError("scanner invoked advice"); };
        Object cleanAdvised = proxy(new Handler(advised(disk, cleanAdvice)));
        finding.invoke(scanner, new HandlerMethod(cleanAdvised, Controller.class, method),
                "route", "/", "", Collections.singletonList("/clean"));
        if (!findings.isEmpty()) throw new AssertionError("clean Spring proxy flagged: " + findings);
        Object memoryAdvised = proxy(new Handler(advised(disk, memory)));
        finding.invoke(scanner, new HandlerMethod(memoryAdvised, Controller.class, method),
                "route", "/", "", Collections.singletonList("/memory"));
        Object detail = findings.get(memory.getClass());
        if (detail == null || !detail.toString().contains("实际执行方法: " + Controller.class.getName() + "#run")) {
            throw new AssertionError("diskless advice or HandlerMethod missing: " + findings);
        }
        findings.clear();
        finding.invoke(scanner, memoryTargetProxy, "route", "", "", Collections.emptyList());
        if (!findings.containsKey(memory.getClass())) throw new AssertionError("diskless target missing");
        findings.clear();
        finding.invoke(scanner, memoryHandlerProxy, "route", "", "", Collections.emptyList());
        if (!findings.containsKey(Proxy.getInvocationHandler(memoryHandlerProxy).getClass())) {
            throw new AssertionError("diskless Spring invocation handler missing");
        }
    }

    private static Object advised(Object value) {
        return advised(value, null);
    }

    private static Object advised(Object value, Object advice) {
        return new Object() {
            private final List<?> advisors = Collections.singletonList(new Advisor(advice));
            private final Object targetSource = new Object() {
                private final Object target = value;
            };
        };
    }

    private static final class Advisor {
        private final Object advice;

        Advisor(Object advice) { this.advice = advice; }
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
