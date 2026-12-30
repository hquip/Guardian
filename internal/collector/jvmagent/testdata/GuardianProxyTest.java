import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.apache.struts2.action.Action;

final class GuardianProxyTest {
    public static class DiskAction implements Action {
        public String execute() { return "ok"; }
    }

    public static final class DiskAction$$SpringCGLIB$$0 extends DiskAction {
        private final Object CGLIB$CALLBACK_0;

        DiskAction$$SpringCGLIB$$0(Object callback) { this.CGLIB$CALLBACK_0 = callback; }
    }

    public static void main(String[] args) throws Exception {
        Action disk = new DiskAction();
        InvocationHandler delegate = (proxy, method, parameters) -> method.invoke(disk, parameters);
        Action proxied = (Action) Proxy.newProxyInstance(Action.class.getClassLoader(),
                new Class<?>[]{Action.class}, delegate);
        if (!"ok".equals(proxied.execute())) throw new AssertionError("fixture did not execute");

        Method classify = GuardianMemShellAgent.class.getDeclaredMethod("componentKind", Class.class);
        classify.setAccessible(true);
        if (classify.invoke(null, proxied.getClass()) != null) throw new AssertionError("class-only Struts proxy finding");

        byte[] bytes = Files.readAllBytes(Paths.get(DiskAction.class.getResource("GuardianProxyTest$DiskAction.class").toURI()));
        Class<?> memory = new ClassLoader(Action.class.getClassLoader()) {
            Class<?> define() { return defineClass(DiskAction.class.getName(), bytes, 0, bytes.length); }
        }.define();
        if (!"Struts2 Action".equals(classify.invoke(null, memory))) throw new AssertionError("concrete Struts action missed");

        Class<GuardianFrameworkRegistry> scan = GuardianFrameworkRegistry.class;
        Constructor<?> create = scan.getDeclaredConstructor(boolean.class);
        create.setAccessible(true);
        Object registry = create.newInstance(false);
        Method finding = scan.getDeclaredMethod("finding", Object.class, String.class, String.class, String.class, List.class);
        finding.setAccessible(true);
        Field results = scan.getDeclaredField("findings");
        results.setAccessible(true);
        finding.invoke(registry, disk, "Struts2 Action 注册表", "/", "action", Collections.singletonList("/action"));
        if (!((Map<?, ?>) results.get(registry)).isEmpty()) throw new AssertionError("disk action flagged");
        finding.invoke(registry, proxied, "Struts2 Action 注册表", "/", "action", Collections.singletonList("/action"));
        Map<?, ?> findings = (Map<?, ?>) results.get(registry);
        if (!findings.isEmpty()) throw new AssertionError("clean registered proxy flagged: " + findings);
        Action memoryAction = (Action) memory.getConstructor().newInstance();
        InvocationHandler memoryDelegate = (proxy, method, parameters) -> method.invoke(memoryAction, parameters);
        Action memoryProxy = (Action) Proxy.newProxyInstance(Action.class.getClassLoader(),
                new Class<?>[]{Action.class}, memoryDelegate);
        finding.invoke(registry, memoryProxy, "Struts2 Action 注册表", "", "", Collections.emptyList());
        if (!findings.containsKey(memory)) throw new AssertionError("diskless captured proxy delegate missed: " + findings);
        findings.clear();
        finding.invoke(registry, new DiskAction$$SpringCGLIB$$0(disk), "Struts2 Action 注册表", "", "", Collections.emptyList());
        if (!findings.isEmpty()) throw new AssertionError("clean CGLIB callback flagged: " + findings);
        finding.invoke(registry, new DiskAction$$SpringCGLIB$$0(memoryAction), "Struts2 Action 注册表", "", "", Collections.emptyList());
        if (!findings.containsKey(memory)) throw new AssertionError("diskless CGLIB callback missed: " + findings);
        if (findings.containsKey(DiskAction$$SpringCGLIB$$0.class)) throw new AssertionError("unexpected proxy origin finding");
        Object bytecodeRegistry = create.newInstance(true);
        finding.invoke(bytecodeRegistry, new DiskAction$$SpringCGLIB$$0(disk),
                "Struts2 Action 注册表", "", "", Collections.emptyList());
        Map<?, ?> targets = (Map<?, ?>) results.get(bytecodeRegistry);
        if (!targets.containsKey(DiskAction$$SpringCGLIB$$0.class) || !targets.containsKey(DiskAction.class)) {
            throw new AssertionError("proxy override or target lost from bytecode inspection: " + targets);
        }
    }
}
