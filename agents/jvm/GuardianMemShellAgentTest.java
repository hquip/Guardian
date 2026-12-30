import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.ProtectionDomain;
import java.util.Arrays;

final class GuardianMemShellAgentTest {
    public static final class Transformer implements ClassFileTransformer {
        @Override
        public byte[] transform(ClassLoader loader, String name, Class<?> type, ProtectionDomain domain, byte[] bytes) {
            return null;
        }
    }

    static final class Baseline {
        int service(int x) { return x; }
    }

    static final class Observed {
        int service(int x) { return Math.abs(x); }
    }

    static class ProxyParent {
        int service(int x) { return x; }
    }

    static final class Proxy$$SpringCGLIB$$0 extends ProxyParent {
        int service(int x) { return -x; }
    }

    static final class ObservedDangerous {
        Object service(javax.naming.InitialContext ctx, String name) throws Exception { return ctx.lookup(name); }
    }

    public static void main(String[] args) throws Exception {
        byte[] transformer = bytes(Transformer.class);
        Class<?> memory = memoryTransformer(transformer);
        checkCallOwners(memory, memoryTransformer(transformer));
        byte[] captured = bytes(Observed.class);
        byte[][] observed = {captured};
        Class<?>[] loaded = {Transformer.class, memory, Baseline.class};
        ClassFileTransformer[] observer = {null};
        Instrumentation inst = (Instrumentation) Proxy.newProxyInstance(Instrumentation.class.getClassLoader(),
                new Class<?>[]{Instrumentation.class}, (p, method, parameters) -> {
                    switch (method.getName()) {
                        case "getAllLoadedClasses": return loaded;
                        case "isRetransformClassesSupported": case "isModifiableClass": return true;
                        case "addTransformer": observer[0] = (ClassFileTransformer) parameters[0]; return null;
                        case "retransformClasses":
                            Class<?> target = ((Class<?>[]) parameters[0])[0];
                            observer[0].transform(target.getClassLoader(), target.getName(),
                                    target, target.getProtectionDomain(), observed[0]);
                            return null;
                        case "removeTransformer": observer[0] = null; return true;
                        default: throw new AssertionError(method.getName());
                    }
                });
        Path dir = java.nio.file.Paths.get(args[0]);
        Path results = dir.resolve("out.json");
        GuardianMemShellAgent.agentmain(results.toString(), inst);
        String json = new String(Files.readAllBytes(results), StandardCharsets.UTF_8);
        if (!json.contains("\"kind\":\"ClassFileTransformer\"") || !json.contains("无 CodeSource")
                || json.indexOf("\"kind\"") != json.lastIndexOf("\"kind\"")) throw new AssertionError(json);
        Method inspect = GuardianMemShellAgent.class.getDeclaredMethod("inspectBytecode",
                Instrumentation.class, Class.class, Class[].class, String.class, Path.class);
        inspect.setAccessible(true);
        Method attribute = GuardianMemShellAgent.class.getDeclaredMethod("transformerAttribution",
                Instrumentation.class, Class[].class, StringBuilder.class);
        attribute.setAccessible(true);
        String attribution = (String) attribute.invoke(null, inst, loaded, new StringBuilder("["));
        if (!attribution.contains("已加载 ClassFileTransformer") || !attribution.contains("Instrumentation 按 agent 隔离")
                || !attribution.contains(Transformer.class.getName() + " (无 CodeSource)")
                || attribution.contains("已注册")) throw new AssertionError(attribution);
        Object result = inspect.invoke(null, inst, Baseline.class, loaded, attribution, dir);
        Method detail = result.getClass().getDeclaredMethod("detail");
        detail.setAccessible(true);
        String report = (String) detail.invoke(result);
        if (!report.contains("java.lang.Math.abs") || !report.contains(attribution)) throw new AssertionError(report);
        java.util.regex.Matcher dump = java.util.regex.Pattern.compile("重转换前字节码副本: (.+) \\(sha256=([0-9a-f]{64})\\)")
                .matcher(report);
        if (!dump.find()) throw new AssertionError(report);
        Path saved = java.nio.file.Paths.get(dump.group(1));
        if (!saved.getFileName().toString().endsWith("." + dump.group(2).substring(0, 12) + ".class")
                || !Arrays.equals(captured, Files.readAllBytes(saved)) || observer[0] != null) throw new AssertionError(report);

        Object proxy = inspect.invoke(null, inst, Proxy$$SpringCGLIB$$0.class, loaded, attribution, null);
        if (!"".equals(detail.invoke(proxy))) throw new AssertionError("benign generated proxy flagged");
        observed[0] = bytes(ObservedDangerous.class);
        proxy = inspect.invoke(null, inst, Proxy$$SpringCGLIB$$0.class, loaded, attribution, null);
        if (!((String) detail.invoke(proxy)).contains("javax.naming.InitialContext.lookup")) {
            throw new AssertionError("dangerous generated override missed");
        }
    }

    private static Class<?> memoryTransformer(byte[] transformer) {
        return new ClassLoader(Transformer.class.getClassLoader()) {
            Class<?> define() { return defineClass(Transformer.class.getName(), transformer, 0, transformer.length); }
        }.define();
    }

    private static void checkCallOwners(Class<?> target, Class<?> sibling) throws Exception {
        Method resolve = GuardianMemShellAgent.class.getDeclaredMethod(
                "resolveCallOwner", String.class, ClassLoader.class, Class[].class);
        resolve.setAccessible(true);
        ClassLoader child = new ClassLoader(target.getClassLoader()) {};
        Class<?>[] duplicates = {sibling, Transformer.class, target};
        Class<?>[] siblings = {sibling, target};
        String name = target.getName();
        if (resolve.invoke(null, name, child, duplicates) != target
                || resolve.invoke(null, name, sibling.getClassLoader(), duplicates) != sibling
                || resolve.invoke(null, name, Transformer.class.getClassLoader(), siblings) != null
                || resolve.invoke(null, name, Transformer.class.getClassLoader(), new Class<?>[]{target}) != target
                || resolve.invoke(null, name, child, new Class<?>[]{String.class}) != null
                || resolve.invoke(null, String.class.getName(), child, new Class<?>[]{String.class}) != String.class) {
            throw new AssertionError("wrong call owner for class loader ancestry");
        }
    }

    private static byte[] bytes(Class<?> type) throws Exception {
        Path path = java.nio.file.Paths.get(type.getResource("/" + type.getName() + ".class").toURI());
        return Files.readAllBytes(path);
    }
}
