import com.sun.tools.attach.VirtualMachine;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.annotation.Annotation;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Array;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Guardian 内存马深度检测 agent（Option B）。
 *
 * 双角色：
 *  - main(pid, outfile)：作为可执行程序，用 Attach API 附加到目标 JVM 并把自身作为 agent 加载。
 *  - agentmain(outfile, inst)：检查加载的框架组件与 CodeSource；字节码检查需显式开启。
 *  结果以 JSON 写入 outfile，供 Guardian(Go) 读取。
 */
public class GuardianMemShellAgent {
    private static final String[] FRAMEWORKS = {
        "org.apache.catalina.", "org.apache.coyote.", "org.springframework.", "javax.servlet.",
        "jakarta.servlet.", "org.eclipse.jetty.", "io.netty.", "com.opensymphony.", "weblogic."
    };
    private static final Set<String> CORE = new LinkedHashSet<String>(Arrays.asList(
        "javax.servlet.http.HttpServlet", "jakarta.servlet.http.HttpServlet",
        "org.apache.catalina.core.ApplicationFilterChain", "org.springframework.web.servlet.DispatcherServlet",
        "org.eclipse.jetty.server.handler.HandlerWrapper"
    ));
    private static final int MAX_RETRANSFORMS = 128;
    private static final String RETRANSFORM_PREFIX = "retransform=1|";
    private static final String DUMP_PREFIX = "dump=1|";

    public static void main(String[] args) throws Exception {
        boolean retransform = args.length >= 3 && "--retransform".equals(args[2]);
        boolean dump = retransform && args.length == 5 && "--dump-dir".equals(args[3]) && !args[4].isEmpty();
        if (args.length != 2 && !(retransform && args.length == 3) && !dump) {
            System.err.println("usage: GuardianMemShellAgent <pid> <outfile> [--retransform [--dump-dir <dir>]]");
            System.exit(2);
            return;
        }
        String pid = args[0];
        String outFile = args[1];
        if (outFile.startsWith(RETRANSFORM_PREFIX) || outFile.startsWith(DUMP_PREFIX)) {
            outFile = "." + File.separator + outFile;
        }
        if (retransform) {
            System.err.println("Warning: retransformation can undo one-shot ClassFileTransformer changes, altering service behavior and evidence.");
        }
        String self = new File(GuardianMemShellAgent.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI()).getAbsolutePath();
        VirtualMachine vm = VirtualMachine.attach(pid);
        try {
            String options = dump ? DUMP_PREFIX + Base64.getEncoder().encodeToString(
                    args[4].getBytes(StandardCharsets.UTF_8)) + "|" + outFile : outFile;
            vm.loadAgent(self, retransform ? RETRANSFORM_PREFIX + options : options);
        } finally {
            vm.detach();
        }
    }

    public static void agentmain(String agentArgs, Instrumentation inst) throws IOException {
        boolean retransform = agentArgs.startsWith(RETRANSFORM_PREFIX);
        String outFile = retransform ? agentArgs.substring(RETRANSFORM_PREFIX.length()) : agentArgs;
        Path dumpDir = null;
        if (retransform && outFile.startsWith(DUMP_PREFIX)) {
            int separator = outFile.indexOf('|', DUMP_PREFIX.length());
            if (separator < 0) throw new IOException("missing dump argument separator");
            dumpDir = Paths.get(new String(Base64.getDecoder().decode(
                    outFile.substring(DUMP_PREFIX.length(), separator)), StandardCharsets.UTF_8));
            outFile = outFile.substring(separator + 1);
        }
        StringBuilder sb = new StringBuilder("[");
        int remaining = MAX_RETRANSFORMS;
        Class<?>[] loaded = inst.getAllLoadedClasses();
        String attribution = transformerAttribution(inst, loaded, sb);
        if (retransform) {
            for (Class<?> c : loaded) {
                if (!CORE.contains(c.getName()) || remaining <= 0) {
                    continue;
                }
                try {
                    remaining--;
                    BytecodeFinding change = inspectBytecode(inst, c, loaded, attribution, dumpDir);
                    if (!change.bodies.isEmpty()) add(sb, c, "关键方法字节码", change.bodies + change.evidence);
                    if (!change.calls.isEmpty()) add(sb, c, "关键类字节码", change.calls + change.evidence);
                } catch (Exception | LinkageError ignored) {
                }
            }
        }
        Map<Class<?>, Map<String, Set<String>>> registrations = GuardianFrameworkRegistry.scan(loaded, retransform);
        for (Map.Entry<Class<?>, Map<String, Set<String>>> entry : registrations.entrySet()) {
            Class<?> c = entry.getKey();
            String bytecode = "";
            if (retransform && !CORE.contains(c.getName()) && remaining > 0) {
                remaining--;
                try {
                    bytecode = inspectBytecode(inst, c, loaded, attribution, dumpDir).detail();
                } catch (Exception | LinkageError ignored) {
                }
            }
            if (bytecode.isEmpty() && (GuardianFrameworkRegistry.generatedProxySubclass(c)
                    || GuardianFrameworkRegistry.origin(c) == null)) {
                continue;
            }
            for (Map.Entry<String, Set<String>> finding : entry.getValue().entrySet()) {
                String detail = String.join("；", finding.getValue());
                if (!bytecode.isEmpty()) detail = detail.isEmpty() ? bytecode : detail + "；" + bytecode;
                add(sb, c, finding.getKey(), detail.startsWith("；") ? detail.substring(1) : detail);
            }
        }
        for (Class<?> c : loaded) {
            try {
                if (c.isArray() || c.isPrimitive() || location(c) != null || registrations.containsKey(c)) {
                    continue;
                }
                boolean framework = false;
                for (String prefix : FRAMEWORKS) {
                    if (c.getName().startsWith(prefix)) {
                        framework = true;
                        break;
                    }
                }
                String kind = componentKind(c);
                if (kind == null && (!framework || Proxy.isProxyClass(c))) {
                    continue;
                }
                String detail = framework ? "框架命名空间无 CodeSource，疑似包名伪装" : "框架组件无 CodeSource";
                if (retransform && !CORE.contains(c.getName()) && remaining > 0) {
                    remaining--;
                    try {
                        String bytecode = inspectBytecode(inst, c, loaded, attribution, dumpDir).detail();
                        if (!bytecode.isEmpty()) detail += "；" + bytecode;
                    } catch (Exception | LinkageError ignored) {
                    }
                }
                add(sb, c, kind == null ? "框架包名" : kind, detail);
            } catch (Exception | LinkageError ignored) {
            }
        }
        Files.write(Paths.get(outFile), sb.append("]").toString().getBytes(StandardCharsets.UTF_8));
    }

    private static URL location(Class<?> c) {
        ProtectionDomain pd = c.getProtectionDomain();
        CodeSource cs = pd == null ? null : pd.getCodeSource();
        return cs == null ? null : cs.getLocation();
    }

    private static byte[] liveClassFile(Instrumentation inst, Class<?> c) throws Exception {
        final byte[][] captured = {null};
        if (inst.isRetransformClassesSupported() && inst.isModifiableClass(c)) {
            ClassFileTransformer observer = new ClassFileTransformer() {
                @Override
                public byte[] transform(ClassLoader loader, String name, Class<?> redefining,
                                        ProtectionDomain pd, byte[] bytes) {
                    if (redefining == c && bytes.length <= GuardianClassFile.MAX_BYTES) {
                        captured[0] = bytes.clone();
                    }
                    return null;
                }
            };
            inst.addTransformer(observer, true);
            try {
                inst.retransformClasses(c);
            } finally {
                inst.removeTransformer(observer);
            }
        }
        return captured[0];
    }

    private static final class BytecodeFinding {
        final String bodies, calls, evidence;

        BytecodeFinding(String bodies, String calls, String evidence) {
            this.bodies = bodies;
            this.calls = calls;
            this.evidence = evidence;
        }

        String detail() {
            return bodies + (!bodies.isEmpty() && !calls.isEmpty() ? "；" : "") + calls + evidence;
        }
    }

    private static BytecodeFinding inspectBytecode(Instrumentation inst, Class<?> c, Class<?>[] loaded,
            String attribution, Path dumpDir) throws Exception {
        byte[] bytes = liveClassFile(inst, c);
        if (bytes == null) return new BytecodeFinding("", "", "");
        GuardianClassFile live = GuardianClassFile.read(bytes);
        GuardianClassFile disk = diskClassFile(c, location(c));
        Set<String> changed = GuardianFrameworkRegistry.generatedProxySubclass(c)
                ? Collections.<String>emptySet() : live.changedBodies(disk);
        if (disk != null) live.calls.removeAll(disk.calls);
        if (changed.isEmpty() && live.calls.isEmpty()) return new BytecodeFinding("", "", "");

        Set<String> methods = new LinkedHashSet<String>(changed);
        for (String call : live.calls) methods.add(call.substring(0, call.lastIndexOf(" → ")));
        Set<String> targets = new LinkedHashSet<String>();
        for (String target : live.addedCalls(disk, methods)) {
            int separator = target.lastIndexOf('.');
            String owner = target.substring(0, separator).replace('/', '.');
            Class<?> resolved = resolveCallOwner(owner, c.getClassLoader(), loaded);
            targets.add(owner + target.substring(separator)
                    + (resolved != null && location(resolved) == null ? " [无 CodeSource]" : ""));
        }
        String evidence = (targets.isEmpty() ? "" : "；" + (disk == null ? "调用目标: " : "新增调用目标: ") + targets)
                + attribution + dumpClass(c, bytes, dumpDir);
        return new BytecodeFinding(changed.isEmpty() ? "" : "相对磁盘方法体发生变化: " + changed,
                live.calls.isEmpty() ? "" : (disk == null ? "无基线，运行时危险调用: "
                        : "相对磁盘新增的危险调用: ") + live.calls, evidence);
    }

    private static Class<?> resolveCallOwner(String owner, ClassLoader caller, Class<?>[] loaded) {
        List<Class<?>> matches = new ArrayList<Class<?>>();
        for (Class<?> type : loaded) {
            if (owner.equals(type.getName())) matches.add(type);
        }
        for (ClassLoader loader = caller; ; loader = loader.getParent()) {
            for (Class<?> match : matches) {
                if (match.getClassLoader() == loader) return match;
            }
            if (loader == null) break;
        }
        return matches.size() == 1 ? matches.get(0) : null;
    }

    private static String dumpClass(Class<?> c, byte[] bytes, Path dumpDir) {
        if (dumpDir == null) return "";
        try {
            StringBuilder sha = new StringBuilder(64);
            for (byte b : MessageDigest.getInstance("SHA-256").digest(bytes)) sha.append(String.format("%02x", b & 0xff));
            String name = c.getName().replaceAll("[^A-Za-z0-9_.$-]", "_");
            Path path = dumpDir.resolve(name.substring(0, Math.min(name.length(), 180))
                    + "." + sha.substring(0, 12) + ".class");
            Files.write(path, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
            return "；重转换前字节码副本: " + path + " (sha256=" + sha + ")";
        } catch (Exception ignored) {
            return "；未能保存重转换回调字节码副本";
        }
    }

    private static String transformerAttribution(Instrumentation inst, Class<?>[] loaded, StringBuilder sb) {
        Set<Class<?>> candidates = new LinkedHashSet<Class<?>>(Arrays.asList(loaded));
        for (String manager : Arrays.asList("mTransformerManager", "mRetransfomableTransformerManager",
                "mRetransformableTransformerManager")) {
            Object list = GuardianFrameworkRegistry.field(GuardianFrameworkRegistry.field(inst, manager), "mTransformerList");
            if (list == null || !list.getClass().isArray()) continue;
            for (int i = 0; i < Array.getLength(list); i++) {
                Object transformer = GuardianFrameworkRegistry.field(Array.get(list, i), "mTransformer");
                if (transformer instanceof ClassFileTransformer) candidates.add(transformer.getClass());
            }
        }
        Set<String> transformers = new LinkedHashSet<String>();
        for (Class<?> c : candidates) {
            try {
                String name = c.getName();
                if (c.isInterface() || !ClassFileTransformer.class.isAssignableFrom(c)
                        || c == GuardianMemShellAgent.class || name.startsWith("GuardianMemShellAgent$")
                        || name.startsWith("java.") || name.startsWith("javax.") || name.startsWith("sun.")
                        || name.startsWith("jdk.")) continue;
                URL loc = location(c);
                String origin = GuardianFrameworkRegistry.origin(c);
                if (origin != null) {
                    add(sb, c, "ClassFileTransformer", loc == null ? "已加载的转换器无 CodeSource"
                            : "已加载的转换器 CodeSource 路径不存在: " + loc);
                }
                transformers.add(name
                        + " (" + (loc == null ? "无 CodeSource" : loc) + ")");
            } catch (RuntimeException | LinkageError ignored) {
            }
        }
        Set<String> agents = new LinkedHashSet<String>();
        try {
            for (String arg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
                if (arg.startsWith("-javaagent:") || arg.startsWith("-agentlib:") || arg.startsWith("-agentpath:")) {
                    int options = arg.indexOf('=');
                    agents.add(options < 0 ? arg : arg.substring(0, options));
                }
            }
        } catch (RuntimeException | LinkageError ignored) {
        }
        return "；已加载 ClassFileTransformer 线索（Instrumentation 按 agent 隔离，无法确认其他 agent 的注册状态或修改者）: "
                + transformers + "；启动 agents: " + agents;
    }

    private static GuardianClassFile diskClassFile(Class<?> c, URL loc) {
        if (loc == null || !"file".equals(loc.getProtocol())) {
            return null;
        }
        String name = c.getName().replace('.', '/') + ".class";
        try {
            File source = new File(loc.toURI());
            if (source.isDirectory()) {
                File classFile = new File(source, name);
                if (!classFile.isFile() || classFile.length() > GuardianClassFile.MAX_BYTES) {
                    return null;
                }
                try (InputStream in = Files.newInputStream(classFile.toPath())) {
                    return GuardianClassFile.read(in);
                }
            }
            try (JarFile jar = new JarFile(source, false)) {
                // The runtime version's entry may not be the archive's base entry.
                if (jar.getManifest() != null && "true".equalsIgnoreCase(
                        jar.getManifest().getMainAttributes().getValue("Multi-Release"))) {
                    return null;
                }
                JarEntry entry = jar.getJarEntry(name);
                if (entry != null && entry.getSize() <= GuardianClassFile.MAX_BYTES) {
                    try (InputStream in = jar.getInputStream(entry)) {
                        return GuardianClassFile.read(in);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static String componentKind(Class<?> c) {
        if (Proxy.isProxyClass(c)) return null;
        Set<Class<?>> types = new LinkedHashSet<Class<?>>();
        collect(c, types);
        for (Class<?> type : types) {
            switch (type.getName()) {
                case "javax.servlet.Filter": case "jakarta.servlet.Filter": return "Filter";
                case "javax.servlet.Servlet": case "jakarta.servlet.Servlet": return "Servlet";
                case "javax.servlet.ServletContextListener": case "jakarta.servlet.ServletContextListener":
                case "javax.servlet.ServletRequestListener": case "jakarta.servlet.ServletRequestListener":
                case "javax.servlet.ServletContextAttributeListener": case "jakarta.servlet.ServletContextAttributeListener":
                case "javax.servlet.ServletRequestAttributeListener": case "jakarta.servlet.ServletRequestAttributeListener":
                case "javax.servlet.http.HttpSessionListener": case "jakarta.servlet.http.HttpSessionListener":
                case "javax.servlet.http.HttpSessionAttributeListener": case "jakarta.servlet.http.HttpSessionAttributeListener":
                    return "Listener";
                case "org.apache.catalina.Valve": return "Valve";
                case "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping":
                case "org.springframework.web.method.HandlerMethod": return "Spring MVC Handler";
                case "org.springframework.web.servlet.HandlerInterceptor": return "Spring MVC HandlerInterceptor";
                case "org.springframework.web.server.WebFilter": return "Spring WebFlux WebFilter";
                case "org.springframework.web.reactive.function.server.HandlerFunction": return "Spring WebFlux HandlerFunction";
                case "org.springframework.web.reactive.function.server.RouterFunction": return "Spring WebFlux RouterFunction";
                case "org.springframework.web.reactive.result.method.annotation.RequestMappingHandlerMapping":
                    return "Spring WebFlux HandlerMapping";
                case "com.opensymphony.xwork2.interceptor.Interceptor":
                case "org.apache.struts2.interceptor.Interceptor": return "Struts2 Interceptor";
                case "com.opensymphony.xwork2.Action":
                case "org.apache.struts2.action.Action": return "Struts2 Action";
                case "io.netty.channel.ChannelHandler": return "Netty ChannelHandler";
                case "org.eclipse.jetty.server.Handler": return "Jetty Handler";
                case "weblogic.servlet.internal.ServletStubImpl": return "WebLogic ServletStub";
                case "weblogic.servlet.internal.FilterManager": return "WebLogic FilterManager";
            }
        }
        for (Annotation a : c.getAnnotations()) {
            String name = a.annotationType().getName();
            if (name.equals("org.springframework.stereotype.Controller")
                    || name.equals("org.springframework.web.bind.annotation.RestController")) {
                return "Spring Controller";
            }
        }
        return null;
    }

    private static void collect(Class<?> c, Set<Class<?>> types) {
        if (c != null && types.add(c)) {
            collect(c.getSuperclass(), types);
            for (Class<?> i : c.getInterfaces()) {
                collect(i, types);
            }
        }
    }

    private static void add(StringBuilder sb, Class<?> c, String kind, String detail) {
        if (sb.length() > 1) {
            sb.append(",");
        }
        ClassLoader loader = c.getClassLoader();
        sb.append("{\"class\":\"").append(esc(c.getName())).append("\",")
            .append("\"kind\":\"").append(esc(kind)).append("\",")
            .append("\"loader\":\"").append(esc(loader == null ? "bootstrap" : loader.getClass().getName()))
            .append("\",\"detail\":\"").append(esc(detail)).append("\"}");
    }

    private static String esc(String x) {
        StringBuilder escaped = new StringBuilder(x.length());
        for (int i = 0; i < x.length(); i++) {
            char ch = x.charAt(i);
            if (ch == '"' || ch == '\\') {
                escaped.append('\\').append(ch);
            } else if (ch < 0x20 || Character.isSurrogate(ch)) {
                escaped.append(String.format("\\u%04x", (int)ch));
            } else {
                escaped.append(ch);
            }
        }
        return escaped.toString();
    }
}
