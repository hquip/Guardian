import com.sun.tools.attach.VirtualMachine;

import java.io.File;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.annotation.Annotation;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.Arrays;
import java.util.LinkedHashSet;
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
    private static final Set<String> APIS = new LinkedHashSet<String>(Arrays.asList(
        "java/lang/Runtime", "java/lang/ProcessBuilder", "javax/script/ScriptEngine",
        "defineClass", "javax/naming/InitialContext", "java/net/URLClassLoader"
    ));
    private static final int MAX_RETRANSFORMS = 128;
    private static final String RETRANSFORM_PREFIX = "retransform=1|";

    public static void main(String[] args) throws Exception {
        if (args.length < 2 || args.length > 3 || (args.length == 3 && !"--retransform".equals(args[2]))) {
            System.err.println("usage: GuardianMemShellAgent <pid> <outfile> [--retransform]");
            System.exit(2);
        }
        String pid = args[0];
        String outFile = args[1];
        if (outFile.startsWith(RETRANSFORM_PREFIX)) {
            outFile = "." + File.separator + outFile;
        }
        boolean retransform = args.length == 3;
        if (retransform) {
            System.err.println("Warning: retransformation can undo one-shot ClassFileTransformer changes, altering service behavior and evidence.");
        }
        String self = new File(GuardianMemShellAgent.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI()).getAbsolutePath();
        VirtualMachine vm = VirtualMachine.attach(pid);
        try {
            vm.loadAgent(self, retransform ? RETRANSFORM_PREFIX + outFile : outFile);
        } finally {
            vm.detach();
        }
    }

    public static void agentmain(String agentArgs, Instrumentation inst) throws IOException {
        boolean retransform = agentArgs.startsWith(RETRANSFORM_PREFIX);
        String outFile = retransform ? agentArgs.substring(RETRANSFORM_PREFIX.length()) : agentArgs;
        StringBuilder sb = new StringBuilder("[");
        int remaining = MAX_RETRANSFORMS;
        Class<?>[] loaded = inst.getAllLoadedClasses();
        if (retransform) {
            for (Class<?> c : loaded) {
                if (!CORE.contains(c.getName()) || remaining <= 0) {
                    continue;
                }
                try {
                    remaining--;
                    Set<String> live = liveAPIs(inst, c);
                    if (!live.isEmpty()) {
                        Set<String> disk = diskAPIs(c, location(c));
                        if (disk != null) {
                            live.removeAll(disk);
                        }
                        if (!live.isEmpty()) {
                            add(sb, c, "关键类字节码", (disk == null ? "无基线，运行时常量池引用: "
                                    : "相对磁盘新增的常量池引用: ") + live);
                        }
                    }
                } catch (Exception | LinkageError ignored) {
                }
            }
        }
        for (Class<?> c : loaded) {
            try {
                if (c.isArray() || c.isPrimitive() || location(c) != null) {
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
                        Set<String> refs = liveAPIs(inst, c);
                        if (!refs.isEmpty()) {
                            detail += "；运行时常量池引用: " + refs;
                        }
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

    private static Set<String> liveAPIs(Instrumentation inst, Class<?> c) throws Exception {
        final byte[][] captured = {null};
        if (inst.isRetransformClassesSupported() && inst.isModifiableClass(c)) {
            ClassFileTransformer observer = new ClassFileTransformer() {
                @Override
                public byte[] transform(ClassLoader loader, String name, Class<?> redefining,
                                        ProtectionDomain pd, byte[] bytes) {
                    if (redefining == c && bytes.length <= 4 * 1024 * 1024) {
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
        return captured[0] == null ? new LinkedHashSet<String>()
                : constantPoolAPIs(new ByteArrayInputStream(captured[0]));
    }

    private static Set<String> diskAPIs(Class<?> c, URL loc) {
        if (loc == null || !"file".equals(loc.getProtocol())) {
            return null;
        }
        String name = c.getName().replace('.', '/') + ".class";
        try {
            File source = new File(loc.toURI());
            if (source.isDirectory()) {
                File classFile = new File(source, name);
                if (!classFile.isFile() || classFile.length() > 4 * 1024 * 1024) {
                    return null;
                }
                try (InputStream in = Files.newInputStream(classFile.toPath())) {
                    return constantPoolAPIs(in);
                }
            }
            try (JarFile jar = new JarFile(source, false)) {
                // The runtime version's entry may not be the archive's base entry.
                if (jar.getManifest() != null && "true".equalsIgnoreCase(
                        jar.getManifest().getMainAttributes().getValue("Multi-Release"))) {
                    return null;
                }
                JarEntry entry = jar.getJarEntry(name);
                if (entry != null && entry.getSize() <= 4 * 1024 * 1024) {
                    try (InputStream in = jar.getInputStream(entry)) {
                        return constantPoolAPIs(in);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static Set<String> constantPoolAPIs(InputStream input) throws IOException {
        DataInputStream in = new DataInputStream(new java.io.BufferedInputStream(input));
        if (in.readInt() != 0xCAFEBABE) {
            throw new IOException("not a class file");
        }
        in.readInt();
        int count = in.readUnsignedShort();
        Set<String> found = new LinkedHashSet<String>();
        for (int i = 1; i < count; i++) {
            switch (in.readUnsignedByte()) {
                case 1:
                    String value = in.readUTF();
                    if (APIS.contains(value)) {
                        found.add(value);
                    }
                    break;
                case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
                    in.readInt();
                    break;
                case 5: case 6:
                    in.readLong();
                    i++;
                    break;
                case 7: case 8: case 16: case 19: case 20:
                    in.readUnsignedShort();
                    break;
                case 15:
                    in.readUnsignedByte();
                    in.readUnsignedShort();
                    break;
                default:
                    throw new IOException("invalid constant pool tag");
            }
        }
        return found;
    }

    private static String componentKind(Class<?> c) {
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
                case "com.opensymphony.xwork2.interceptor.Interceptor": return "Struts2 Interceptor";
                case "com.opensymphony.xwork2.Action": return "Struts2 Action";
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
