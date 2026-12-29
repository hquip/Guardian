import com.sun.tools.attach.VirtualMachine;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.lang.instrument.Instrumentation;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.HashSet;
import java.util.Set;

/**
 * Guardian 内存马深度检测 agent（Option B）。
 *
 * 双角色：
 *  - main(pid, outfile)：作为可执行程序，用 Attach API 附加到目标 JVM 并把自身作为 agent 加载。
 *  - agentmain(outfile, inst)：在目标 JVM 内枚举所有已加载的 Filter/Servlet/Listener 实现类，
 *    找出「无磁盘 class 来源(CodeSource.location 为 null)」= 运行时 defineClass 动态注入的组件，
 *    即典型 Java 内存马（与是否加密/混淆无关，看的是"有对象但无磁盘文件"这一语义事实）。
 *  结果以 JSON 写入 outfile，供 Guardian(Go) 读取。
 */
public class GuardianMemShellAgent {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: GuardianMemShellAgent <pid> <outfile>");
            System.exit(2);
        }
        String pid = args[0];
        String outFile = args[1];
        String self = new File(GuardianMemShellAgent.class.getProtectionDomain()
                .getCodeSource().getLocation().toURI()).getAbsolutePath();
        VirtualMachine vm = VirtualMachine.attach(pid);
        try {
            vm.loadAgent(self, outFile);
        } finally {
            vm.detach();
        }
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        StringBuilder sb = new StringBuilder();
        sb.append("[");
        boolean first = true;
        Class<?>[] classes = inst.getAllLoadedClasses();
        for (Class<?> c : classes) {
            try {
                String kind = servletKind(c);
                if (kind == null) {
                    continue;
                }
                ProtectionDomain pd = c.getProtectionDomain();
                CodeSource cs = (pd != null) ? pd.getCodeSource() : null;
                String loc = (cs != null && cs.getLocation() != null) ? cs.getLocation().toString() : null;
                if (loc != null) {
                    continue; // 有磁盘来源 = 正常加载，跳过
                }
                if (!first) {
                    sb.append(",");
                }
                first = false;
                sb.append("{\"class\":\"").append(esc(c.getName())).append("\",")
                        .append("\"kind\":\"").append(esc(kind)).append("\",")
                        .append("\"loader\":\"").append(esc(String.valueOf(c.getClassLoader()))).append("\"}");
            } catch (Throwable ignore) {
            }
        }
        sb.append("]");
        FileWriter w = null;
        try {
            w = new FileWriter(agentArgs);
            w.write(sb.toString());
        } catch (IOException ignore) {
        } finally {
            if (w != null) {
                try {
                    w.close();
                } catch (IOException ignore) {
                }
            }
        }
    }

    private static String servletKind(Class<?> c) {
        for (Class<?> i : allInterfaces(c)) {
            String n = i.getName();
            if (n.equals("javax.servlet.Filter") || n.equals("jakarta.servlet.Filter")) {
                return "Filter";
            }
            if (n.equals("javax.servlet.Servlet") || n.equals("jakarta.servlet.Servlet")) {
                return "Servlet";
            }
            if (n.equals("javax.servlet.ServletContextListener") || n.equals("jakarta.servlet.ServletContextListener")
                    || n.equals("javax.servlet.ServletRequestListener") || n.equals("jakarta.servlet.ServletRequestListener")) {
                return "Listener";
            }
            if (n.equals("org.apache.catalina.Valve")) {
                return "Valve";
            }
        }
        return null;
    }

    private static Set<Class<?>> allInterfaces(Class<?> c) {
        Set<Class<?>> s = new HashSet<Class<?>>();
        for (Class<?> x = c; x != null && x != Object.class; x = x.getSuperclass()) {
            for (Class<?> i : x.getInterfaces()) {
                collect(i, s);
            }
        }
        return s;
    }

    private static void collect(Class<?> i, Set<Class<?>> s) {
        if (s.add(i)) {
            for (Class<?> p : i.getInterfaces()) {
                collect(p, s);
            }
        }
    }

    private static String esc(String x) {
        if (x == null) {
            return "";
        }
        return x.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
