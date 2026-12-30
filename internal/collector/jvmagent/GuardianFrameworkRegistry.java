import java.io.File;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.management.MBeanServer;
import javax.management.MBeanServerFactory;
import javax.management.ObjectName;

final class GuardianFrameworkRegistry {
    private static final int LIMIT = 512;
    private static final int MAX_FINDINGS = 256;
    private static final String MVC = "org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping";
    private static final String FLUX = "org.springframework.web.reactive.result.method.annotation.RequestMappingHandlerMapping";
    private static final String FACTORY_BEAN = "org.springframework.beans.factory.FactoryBean";
    private static final String HANDLER_METHOD = "org.springframework.web.method.HandlerMethod";
    private static final String[] THREAD_LINKS = {"this$0", "val$runnable", "runnable", "task", "_job", "_server",
            "_handler", "_context", "_managed", "context", "servletContext", "request", "connection",
            "endpoint", "handler", "proto", "adapter", "connector", "service", "engine"};
    private final Map<String, List<Class<?>>> classes = new LinkedHashMap<String, List<Class<?>>>();
    private final Map<Class<?>, String> origins = new IdentityHashMap<Class<?>, String>();
    private final Set<Object> seen = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    private final Set<Object> threadObjects = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());
    private final Set<ClassLoader> loaders = Collections.newSetFromMap(new IdentityHashMap<ClassLoader, Boolean>());
    private final Map<Class<?>, Map<String, Set<String>>> findings = new LinkedHashMap<Class<?>, Map<String, Set<String>>>();
    private final boolean inspectBytecode;
    private final long deadline = System.nanoTime() + 2_000_000_000L;

    private GuardianFrameworkRegistry(boolean inspectBytecode) {
        this.inspectBytecode = inspectBytecode;
    }

    static Map<Class<?>, Map<String, Set<String>>> scan(Class<?>[] loaded, boolean inspectBytecode) {
        GuardianFrameworkRegistry scan = new GuardianFrameworkRegistry(inspectBytecode);
        scan.attempt(() -> {
            for (Class<?> type : loaded) {
                ClassLoader loader = type.getClassLoader();
                if (loader != null) {
                    scan.loaders.add(loader);
                }
                scan.classes.computeIfAbsent(type.getName(), key -> new ArrayList<Class<?>>()).add(type);
            }
        });
        scan.attempt(scan::springRoots);
        scan.attempt(scan::tomcatMBeans);
        scan.attempt(scan::jettyMBeans);
        scan.attempt(scan::jettyShutdownRoots);
        scan.attempt(scan::loaderRoots);
        scan.attempt(scan::threadRoots);
        scan.attempt(scan::weblogicRoots);
        return scan.findings;
    }

    private boolean active() {
        return System.nanoTime() < deadline;
    }

    private void attempt(Runnable task) {
        if (active()) {
            try {
                task.run();
            } catch (Throwable ignored) {
            }
        }
    }

    private boolean visit(Object value) {
        return value != null && active() && seen.size() < LIMIT && seen.add(value);
    }

    private List<Class<?>> loaded(String name) {
        return classes.getOrDefault(name, Collections.<Class<?>>emptyList());
    }

    private void springRoots() {
        if (!loaded("org.springframework.boot.SpringApplicationShutdownHook").isEmpty()) {
            for (Class<?> boot : loaded("org.springframework.boot.SpringApplication")) {
                for (Object context : elements(field(field(boot, "shutdownHook"), "contexts"))) {
                    spring(context);
                }
            }
        }
        for (Class<?> loader : loaded("org.springframework.web.context.ContextLoader")) {
            spring(field(loader, "currentContext"));
            for (Object context : elements(field(loader, "currentContextPerThread"))) {
                spring(context);
            }
        }
    }

    private void tomcatMBeans() {
        if (loaded("org.apache.catalina.core.StandardContext").isEmpty()) {
            return;
        }
        for (MBeanServer server : MBeanServerFactory.findMBeanServer(null)) {
            try {
                int checked = 0;
                for (ObjectName name : server.queryNames(new ObjectName("*:j2eeType=WebModule,*"), null)) {
                    if (!active() || checked++ >= LIMIT) break;
                    try {
                        String implementation = server.getMBeanInfo(name).getClassName();
                        if ("org.apache.catalina.core.StandardContext".equals(implementation)
                                || "org.apache.catalina.mbeans.ContextMBean".equals(implementation)) {
                            attempt(() -> tomcat(mbeanResource(server, name)));
                        }
                    } catch (Exception | LinkageError ignored) {
                    }
                }
            } catch (Exception | LinkageError ignored) {
            }
        }
    }

    private static Object mbeanResource(MBeanServer server, ObjectName name) {
        try {
            return server.getAttribute(name, "managedResource");
        } catch (Exception | LinkageError ignored) {
            return null;
        }
    }

    private void jettyMBeans() {
        if (loaded("org.eclipse.jetty.server.Server").isEmpty()) return;
        for (MBeanServer server : MBeanServerFactory.findMBeanServer(null)) {
            try {
                int checked = 0;
                for (ObjectName name : server.queryNames(new ObjectName("org.eclipse.jetty.*:*"), null)) {
                    if (!active() || checked++ >= LIMIT) break;
                    Object bean = mbeanResource(server, name);
                    if (is(bean, "org.eclipse.jetty.server.Handler")) jetty(bean);
                }
            } catch (Exception | LinkageError ignored) {
            }
        }
    }

    private void jettyShutdownRoots() {
        for (Class<?> shutdown : loaded("org.eclipse.jetty.util.thread.ShutdownThread")) {
            for (Object handler : elements(field(field(shutdown, "_thread"), "_lifeCycles"))) jetty(handler);
        }
    }

    private void loaderRoots() {
        int checked = 0;
        for (ClassLoader cl : loaders) {
            if (!active() || checked++ >= LIMIT) break;
            loader(cl);
        }
    }

    private void loader(ClassLoader cl) {
        if (is(cl, "org.apache.catalina.loader.WebappClassLoaderBase")) {
            tomcat(first(field(field(cl, "resources"), "context"), call(field(cl, "resources"), "getContext")));
        }
        if (className(cl).startsWith("org.eclipse.jetty.") && className(cl).endsWith("WebAppClassLoader")) {
            jetty(first(field(cl, "_context"), call(cl, "getContext")));
        }
    }

    private void tomcat(Object context) {
        if (!is(context, "org.apache.catalina.core.StandardContext") || !visit(context)) return;
        String scope = text(call(context, "getPath"));
        if (scope.isEmpty()) scope = "/";
        List<Object> filterMaps = elements(call(context, "findFilterMaps"));
        for (Object def : elements(call(context, "findFilterDefs"))) {
            String name = text(call(def, "getFilterName"));
            Object filter = first(field(def, "filter"), field(mapGet(field(context, "filterConfigs"), name), "filter"));
            Object type = first(filter, loadedIn(text(call(def, "getFilterClass")), context));
            List<String> paths = new ArrayList<String>();
            for (Object map : filterMaps) {
                if (name.equals(text(call(map, "getFilterName")))) paths.addAll(strings(call(map, "getURLPatterns")));
                if (paths.size() >= 32) break;
            }
            finding(type, "Tomcat Filter 注册表", scope, name, paths);
            struts(filter, scope);
        }
        for (Object wrapper : elements(call(context, "findChildren"))) {
            Object servlet = field(wrapper, "instance");
            String name = text(call(wrapper, "getName"));
            finding(first(servlet, loadedIn(text(call(wrapper, "getServletClass")), context)), "Tomcat Servlet 注册表",
                    scope, name, strings(call(wrapper, "findMappings")));
            spring(field(servlet, "webApplicationContext"));
        }
        for (Object listener : elements(call(context, "getApplicationEventListeners"))) {
            finding(listener, "Tomcat Listener 注册表", scope, "", Collections.<String>emptyList());
        }
        for (Object listener : elements(call(context, "getApplicationLifecycleListeners"))) {
            finding(listener, "Tomcat Listener 注册表", scope, "", Collections.<String>emptyList());
        }
        Object pipeline = call(context, "getPipeline");
        Object valve = field(pipeline, "first");
        int valves = 0;
        while (valve != null && valves++ < LIMIT && active()) {
            finding(valve, "Tomcat Valve 注册表", scope, "", Collections.<String>emptyList());
            valve = field(valve, "next");
        }
        finding(field(pipeline, "basic"), "Tomcat Valve 注册表", scope, "basic", Collections.<String>emptyList());
        servletContext(call(context, "getServletContext"));
    }

    private void servletContext(Object context) {
        for (Object key : elements(call(context, "getAttributeNames"))) {
            if (key instanceof String && (((String) key).equals("org.springframework.web.context.WebApplicationContext.ROOT")
                    || ((String) key).startsWith("org.springframework.web.servlet.FrameworkServlet.CONTEXT."))) {
                spring(call(context, "getAttribute", String.class, key));
            }
        }
    }

    private void spring(Object context) {
        if (context == null || !visit(context)) return;
        Object factory = field(context, "beanFactory");
        Object singletons = field(factory, "singletonObjects");
        Object factoryProducts = field(factory, "factoryBeanObjectCache");
        for (Map.Entry<?, ?> bean : entries(singletons)) {
            Object value = bean.getValue();
            if (is(value, MVC)) springMapping(value, false, singletons, factoryProducts);
            if (is(value, FLUX)) springMapping(value, true, singletons, factoryProducts);
            if (is(value, "org.springframework.web.server.WebFilter")) {
                finding(value, "Spring WebFlux WebFilter 注册表", "", text(bean.getKey()), Collections.<String>emptyList());
            }
            if (is(value, "org.springframework.web.reactive.function.server.RouterFunction")) {
                finding(value, "Spring WebFlux RouterFunction 注册表", "", text(bean.getKey()), Collections.<String>emptyList());
            }
            if (is(value, "org.springframework.web.reactive.function.server.support.RouterFunctionMapping")) {
                router(field(value, "routerFunction"), "", 0);
            }
        }
        spring(field(context, "parent"));
        Object web = field(context, "webServer");
        Object tomcat = field(web, "tomcat");
        for (Object host : elements(call(call(tomcat, "getEngine"), "findChildren"))) {
            for (Object child : elements(call(host, "findChildren"))) tomcat(child);
        }
        jetty(field(web, "server"));
    }

    private void springMapping(Object mapping, boolean flux, Object singletons, Object factoryProducts) {
        if (!visit(mapping)) return;
        String label = flux ? "Spring WebFlux 路由注册表" : "Spring MVC 路由注册表";
        Object registry = field(mapping, "mappingRegistry");
        Object backing = first(field(registry, "registry"), field(registry, "mappingLookup"));
        for (Map.Entry<?, ?> entry : entries(backing)) {
            Object method = first(field(entry.getValue(), "handlerMethod"), entry.getValue());
            Object controller = springController(method, singletons, factoryProducts);
            Object info = entry.getKey();
            Object patterns = first(call(info, "getPatternValues"), call(call(info, "getPatternsCondition"), "getPatterns"));
            finding(controller, label, "", "", strings(patterns), handlerMethod(field(method, "method")));
        }
        if (!flux) {
            for (Object interceptor : elements(field(mapping, "adaptedInterceptors"))) {
                Object wrapped = field(interceptor, "interceptor");
                List<String> paths = strings(first(call(interceptor, "getIncludePathPatterns"), call(interceptor, "getPathPatterns")));
                finding(first(wrapped, interceptor), "Spring MVC Interceptor 注册表", "", "", paths);
            }
        }
    }

    private static Object springController(Object method, Object singletons, Object factoryProducts) {
        Object bean = field(method, "bean");
        if (bean instanceof String) {
            String name = (String) bean;
            bean = mapGet(singletons, name);
            if (is(bean, FACTORY_BEAN)) bean = mapGet(factoryProducts, name);
        }
        return first(bean, call(method, "getBeanType"), field(method, "method"));
    }

    private void router(Object route, String scope, int depth) {
        if (depth >= 6 || !visit(route)) return;
        String here = scope + predicatePath(field(route, "predicate"), 0);
        finding(field(route, "handlerFunction"), "Spring WebFlux HandlerFunction 注册表", here, "", Collections.<String>emptyList());
        finding(route, "Spring WebFlux RouterFunction 注册表", here, "", Collections.<String>emptyList());
        for (String member : new String[]{"routerFunction", "first", "second", "other"}) {
            router(field(route, member), here, depth + 1);
        }
        for (Object child : elements(field(route, "routerFunctions"))) router(child, here, depth + 1);
    }

    private static String predicatePath(Object predicate, int depth) {
        if (predicate == null || depth >= 6 || !className(predicate).startsWith("org.springframework.")) return "";
        Object pattern = first(field(predicate, "pattern"), field(predicate, "pathPattern"));
        String path = pattern instanceof String ? text(pattern) : text(call(pattern, "getPatternString"));
        if (!path.isEmpty()) return path;
        path = predicatePath(field(predicate, "left"), depth + 1);
        return path.isEmpty() ? predicatePath(field(predicate, "right"), depth + 1) : path;
    }

    private void struts(Object filter, String scope) {
        if (!is(filter, "org.apache.struts2.dispatcher.filter.StrutsPrepareAndExecuteFilter")
                && !is(filter, "org.apache.struts2.dispatcher.filter.StrutsPrepareFilter")
                && !is(filter, "org.apache.struts2.dispatcher.ng.filter.StrutsPrepareAndExecuteFilter")
                && !is(filter, "org.apache.struts2.dispatcher.ng.filter.StrutsPrepareFilter")) return;
        Object dispatcher = field(filter, "dispatcher");
        if (dispatcher == null) dispatcher = field(field(filter, "prepare"), "dispatcher");
        if (!visit(dispatcher)) return;
        Object manager = field(dispatcher, "configurationManager");
        Object config = field(manager, "configuration");
        Object runtime = first(field(config, "runtimeConfiguration"), call(config, "getRuntimeConfiguration"));
        Object webLoader = call(field(dispatcher, "servletContext"), "getClassLoader");
        Object actionOwner = webLoader instanceof ClassLoader ? webLoader : filter;
        for (Map.Entry<?, ?> namespace : entries(first(field(runtime, "namespaceActionConfigs"), call(runtime, "getActionConfigs")))) {
            for (Map.Entry<?, ?> action : entries(namespace.getValue())) {
                String name = text(action.getKey());
                String path = text(namespace.getKey());
                path += (path.endsWith("/") ? "" : "/") + name;
                Object cfg = action.getValue();
                finding(loadedIn(text(call(cfg, "getClassName")), actionOwner), "Struts2 Action 注册表", scope, name,
                        Collections.singletonList(path));
                for (Object mapping : elements(call(cfg, "getInterceptors"))) {
                    finding(first(field(mapping, "interceptor"), call(mapping, "getInterceptor")), "Struts2 Interceptor 注册表",
                            scope, text(call(mapping, "getName")), Collections.singletonList(path));
                }
            }
        }
    }

    private void threadRoots() {
        if (loaded("io.netty.util.concurrent.FastThreadLocalThread").isEmpty()
                && loaded("weblogic.work.ExecuteThread").isEmpty()
                && loaded("org.eclipse.jetty.server.Server").isEmpty()
                && loaded("org.apache.catalina.core.StandardContext").isEmpty()) return;
        ThreadGroup root = Thread.currentThread().getThreadGroup();
        while (root.getParent() != null) root = root.getParent();
        Thread[] threads = new Thread[2048];
        int count = root.enumerate(threads, true);
        for (int i = 0; i < count && active(); i++) {
            final Thread t = threads[i];
            if (t == null) continue;
            attempt(() -> loader(t.getContextClassLoader()));
            if (is(t, "io.netty.util.concurrent.FastThreadLocalThread")) {
                Object locals = field(t, "threadLocalMap");
                for (Object value : elements(field(locals, "indexedVariables"))) netty(value);
            }
            if (is(t, "weblogic.work.ExecuteThread")) {
                threadGraph(field(t, "currentWork"), 0);
            }
            threadGraph(field(t, "target"), 0);
        }
    }

    private void threadGraph(Object value, int depth) {
        if (value == null || depth > 8 || !active() || threadObjects.size() >= LIMIT) return;
        String name = className(value);
        if (!name.startsWith("org.eclipse.jetty.") && !name.startsWith("org.apache.catalina.")
                && !name.startsWith("org.apache.tomcat.") && !name.startsWith("io.netty.")
                && !name.startsWith("weblogic.")) return;
        if (!threadObjects.add(value)) return;
        if (is(value, "org.apache.catalina.core.StandardContext")) tomcat(value);
        if (is(value, "org.eclipse.jetty.server.Handler")) jetty(value);
        if (is(value, "weblogic.servlet.internal.WebAppServletContext")) weblogic(value);
        if (is(value, "io.netty.channel.nio.NioEventLoop")) netty(value);
        for (String slot : THREAD_LINKS) {
            threadGraph(field(value, slot), depth + 1);
        }
        if (is(value, "org.apache.catalina.Container")) {
            for (Object child : elements(call(value, "findChildren"))) threadGraph(child, depth + 1);
        }
    }

    private void netty(Object loop) {
        if (!is(loop, "io.netty.channel.nio.NioEventLoop") || !visit(loop)) return;
        Object selector = first(field(loop, "unwrappedSelector"), field(loop, "selector"));
        if (!(selector instanceof Selector)) return;
        attempt(() -> {
            int checked = 0;
            for (SelectionKey key : ((Selector) selector).keys()) {
                if (!active() || checked++ >= LIMIT) break;
                Object channel = key.attachment();
                if (is(channel, "io.netty.channel.Channel")) {
                    Object pipeline = field(channel, "pipeline");
                    Object ctx = field(field(pipeline, "head"), "next");
                    int count = 0;
                    while (ctx != null && count++ < LIMIT && active()) {
                        finding(field(ctx, "handler"), "Netty Pipeline 注册表", "", text(field(ctx, "name")),
                                Collections.<String>emptyList());
                        ctx = field(ctx, "next");
                    }
                }
            }
        });
    }

    private void jetty(Object handler) {
        if (!is(handler, "org.eclipse.jetty.server.Handler") || !visit(handler)) return;
        String scope = text(call(handler, "getContextPath"));
        Object servlet = call(handler, "getServletHandler");
        if (servlet != null) {
            jettyHolders(servlet, scope, true);
            jettyHolders(servlet, scope, false);
            servletContext(call(handler, "getServletContext"));
        }
        for (Object child : elements(call(handler, "getHandlers"))) jettyChild(child, scope);
        jettyChild(call(handler, "getHandler"), scope);
    }

    private void jettyChild(Object child, String scope) {
        finding(child, "Jetty Handler 注册表", scope, "", Collections.<String>emptyList());
        jetty(child);
    }

    private void jettyHolders(Object handler, String scope, boolean filters) {
        String nameGetter = filters ? "getFilterName" : "getServletName";
        for (Object holder : elements(call(handler, filters ? "getFilters" : "getServlets"))) {
            String name = text(call(holder, "getName"));
            List<String> paths = new ArrayList<String>();
            for (Object map : elements(call(handler, filters ? "getFilterMappings" : "getServletMappings"))) {
                if (name.equals(text(call(map, nameGetter)))) paths.addAll(strings(call(map, "getPathSpecs")));
            }
            Object instance = first(field(holder, "_filter"), field(holder, "_servlet"), field(holder, "_instance"));
            finding(first(instance, call(holder, "getHeldClass")), filters ? "Jetty Filter 注册表" : "Jetty Servlet 注册表",
                    scope, name, paths);
            if (filters) struts(instance, scope);
            else spring(field(instance, "webApplicationContext"));
        }
    }

    private void weblogicRoots() {
        for (Class<?> registry : loaded("weblogic.servlet.internal.WebServerRegistry")) {
            Object value = first(field(registry, "instance"), field(registry, "INSTANCE"));
            Object manager = field(value, "httpServerManager");
            for (Object server : elements(field(manager, "httpServers"))) {
                Object contexts = field(server, "servletContextManager");
                for (Object context : elements(field(contexts, "contextTable"))) weblogic(context);
            }
        }
    }

    private void weblogic(Object context) {
        if (!is(context, "weblogic.servlet.internal.WebAppServletContext") || !visit(context)) return;
        String scope = text(call(context, "getContextPath"));
        for (Map.Entry<?, ?> def : entries(call(context, "getFilterRegistrations"))) {
            List<String> paths = strings(call(def.getValue(), "getUrlPatternMappings"));
            finding(loadedIn(text(call(def.getValue(), "getClassName")), context), "WebLogic Filter 注册表",
                    scope, text(def.getKey()), paths);
        }
        for (Map.Entry<?, ?> def : entries(call(context, "getServletRegistrations"))) {
            finding(loadedIn(text(call(def.getValue(), "getClassName")), context), "WebLogic Servlet 注册表",
                    scope, text(def.getKey()), strings(call(def.getValue(), "getMappings")));
        }
        Object manager = field(context, "filterManager");
        finding(manager, "WebLogic FilterManager 注册表", scope, "", Collections.<String>emptyList());
        for (Map.Entry<?, ?> stub : entries(field(context, "servletStubs"))) {
            Object value = stub.getValue();
            finding(value, "WebLogic ServletStub 注册表", scope, text(stub.getKey()), Collections.<String>emptyList());
        }
        servletContext(context);
    }

    private Class<?> loadedIn(String name, Object owner) {
        if (name.isEmpty()) return null;
        List<Class<?>> matches = loaded(name);
        if (owner instanceof ClassLoader) {
            for (ClassLoader cl = (ClassLoader) owner; cl != null; cl = cl.getParent()) {
                for (Class<?> match : matches) if (match.getClassLoader() == cl) return match;
            }
        } else {
            Object cl = call(owner, "getClassLoader");
            if (!(cl instanceof ClassLoader)) cl = owner.getClass().getClassLoader();
            for (Class<?> match : matches) if (match.getClassLoader() == cl) return match;
        }
        return matches.size() == 1 ? matches.get(0) : null;
    }

    private void finding(Object value, String label, String scope, String name, List<String> paths) {
        finding(value, label, scope, name, paths, "");
    }

    private void finding(Object value, String label, String scope, String name, List<String> paths, String method) {
        if (value == null || !active()) return;
        String registration = (scope.isEmpty() ? "" : "；上下文 " + scope)
                + (name.isEmpty() ? "" : "；注册名 " + name) + (paths.isEmpty() ? "" : "；映射 " + paths);
        new Dispatch(label, registration).resolve(value, method, 0);
    }

    private static String handlerMethod(Object value) {
        if (!(value instanceof Method)) return "";
        Method method = (Method) value;
        return "；实际执行方法: " + method.getDeclaringClass().getName() + "#" + method.getName();
    }

    private static boolean generatedProxyName(String name) {
        return name.contains("$$EnhancerBy") || name.contains("$$SpringCGLIB$$")
                || name.contains("$ByteBuddy$") || name.contains("_$$_jvst");
    }

    static boolean generatedProxySubclass(Class<?> type) {
        Class<?> parent = type.getSuperclass();
        return parent != null && parent != Object.class && generatedProxyName(type.getName());
    }

    private final class Dispatch {
        private final String label, registration;
        private final Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>());

        Dispatch(String label, String registration) {
            this.label = label;
            this.registration = registration;
        }

        private void resolve(Object value, String method, int depth) {
            if (value == null || depth >= 8 || visited.size() >= 64 || !active() || !visited.add(value)) return;
            if (value instanceof Method) {
                Method target = (Method) value;
                record(target.getDeclaringClass(), label, handlerMethod(target) + registration);
                return;
            }
            Class<?> type = value instanceof Class ? (Class<?>) value : value.getClass();
            String name = type.getName();
            if (type.isArray() || type.isPrimitive()) return;
            if (is(value, HANDLER_METHOD)) {
                Object target = field(value, "method");
                resolve(springController(value, null, null), handlerMethod(target), depth + 1);
                return;
            }
            if (Proxy.isProxyClass(type) && !(value instanceof Class)) {
                try {
                    resolve(Proxy.getInvocationHandler(value), method, depth + 1);
                    return;
                } catch (RuntimeException | LinkageError ignored) {
                }
            }
            if (type.getClassLoader() == null) return;
            if (generatedProxyName(name)) {
                for (int i = 0; i <= 5; i++) callback(field(value, "CGLIB$CALLBACK_" + i), method, depth + 1);
                for (String member : new String[]{"handler", "delegate", "interceptor", "$handler", "methodHandler"}) {
                    callback(field(value, member), method, depth + 1);
                }
                Class<?> parent = type.getSuperclass();
                if (parent != null && parent != Object.class) {
                    resolve(parent, method, depth + 1);
                    if (inspectBytecode) record(type, label, method + registration);
                    return;
                }
            }
            if ((name.contains("$$Lambda$") || name.contains("$$Lambda/")) && !(value instanceof Class)) {
                for (Field member : type.getDeclaredFields()) {
                    if (!Modifier.isStatic(member.getModifiers()) && member.getName().startsWith("arg$")) {
                        resolve(field(value, member.getName()), method, depth + 1);
                    }
                }
            }
            if (value instanceof InvocationHandler) {
                Object advised = field(value, "advised");
                if (advised != null) {
                    advised(advised, method, depth + 1);
                } else {
                    for (String member : new String[]{"target", "delegate", "handler", "method", "arg$1"}) {
                        resolve(field(value, member), method, depth + 1);
                    }
                }
            }
            record(type, label, method + registration);
        }

        private void callback(Object callback, String method, int depth) {
            resolve(callback, method, depth);
            advised(field(callback, "advised"), method, depth);
        }

        private void advised(Object value, String method, int depth) {
            if (value == null || !active()) return;
            Object source = field(value, "targetSource");
            resolve(first(field(source, "target"), field(source, "targetClass")), method, depth);
            advice(field(value, "advisors"), method, depth);
            advice(field(value, "methodInterceptors"), method, depth);
            advice(field(value, "methodCache"), method, depth);
        }

        private void advice(Object value, String method, int depth) {
            if (value == null || depth >= 8 || !active()) return;
            if (value.getClass().isArray() || (value.getClass().getClassLoader() == null
                    && (value instanceof Iterable || value instanceof Map))) {
                for (Object item : elements(value)) advice(item, method, depth + 1);
            } else {
                resolve(value, method, depth);
                resolve(field(value, "advice"), method, depth + 1);
                resolve(field(value, "interceptor"), method, depth + 1);
                resolve(field(value, "aspectJAdviceMethod"), method, depth + 1);
            }
        }
    }

    private void record(Class<?> type, String label, String registration) {
        if (type.getClassLoader() == null) return;
        if (!origins.containsKey(type)) origins.put(type, origin(type));
        String origin = origins.get(type);
        if ((origin == null && !inspectBytecode) || (!findings.containsKey(type) && findings.size() >= MAX_FINDINGS)) return;
        String detail = (origin == null ? "" : origin) + registration;
        Map<String, Set<String>> byKind = findings.computeIfAbsent(type, key -> new LinkedHashMap<String, Set<String>>());
        Set<String> registered = byKind.computeIfAbsent(label, key -> new LinkedHashSet<String>());
        if (registered.size() < 16) registered.add(detail.length() > 512 ? detail.substring(0, 512) : detail);
    }

    static String origin(Class<?> type) {
        try {
            return origin(codeSource(type));
        } catch (Exception | LinkageError ignored) {
            return null;
        }
    }

    private static URL codeSource(Class<?> type) {
        ProtectionDomain domain = type.getProtectionDomain();
        CodeSource source = domain == null ? null : domain.getCodeSource();
        return source == null ? null : source.getLocation();
    }

    private static String origin(URL loc) throws java.net.URISyntaxException {
        if (loc == null) return "已注册组件无 CodeSource";
        if ("file".equals(loc.getProtocol()) && !new File(loc.toURI()).exists()) return "已注册组件的 CodeSource 路径不存在";
        return null;
    }

    private static Object call(Object value, String name) {
        return call(value, name, null, null);
    }

    private static Object call(Object value, String name, Class<?> argType, Object arg) {
        if (value == null) return null;
        try {
            Method method = argType == null ? value.getClass().getMethod(name) : value.getClass().getMethod(name, argType);
            String owner = method.getDeclaringClass().getName();
            if (!owner.startsWith("org.apache.catalina.") && !owner.startsWith("org.apache.tomcat.")
                    && !owner.startsWith("org.springframework.") && !owner.startsWith("io.netty.")
                    && !owner.startsWith("org.eclipse.jetty.") && !owner.startsWith("weblogic.")
                    && !owner.startsWith("org.apache.struts2.") && !owner.startsWith("com.opensymphony.")
                    && !owner.startsWith("javax.servlet.") && !owner.startsWith("jakarta.servlet.")) return null;
            if (!Modifier.isPublic(method.getDeclaringClass().getModifiers())) method.setAccessible(true);
            return argType == null ? method.invoke(value) : method.invoke(value, arg);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError ignored) {
            return null;
        }
    }

    static Object field(Object value, String name) {
        if (value == null) return null;
        Class<?> type = value instanceof Class ? (Class<?>) value : value.getClass();
        for (Class<?> c = type; c != null; c = c.getSuperclass()) {
            try {
                Field f = c.getDeclaredField(name);
                if (value instanceof Class && !Modifier.isStatic(f.getModifiers())) return null;
                f.setAccessible(true);
                return f.get(value instanceof Class ? null : value);
            } catch (NoSuchFieldException ignored) {
            } catch (ReflectiveOperationException | RuntimeException | LinkageError ignored) {
                return null;
            }
        }
        return null;
    }

    private static Object first(Object... values) {
        for (Object value : values) if (value != null) return value;
        return null;
    }

    private static Object mapGet(Object value, String key) {
        return value instanceof Map ? ((Map<?, ?>) value).get(key) : null;
    }

    private static List<Map.Entry<?, ?>> entries(Object value) {
        List<Map.Entry<?, ?>> out = new ArrayList<Map.Entry<?, ?>>();
        if (value instanceof Map) {
            try {
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                    if (out.size() >= LIMIT) break;
                    out.add(new AbstractMap.SimpleImmutableEntry<Object, Object>(entry.getKey(), entry.getValue()));
                }
            } catch (RuntimeException ignored) {
            }
        }
        return out;
    }

    private static List<Object> elements(Object value) {
        List<Object> out = new ArrayList<Object>();
        try {
            if (value instanceof Map) value = ((Map<?, ?>) value).values();
            if (value instanceof Iterable) {
                int checked = 0;
                for (Object item : (Iterable<?>) value) {
                    if (checked++ >= LIMIT) break;
                    if (item != null) out.add(item);
                }
            } else if (value instanceof Enumeration) {
                Enumeration<?> items = (Enumeration<?>) value;
                for (int i = 0; i < LIMIT && items.hasMoreElements(); i++) out.add(items.nextElement());
            } else if (value != null && value.getClass().isArray()) {
                for (int i = 0; i < Math.min(Array.getLength(value), LIMIT); i++) {
                    Object item = Array.get(value, i);
                    if (item != null) out.add(item);
                }
            }
        } catch (RuntimeException ignored) {
        }
        return out;
    }

    private static List<String> strings(Object value) {
        List<String> out = new ArrayList<String>();
        for (Object item : elements(value)) {
            if (out.size() >= 32) break;
            String path = item instanceof String ? text(item) : text(call(item, "getPatternString"));
            if (!path.isEmpty()) out.add(path);
        }
        return out;
    }

    private static String text(Object value) {
        if (!(value instanceof String)) return "";
        String s = (String) value;
        return s.length() <= 256 ? s : s.substring(0, 256);
    }

    private static String className(Object value) {
        return value == null ? "" : value.getClass().getName();
    }

    private static boolean is(Object value, String type) {
        return value != null && isType(value.getClass(), type);
    }

    private static boolean isType(Class<?> c, String type) {
        if (c == null) return false;
        if (type.equals(c.getName()) || isType(c.getSuperclass(), type)) return true;
        for (Class<?> i : c.getInterfaces()) if (isType(i, type)) return true;
        return false;
    }
}
