package org.apache.struts2.dispatcher.filter;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class StrutsPrepareAndExecuteFilter {
    final Object dispatcher;
    final PrepareOperations prepare;

    StrutsPrepareAndExecuteFilter(Dispatcher dispatcher, boolean direct) {
        this.dispatcher = direct ? dispatcher : null;
        this.prepare = direct ? null : new PrepareOperations(dispatcher);
    }

    static final class PrepareOperations {
        final Dispatcher dispatcher;
        PrepareOperations(Dispatcher dispatcher) { this.dispatcher = dispatcher; }
    }

    static final class Dispatcher {
        final ConfigurationManager configurationManager;
        Dispatcher(ConfigurationManager manager) { this.configurationManager = manager; }
    }

    static final class ConfigurationManager {
        final Configuration configuration = new Configuration();
    }

    static final class Configuration {
        final RuntimeConfiguration runtimeConfiguration = new RuntimeConfiguration();
    }

    static final class RuntimeConfiguration {
        Map<String, Map<String, Object>> namespaceActionConfigs = Collections.emptyMap();
    }

    static final class ActionConfig {
        final Object component;
        ActionConfig(Object component) { this.component = component; }
        public String getClassName() { return component.getClass().getName(); }
        public Object getInterceptors() { return Collections.singletonList(new InterceptorMapping(component)); }
    }

    static final class InterceptorMapping {
        final Object interceptor;
        InterceptorMapping(Object interceptor) { this.interceptor = interceptor; }
        public String getName() { return "fixtureInterceptor"; }
    }

    public static final class FixtureComponent {
    }

public static void main(String[] args) throws Exception {
        ConfigurationManager manager = new ConfigurationManager();
        RuntimeConfiguration runtime = manager.configuration.runtimeConfiguration;
        Dispatcher dispatcher = new Dispatcher(manager);
        Class<?> fixture = FixtureComponent.class;
        byte[] bytes = Files.readAllBytes(Paths.get(fixture.getResource(
                "/" + fixture.getName().replace('.', '/') + ".class").toURI()));
        Object dynamic = new ClassLoader(fixture.getClassLoader()) {
            Class<?> define() { return defineClass(fixture.getName(), bytes, 0, bytes.length); }
        }.define().getConstructor().newInstance();
        Class<?> scanner = Class.forName("GuardianFrameworkRegistry");
        Constructor<?> constructor = scanner.getDeclaredConstructor(boolean.class);
        constructor.setAccessible(true);
        Method scan = scanner.getDeclaredMethod("struts", Object.class, String.class);
        scan.setAccessible(true);
        Field classes = scanner.getDeclaredField("classes");
        classes.setAccessible(true);
        Field findings = scanner.getDeclaredField("findings");
        findings.setAccessible(true);

        for (boolean direct : new boolean[]{false, true}) {
            Object registry = constructor.newInstance(false);
            indexClass(classes, registry, dynamic.getClass());
            runtime.namespaceActionConfigs = Collections.singletonMap("/", Collections.singletonMap("fixture", new ActionConfig(dynamic)));
            scan.invoke(registry, new StrutsPrepareAndExecuteFilter(dispatcher, direct), "/");
            Map<?, ?> matches = (Map<?, ?>) ((Map<?, ?>) findings.get(registry)).get(dynamic.getClass());
            if (matches == null || matches.size() != 2) throw new AssertionError(matches);
            assertDetail(matches, "Struts2 Action 注册表", "fixture");
            assertDetail(matches, "Struts2 Interceptor 注册表", "fixtureInterceptor");
        }

        Object empty = constructor.newInstance(false);
        runtime.namespaceActionConfigs = Collections.emptyMap();
        scan.invoke(empty, new StrutsPrepareAndExecuteFilter(dispatcher, false), "/");
        if (!((Map<?, ?>) findings.get(empty)).isEmpty()) throw new AssertionError("empty registry produced findings");

        Object incomplete = constructor.newInstance(false);
        scan.invoke(incomplete, new StrutsPrepareAndExecuteFilter(null, false), "/");
        if (!((Map<?, ?>) findings.get(incomplete)).isEmpty()) throw new AssertionError("missing dispatcher produced findings");
    }

    private static void assertDetail(Map<?, ?> matches, String kind, String name) {
        Set<?> details = (Set<?>) matches.get(kind);
        if (details == null || !details.contains("已注册组件无 CodeSource；上下文 /；注册名 " + name + "；映射 [/fixture]")) {
            throw new AssertionError(kind + ": " + details);
        }
    }

    @SuppressWarnings("unchecked")
    private static void indexClass(Field classes, Object registry, Class<?> type) throws IllegalAccessException {
        ((Map<String, List<Class<?>>>) classes.get(registry)).put(type.getName(), Collections.singletonList(type));
    }
}
