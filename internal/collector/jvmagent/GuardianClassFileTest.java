import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collections;

final class GuardianClassFileTest {
    private static final class Baseline {
        int service(int n) {
            switch (n) {
                case 1: return 10;
                case 2: return 20;
                case 3: return 30;
                default: return -1;
            }
        }

        int doFilter(int n) {
            switch (n) {
                case 1: return n;
                case 12345: return 2;
                default: return -1;
            }
        }

        String marker() { return "java/lang/Runtime"; }
    }

    private static final class Different {
        int service(int n) {
            switch (n) {
                case 1: return Math.abs(n);
                case 2: return 20;
                case 3: return 30;
                default: return -1;
            }
        }

        int doFilter(int n) {
            switch (n) {
                case 1: return n;
                case 12345: return 2;
                default: return -1;
            }
        }

        // Parser fixture only; never executed.
        Object calls(String s, javax.script.ScriptEngine engine) throws Exception {
            Runtime.getRuntime().exec(s);
            new ProcessBuilder(s).start();
            return engine.eval(s);
        }
    }

    private static GuardianClassFile read(Class<?> fixture) throws Exception {
        try (InputStream in = fixture.getResourceAsStream("/" + fixture.getName() + ".class")) {
            return GuardianClassFile.read(in);
        }
    }

    public static void main(String[] args) throws Exception {
        GuardianClassFile baseline = read(Baseline.class);
        GuardianClassFile different = read(Different.class);
        if (!baseline.calls.isEmpty() || !baseline.changedBodies(read(Baseline.class)).isEmpty()) {
            throw new AssertionError("a constant-pool string is not a call or a changed body");
        }
        if (!different.changedBodies(baseline).equals(Collections.singleton("service(I)I"))) {
            throw new AssertionError(different.changedBodies(baseline));
        }
        if (!different.addedCalls(baseline, different.changedBodies(baseline)).equals(
                Collections.singleton("java/lang/Math.abs"))
                || !baseline.addedCalls(different, baseline.changedBodies(different)).isEmpty()
                || !different.addedCalls(different, Collections.singleton("service(I)I")).isEmpty()) {
            throw new AssertionError("incorrect added call targets");
        }
        String prefix = "calls(Ljava/lang/String;Ljavax/script/ScriptEngine;)Ljava/lang/Object; → ";
        if (!different.calls.equals(new java.util.LinkedHashSet<String>(Arrays.asList(
                prefix + "java/lang/Runtime.exec", prefix + "java/lang/ProcessBuilder.<init>",
                prefix + "java/lang/ProcessBuilder.start", prefix + "javax/script/ScriptEngine.eval")))) {
            throw new AssertionError(different.calls);
        }
        try {
            GuardianClassFile.read(new byte[]{(byte) 0xca, (byte) 0xfe, (byte) 0xba, (byte) 0xbe});
            throw new AssertionError("accepted a truncated class");
        } catch (IOException expected) {
        }
    }
}
