import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class GuardianClassFile {
    static final int MAX_BYTES = 4 * 1024 * 1024;
    private static final Set<String> KEY_METHODS = new LinkedHashSet<String>(
            Arrays.asList("service", "doFilter", "internalDoFilter", "doDispatch", "handle"));

    final Set<String> calls = new LinkedHashSet<String>();
    private final Map<String, List<String>> bodies = new LinkedHashMap<String, List<String>>();
    private final Map<String, Set<String>> methodCalls = new LinkedHashMap<String, Set<String>>();
    private final Entry[] pool;
    private final String[] constantKeys;
    private MessageDigest constantDigest;

    private static final class Entry {
        final int tag, a, b;
        final String text;

        Entry(int tag, int a, int b, String text) {
            this.tag = tag;
            this.a = a;
            this.b = b;
            this.text = text;
        }
    }

    static GuardianClassFile read(InputStream input) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int n;
        while ((n = input.read(buffer)) != -1) {
            if (bytes.size() + n > MAX_BYTES) {
                throw new IOException("class file exceeds limit");
            }
            bytes.write(buffer, 0, n);
        }
        return read(bytes.toByteArray());
    }

    static GuardianClassFile read(byte[] bytes) throws IOException {
        if (bytes.length > MAX_BYTES) {
            throw new IOException("class file exceeds limit");
        }
        return new GuardianClassFile(new DataInputStream(new ByteArrayInputStream(bytes)));
    }

    private GuardianClassFile(DataInputStream in) throws IOException {
        if (in.readInt() != 0xCAFEBABE) {
            throw new IOException("not a class file");
        }
        in.readInt();
        pool = new Entry[in.readUnsignedShort()];
        constantKeys = new String[pool.length];
        for (int i = 1; i < pool.length; i++) {
            int tag = in.readUnsignedByte();
            switch (tag) {
                case 1: pool[i] = new Entry(tag, 0, 0, in.readUTF()); break;
                case 3: case 4: pool[i] = new Entry(tag, in.readInt(), 0, null); break;
                case 5: case 6:
                    pool[i] = new Entry(tag, in.readInt(), in.readInt(), null);
                    i++;
                    break;
                case 7: case 8: case 16: case 19: case 20:
                    pool[i] = new Entry(tag, in.readUnsignedShort(), 0, null);
                    break;
                case 9: case 10: case 11: case 12: case 17: case 18:
                    pool[i] = new Entry(tag, in.readUnsignedShort(), in.readUnsignedShort(), null);
                    break;
                case 15:
                    pool[i] = new Entry(tag, in.readUnsignedByte(), in.readUnsignedShort(), null);
                    break;
                default: throw new IOException("unknown constant pool tag");
            }
        }
        skip(in, 6);
        skip(in, 2 * in.readUnsignedShort());
        int fields = in.readUnsignedShort();
        for (int i = 0; i < fields; i++) {
            skip(in, 6);
            skipAttributes(in);
        }
        int methods = in.readUnsignedShort();
        for (int i = 0; i < methods; i++) {
            in.readUnsignedShort();
            String name = utf(in.readUnsignedShort());
            String method = name + utf(in.readUnsignedShort());
            int attributes = in.readUnsignedShort();
            for (int j = 0; j < attributes; j++) {
                String attr = utf(in.readUnsignedShort());
                int size = in.readInt();
                if ("Code".equals(attr)) {
                    readCode(in, size, method, KEY_METHODS.contains(name));
                } else {
                    skip(in, size);
                }
            }
        }
        skipAttributes(in);
    }

    Set<String> changedBodies(GuardianClassFile disk) {
        Set<String> methods = new LinkedHashSet<String>();
        if (disk != null) {
            methods.addAll(bodies.keySet());
            methods.addAll(disk.bodies.keySet());
            methods.removeIf(method -> java.util.Objects.equals(bodies.get(method), disk.bodies.get(method)));
        }
        return methods;
    }

    Set<String> addedCalls(GuardianClassFile disk, Set<String> methods) {
        Set<String> added = new LinkedHashSet<String>();
        for (String method : methods) {
            Set<String> targets = methodCalls.getOrDefault(method, Collections.<String>emptySet());
            Set<String> baseline = disk == null ? Collections.<String>emptySet()
                    : disk.methodCalls.getOrDefault(method, Collections.<String>emptySet());
            for (String target : targets) {
                if (!baseline.contains(target)) {
                    added.add(target);
                    if (added.size() == 16) return added;
                }
            }
        }
        return added;
    }

    private void readCode(DataInputStream in, int size, String method, boolean compare) throws IOException {
        if (size < 12 || size > in.available()) {
            throw new IOException("invalid Code attribute length");
        }
        in.readInt(); // max_stack, max_locals
        int codeLength = in.readInt();
        if (codeLength <= 0 || codeLength > 65535 || codeLength > size - 12) {
            throw new IOException("invalid bytecode length");
        }
        byte[] code = new byte[codeLength];
        in.readFully(code);
        List<String> body = decode(code, method, compare);
        int handlers = in.readUnsignedShort();
        int consumed = 10 + codeLength + 8 * handlers;
        if (consumed > size - 2) {
            throw new IOException("invalid exception table length");
        }
        skip(in, 8 * handlers);
        if (compare) {
            bodies.put(method, body);
        }
        skip(in, size - consumed);
    }

    private List<String> decode(byte[] code, String method, boolean compare) throws IOException {
        List<String> body = compare ? new ArrayList<String>() : Collections.<String>emptyList();
        Map<Integer, Integer> instructionAt = compare ? new LinkedHashMap<Integer, Integer>() : null;
        Map<Integer, List<Integer>> branchTargets = compare ? new LinkedHashMap<Integer, List<Integer>>() : null;
        for (int pc = 0; pc < code.length;) {
            int op = u1(code, pc);
            int start = pc++;
            int width = operands(op);
            String instruction = Integer.toString(op);
            List<Integer> targets = null;
            if (op == 0xaa || op == 0xab) {
                pc = (pc + 3) & ~3;
                if (compare) {
                    targets = new ArrayList<Integer>();
                    targets.add(start + s4(code, pc));
                }
                pc += 4;
                int n = s4(code, pc);
                pc += 4;
                if (op == 0xaa) {
                    int high = s4(code, pc);
                    pc += 4;
                    long cases = (long) high - n + 1;
                    if (cases < 1 || cases > (code.length - pc) / 4) {
                        throw new IOException("invalid tableswitch");
                    }
                    instruction += ":" + n + ":" + high;
                    n = (int) cases;
                } else if (n < 0 || n > (code.length - pc) / 8) {
                    throw new IOException("invalid lookupswitch");
                }
                StringBuilder switchKeys = new StringBuilder(instruction);
                for (int i = 0; i < n; i++) {
                    if (op == 0xab) {
                        if (compare) {
                            switchKeys.append(":").append(s4(code, pc));
                        }
                        pc += 4;
                    }
                    if (compare) {
                        targets.add(start + s4(code, pc));
                    }
                    pc += 4;
                }
                instruction = switchKeys.toString();
            } else {
                if (op == 0xc4) {
                    int widened = u1(code, pc);
                    if (widened != 0x84 && widened != 0xa9 &&
                            !(widened >= 0x15 && widened <= 0x19) && !(widened >= 0x36 && widened <= 0x3a)) {
                        throw new IOException("invalid wide opcode");
                    }
                    width = widened == 0x84 ? 5 : 3;
                }
                if (pc + width > code.length) {
                    throw new EOFException("truncated bytecode");
                }
                if (constantOperand(op)) {
                    int index = op == 0x12 ? u1(code, pc) : u2(code, pc);
                    if (op >= 0xb6 && op <= 0xb9) {
                        recordCall(index, method);
                    }
                    if (compare) {
                        // JVM retransformation can renumber the constant pool and widen ldc.
                        instruction = (op == 0x13 ? "18" : instruction) + ":" + constant(index, 0);
                        if (op == 0xc5) {
                            instruction += ":" + u1(code, pc + 2);
                        }
                    }
                } else if (compare && ((op >= 0x99 && op <= 0xa8) || op >= 0xc6 && op <= 0xc9)) {
                    int delta = width == 2 ? (short) u2(code, pc) : s4(code, pc);
                    targets = Collections.singletonList(start + delta);
                    if (op == 0xc8 || op == 0xc9) {
                        instruction = Integer.toString(op == 0xc8 ? 0xa7 : 0xa8);
                    }
                } else if (compare) {
                    for (int i = 0; i < width; i++) {
                        instruction += ":" + u1(code, pc + i);
                    }
                }
                pc += width;
            }
            if (compare) {
                instructionAt.put(start, body.size());
                if (targets != null) {
                    branchTargets.put(body.size(), targets);
                }
                body.add(instruction);
            }
        }
        if (compare) {
            for (Map.Entry<Integer, List<Integer>> branch : branchTargets.entrySet()) {
                int i = branch.getKey();
                StringBuilder withTargets = new StringBuilder(body.get(i));
                for (int target : branch.getValue()) {
                    Integer destination = instructionAt.get(target);
                    if (destination == null) {
                        throw new IOException("invalid branch target");
                    }
                    withTargets.append(">").append(destination);
                }
                body.set(i, withTargets.toString());
            }
        }
        return body;
    }

    private void recordCall(int index, String method) throws IOException {
        Entry ref = entry(index, 10, 11);
        String owner = utf(entry(ref.a, 7).a);
        Entry nameAndType = entry(ref.b, 12);
        String name = utf(nameAndType.a), type = utf(nameAndType.b);
        String target = owner + "." + name;
        methodCalls.computeIfAbsent(method, key -> new LinkedHashSet<String>()).add(target);
        boolean dangerous = ("java/lang/Runtime".equals(owner) && "exec".equals(name))
                || ("java/lang/ProcessBuilder".equals(owner) && ("<init>".equals(name) || "start".equals(name)))
                || ("javax/script/ScriptEngine".equals(owner) && "eval".equals(name))
                || ("javax/naming/InitialContext".equals(owner) && "lookup".equals(name))
                || ("java/net/URLClassLoader".equals(owner) && "<init>".equals(name))
                || ("defineClass".equals(name) && type.endsWith(")Ljava/lang/Class;")
                        && (type.contains("[B") || type.contains("Ljava/nio/ByteBuffer;")));
        if (dangerous) calls.add(method + " → " + target);
    }

    private String constant(int index, int depth) throws IOException {
        if (depth > 8) {
            throw new IOException("invalid constant pool reference cycle");
        }
        Entry e = entry(index);
        if (constantKeys[index] != null) {
            return constantKeys[index];
        }
        String value;
        switch (e.tag) {
            case 1: value = "1:" + e.text; break;
            case 7: case 8: case 16: case 19: case 20:
                value = e.tag + ":" + constant(e.a, depth + 1);
                break;
            case 9: case 10: case 11: case 12:
                value = e.tag + ":" + constant(e.a, depth + 1) + ":" + constant(e.b, depth + 1);
                break;
            case 15: case 17: case 18:
                value = e.tag + ":" + e.a + ":" + constant(e.b, depth + 1);
                break;
            default: value = e.tag + ":" + e.a + ":" + e.b;
        }
        if (constantDigest == null) {
            try {
                constantDigest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e1) {
                throw new AssertionError(e1);
            }
        }
        // Keep repeated references to long strings bounded; preserve exact UTF-16 code units.
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            constantDigest.update((byte) (c >>> 8));
            constantDigest.update((byte) c);
        }
        String key = Base64.getEncoder().encodeToString(constantDigest.digest());
        constantKeys[index] = key;
        return key;
    }

    private Entry entry(int index, int... tags) throws IOException {
        if (index <= 0 || index >= pool.length || pool[index] == null) {
            throw new IOException("invalid constant pool index");
        }
        Entry e = pool[index];
        for (int tag : tags) {
            if (e.tag == tag) {
                return e;
            }
        }
        if (tags.length != 0) {
            throw new IOException("unexpected constant pool tag");
        }
        return e;
    }

    private String utf(int index) throws IOException {
        return entry(index, 1).text;
    }

    private static boolean constantOperand(int op) {
        return (op >= 0x12 && op <= 0x14) || (op >= 0xb2 && op <= 0xbb)
                || op == 0xbd || op == 0xc0 || op == 0xc1 || op == 0xc5;
    }

    private static int operands(int op) throws IOException {
        if (op > 0xc9) {
            throw new IOException("reserved opcode");
        }
        if (op == 0x10 || op == 0x12 || op == 0xbc || op == 0xa9
                || (op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3a)) {
            return 1;
        }
        if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84
                || (op >= 0x99 && op <= 0xa8) || (op >= 0xb2 && op <= 0xb8)
                || op == 0xbb || op == 0xbd || op == 0xc0 || op == 0xc1 || op == 0xc6 || op == 0xc7) {
            return 2;
        }
        if (op == 0xc5) {
            return 3;
        }
        if (op == 0xb9 || op == 0xba || op == 0xc8 || op == 0xc9) {
            return 4;
        }
        return 0;
    }

    private static int u1(byte[] bytes, int i) throws IOException {
        if (i < 0 || i >= bytes.length) {
            throw new EOFException("truncated bytecode");
        }
        return bytes[i] & 255;
    }

    private static int u2(byte[] bytes, int i) throws IOException {
        return (u1(bytes, i) << 8) | u1(bytes, i + 1);
    }

    private static int s4(byte[] bytes, int i) throws IOException {
        return (u2(bytes, i) << 16) | u2(bytes, i + 2);
    }

    private static void skipAttributes(DataInputStream in) throws IOException {
        int count = in.readUnsignedShort();
        for (int i = 0; i < count; i++) {
            in.readUnsignedShort();
            skip(in, in.readInt());
        }
    }

    private static void skip(DataInputStream in, int size) throws IOException {
        if (size < 0 || size > in.available() || in.skipBytes(size) != size) {
            throw new EOFException("invalid class file length");
        }
    }
}
