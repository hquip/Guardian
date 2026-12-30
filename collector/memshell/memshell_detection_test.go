package memshell

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestJVMStartupHits(t *testing.T) {
	args := []string{"java", "-javaagent:/fixture/app-agent.jar=fixture-option", "-agentlib:jdwp", "-agentpath:/fixture/libexample.so", "-XX:+DisableAttachMechanism"}
	hits := jvmStartupHits(args)
	if len(hits) != 4 || !strings.Contains(hits[3], "Attach") || strings.Contains(strings.Join(hits, " "), "fixture-option") {
		t.Fatalf("unexpected JVM hits: %v", hits)
	}
	if hits := jvmStartupHits([]string{"java", "-XX:-DisableAttachMechanism", "-Djavaagent=example", "-jar", "app.jar"}); len(hits) != 0 {
		t.Fatalf("unexpected hits for normal command line: %v", hits)
	}
}

func TestRuntimeStartupHits(t *testing.T) {
	tests := []struct {
		name string
		args []string
		env  []string
		want int
	}{
		{"php-fpm", []string{"-d", "auto_prepend_file=/fixture/input.php", "-dauto_append_file=/fixture/output.php", "-d", "extension=example"}, nil, 3},
		{"php", []string{"-d", "auto_prepend_file="}, nil, 0},
		{"node", []string{"--require", "example", "--inspect=localhost:9229"}, []string{"NODE_OPTIONS=-r example --inspect-brk"}, 2},
		{"node.exe", nil, []string{"NODE_OPTIONS=--require=example"}, 1},
		{"node", []string{"--inspect-port=9229"}, []string{"OTHER=--inspect"}, 0},
		{"python3", []string{"-c", "import socket"}, []string{"PYTHONPATH=/fixture", "PYTHONSTARTUP=/fixture/config.py"}, 3},
		{"python.exe", []string{"-c", "print(1)"}, []string{"PYTHONPATH="}, 0},
		{"java", nil, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name+strings.Join(tt.args, " "), func(t *testing.T) {
			hits := runtimeStartupHits(memRuntimeFor(tt.name), tt.args, tt.env)
			if len(hits) != tt.want || strings.Contains(strings.Join(hits, " "), "/fixture") {
				t.Fatalf("hits = %v, want %d redacted labels", hits, tt.want)
			}
		})
	}
}

func TestRuntimeMemoryHits(t *testing.T) {
	for _, tt := range []struct {
		rt   memRuntime
		buf  string
		want int
	}{
		{memRuntimePHP, "php://input ... eval(", 1},
		{memRuntimePHP, "auto_prepend_file ... opcache_invalidate", 1},
		{memRuntimePHP, "auto_prepend_file", 0},
		{memRuntimeNode, "_router.stack ... child_process", 1},
		{memRuntimeNode, "vm.runinthiscontext ... _router.stack", 1},
		{memRuntimePython, "view_functions ... subprocess", 1},
		{memRuntimePython, "add_url_rule ... os.popen", 1},
		{memRuntimePython, "", 0},
		{memRuntimeOther, "_router.stack ... child_process", 0},
	} {
		if hits := runtimeMemoryHits(tt.rt, []byte(tt.buf)); len(hits) != tt.want {
			t.Errorf("input %q (runtime %d): hits %v, want %d", tt.buf, tt.rt, hits, tt.want)
		}
	}
	far := append([]byte("_router.stack"), bytes.Repeat([]byte{' '}, memMarkerDistance+1)...)
	far = append(far, "child_process"...)
	if hits := runtimeMemoryHits(memRuntimeNode, far); len(hits) != 0 {
		t.Errorf("distant markers matched: %v", hits)
	}
}

func TestProcessArgsOrSnapshot(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		snapshot string
		want     []string
	}{
		{nil, "java -javaagent:example.jar", []string{"java", "-javaagent:example.jar"}},
		{[]string{"", " \t ", ""}, "java -javaagent:example.jar", []string{"java", "-javaagent:example.jar"}},
		{[]string{"", "java", "two words"}, "unused", []string{"", "java", "two words"}},
		{[]string{""}, "  ", nil},
	} {
		if got := processArgsOrSnapshot(tc.args, tc.snapshot); !slices.Equal(got, tc.want) {
			t.Errorf("args=%q snapshot=%q: got %q, want %q", tc.args, tc.snapshot, got, tc.want)
		}
	}
}

func TestCollectMemShellSource(t *testing.T) {
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		if items := CollectMemShell([]model.ProcessInfo{{PID: 20, Name: "nginx"}}); len(items) != 0 {
			t.Fatalf("unexpected non-target scanned: %+v", items)
		}
		items := CollectMemShell([]model.ProcessInfo{{PID: 2147483647, Name: "java", Cmdline: "java -javaagent:example.jar"}})
		if len(items) != 1 || len(items[0].Hits) != 1 ||
			!strings.Contains(items[0].Note, "未完整扫描") || items[0].RiskLevel == model.RiskHigh {
			t.Fatalf("startup-only finding or unavailable memory misreported: %+v", items)
		}
	})
	statuses := tracker.List()
	if len(statuses) < 2 || statuses[0].Status != model.SourceNotFound ||
		statuses[1].Part != "内存马扫描" || statuses[1].Dimension != model.DimMemShell || statuses[1].Status == model.SourceRead {
		t.Fatalf("unexpected source statuses: %+v", statuses)
	}
	if result := memReadOpenError(os.ErrPermission); result.status != model.SourceNoPermission {
		t.Errorf("permission error mapped to %+v", result)
	}
}

func TestMemShellReadLimit(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("process-memory reading not implemented here")
	}
	prev := atomic.SwapInt64(&memScanLimitMB, 1)
	t.Cleanup(func() { atomic.StoreInt64(&memScanLimitMB, prev) })
	var scanned int
	result := forProcMemChunks(int32(os.Getpid()), func(buf []byte, _ bool) { scanned += len(buf) })
	if result.status == model.SourceNoPermission && scanned == 0 {
		t.Skipf("runner does not allow reading process memory: %s", result.detail)
	}
	if result.status != model.SourceHitLimit || scanned != 1024*1024 {
		t.Fatalf("coverage %+v, scanned %d bytes; want 1 MiB limit", result, scanned)
	}
}

func TestJVMScanMissingDependency(t *testing.T) {
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", t.TempDir())
	wasEnabled := jvmAttachOn.Swap(true)
	t.Cleanup(func() { jvmAttachOn.Store(wasEnabled) })
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimMemShell, "JVM Attach")
	hits, note := jvmAttachScan(src, 42)
	if len(hits) != 0 {
		t.Fatalf("unexpected attach results without a JDK: %v", hits)
	}
	if statuses := tracker.List(); len(statuses) != 1 || statuses[0].Status != model.SourceMissingDep || note == "" || !strings.Contains(statuses[0].Detail, note) {
		t.Fatalf("unexpected attach status: %+v", statuses)
	}
}

func TestJVMScanRetransformOptIn(t *testing.T) {
	const skipped = "未检查字节码篡改（需显式开启 -jvm-retransform）"
	const inconclusive = "已开启字节码重转换；空结果不能排除字节码篡改：一次性 ClassFileTransformer 可能不会重新应用其修改"
	if jvmRetransformOn.Load() {
		t.Fatal("retransformation must be off by default")
	}
	wasEnabled := jvmAttachOn.Swap(false)
	t.Cleanup(func() { jvmAttachOn.Store(wasEnabled); SetJVMRetransform(false) })
	tracker := model.NewSourceTracker()
	src := tracker.Scope(model.DimMemShell, "JVM Attach")
	SetJVMRetransform(true)
	if hits, note := jvmAttachScan(src, 42); len(hits) != 0 || note != "未检查字节码篡改（-jvm-attach 未开启）" || len(tracker.List()) != 0 {
		t.Fatalf("retransformation alone must not start Attach: %v / %q", hits, note)
	}
	if runtime.GOOS == "windows" {
		t.Skip("fake JDK uses a POSIX script")
	}
	dir := t.TempDir()
	t.Setenv("JAVA_HOME", dir)
	t.Setenv("TMPDIR", dir)
	for _, sub := range []string{"bin", "lib"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "lib", "tools.jar"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const java = `#!/bin/sh
case "$GUARDIAN_TEST_RETRANSFORM:$6" in
  off:) [ "$#" -eq 5 ] || exit 1 ;;
  on:--retransform)
    [ "$#" -eq 8 ] && [ "$7" = --dump-dir ] && [ -d "$8" ] || exit 1
    printf '%s' "$8" > "$GUARDIAN_TEST_DUMP_PATH"
    if [ "$GUARDIAN_TEST_SAVE_DUMP" = yes ]; then printf 'class' > "$8/Fixture.class"; fi ;;
  *) exit 1 ;;
esac
case "$GUARDIAN_TEST_ATTACH_RESULT" in
  missing) exit 0 ;;
  denied) echo 'AttachNotSupportedException: Operation not permitted' >&2; exit 1 ;;
  dependency) echo 'java.lang.module.FindException: Module jdk.attach not found' >&2; exit 1 ;;
  *) printf '%s' "$GUARDIAN_TEST_ATTACH_RESULT" > "$5" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "bin", "java"), []byte(java), 0o700); err != nil {
		t.Fatal(err)
	}
	SetJVMAttach(true)
	for _, tc := range []struct {
		name, mode, data, note string
		hits                   int
		state                  model.SourceState
	}{
		{"default", "off", `[]`, skipped, 0, model.SourceRead},
		{"opt-in empty", "on", `[]`, inconclusive, 0, model.SourceRead},
		{"opt-in finding", "on", `[{"class":"Fixture","kind":"关键类字节码","detail":"test marker"}]`, inconclusive, 1, model.SourceRead},
		{"invalid result", "off", `null`, skipped, 0, model.SourceNoPermission},
		{"invalid entry", "off", `[null]`, skipped, 0, model.SourceNoPermission},
		{"malformed JSON", "off", `[{]`, skipped, 0, model.SourceNoPermission},
		{"missing result", "off", "missing", skipped, 0, model.SourceNoPermission},
		{"empty file", "off", " ", skipped, 0, model.SourceNoPermission},
		{"attach refused", "off", "denied", skipped, 0, model.SourceNoPermission},
		{"missing attach module", "off", "dependency", skipped, 0, model.SourceMissingDep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetJVMRetransform(tc.mode == "on")
			t.Setenv("GUARDIAN_TEST_RETRANSFORM", tc.mode)
			t.Setenv("GUARDIAN_TEST_ATTACH_RESULT", tc.data)
			pathFile := filepath.Join(t.TempDir(), "dump-path")
			t.Setenv("GUARDIAN_TEST_DUMP_PATH", pathFile)
			saveDump := tc.name == "opt-in finding"
			if saveDump {
				t.Setenv("GUARDIAN_TEST_SAVE_DUMP", "yes")
			} else {
				t.Setenv("GUARDIAN_TEST_SAVE_DUMP", "no")
			}
			tracker := model.NewSourceTracker()
			hits, note := jvmAttachScan(tracker.Scope(model.DimMemShell, "JVM Attach"), int32(os.Getpid()))
			if len(hits) != tc.hits || note != tc.note {
				t.Fatalf("Attach returned %v / %q", hits, note)
			}
			if tc.mode == "on" {
				path, err := os.ReadFile(pathFile)
				if err != nil || !strings.HasPrefix(filepath.Base(string(path)), "guardian-jvm-dump-") {
					t.Fatalf("unexpected dump directory %q: %v", path, err)
				}
				if saveDump {
					if bytes, err := os.ReadFile(filepath.Join(string(path), "Fixture.class")); err != nil || string(bytes) != "class" {
						t.Fatalf("class dump not preserved: %q / %v", bytes, err)
					}
				} else if _, err := os.Stat(string(path)); !os.IsNotExist(err) {
					t.Fatalf("empty dump directory was not removed: %v", err)
				}
			}
			if rows := CollectMemShell([]model.ProcessInfo{{PID: 2147483647, Name: "java"}}); len(rows) != 1 || !strings.Contains(rows[0].Note, tc.note) {
				t.Fatalf("MemShell rows missing %q: %+v", tc.note, rows)
			}
			if statuses := tracker.List(); len(statuses) != 1 || statuses[0].Status != tc.state || statuses[0].Count != tc.hits || !strings.HasSuffix(statuses[0].Detail, tc.note) {
				t.Fatalf("unexpected Attach status: %+v", statuses)
			}
		})
	}
}

func TestCLRScanResultCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, output, stderr string
		runErr               error
		state                model.SourceState
		detail               string
		count                int
	}{
		{"missing", "missing", "", nil, model.SourceMissingDep, "未产出结果文件", 0},
		{"empty", " ", "", nil, model.SourceMissingDep, "文件为空", 0},
		{"malformed", "{", "", nil, model.SourceMissingDep, "JSON 解析失败", 0},
		{"null", "null", "", nil, model.SourceMissingDep, "不是结果数组", 0},
		{"invalid row", "[null]", "", nil, model.SourceMissingDep, "缺少模块和程序集字段", 0},
		{"denied in JSON", `{"error":"Access is denied"}`, "", errors.New("exit status 1"), model.SourceNoPermission, "access is denied", 0},
		{"denied on stderr", "missing", "Permission denied", errors.New("exit status 1"), model.SourceNoPermission, "permission denied", 0},
		{"failed with array", "[]", "", errors.New("exit status 1"), model.SourceMissingDep, "未能完成", 0},
		{"valid empty scan", "[]", "", nil, model.SourceRead, "", 0},
		{"valid module", `[{"module":"","assembly":"Fixture"}]`, "", nil, model.SourceRead, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "result.json")
			if tc.output != "missing" {
				if err := os.WriteFile(path, []byte(tc.output), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			hits, status, detail := readCLRScanResult(path, tc.runErr, tc.stderr)
			if status != tc.state || len(hits) != tc.count || !strings.Contains(detail, tc.detail) {
				t.Fatalf("CLR coverage: hits=%v status=%s detail=%q", hits, status, detail)
			}
		})
	}
}
