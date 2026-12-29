package collector

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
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

func TestCollectMemShellSource(t *testing.T) {
	tracker := NewSourceTracker()
	WithSourceTracker(tracker, func() {
		if items := collectMemShell([]ProcessInfo{{PID: 20, Name: "nginx"}}); len(items) != 0 {
			t.Fatalf("unexpected non-target scanned: %+v", items)
		}
		items := collectMemShell([]ProcessInfo{{PID: 2147483647, Name: "java", Cmdline: "java -javaagent:example.jar"}})
		if len(items) != 1 || len(items[0].Hits) != 1 ||
			!strings.Contains(items[0].Note, "未完整扫描") || items[0].RiskLevel == RiskHigh {
			t.Fatalf("startup-only finding or unavailable memory misreported: %+v", items)
		}
	})
	statuses := tracker.List()
	if len(statuses) < 2 || statuses[0].Status != SourceNotFound ||
		statuses[1].Part != "内存马扫描" || statuses[1].Dimension != DimMemShell || statuses[1].Status == SourceRead {
		t.Fatalf("unexpected source statuses: %+v", statuses)
	}
	if result := memReadOpenError(os.ErrPermission); result.status != SourceNoPermission {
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
	if result.status == SourceNoPermission && scanned == 0 {
		t.Skipf("runner does not allow reading process memory: %s", result.detail)
	}
	if result.status != SourceHitLimit || scanned != 1024*1024 {
		t.Fatalf("coverage %+v, scanned %d bytes; want 1 MiB limit", result, scanned)
	}
}

func TestJVMScanMissingDependency(t *testing.T) {
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", t.TempDir())
	wasEnabled := jvmAttachOn.Swap(true)
	t.Cleanup(func() { jvmAttachOn.Store(wasEnabled) })
	tracker := NewSourceTracker()
	src := tracker.Scope(DimMemShell, "JVM Attach")
	if hits := jvmAttachScan(src, 42, ""); len(hits) != 0 {
		t.Fatalf("unexpected attach results without a JDK: %v", hits)
	}
	if statuses := tracker.List(); len(statuses) != 1 || statuses[0].Status != SourceMissingDep {
		t.Fatalf("unexpected attach status: %+v", statuses)
	}
}
