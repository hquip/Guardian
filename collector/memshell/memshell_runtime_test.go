package memshell

import (
	"slices"
	"strings"
	"testing"

	"guardian/model"
)

func TestPHPStrongMemoryEvidence(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{"file_get_contents('php://input') + eval(", true},
		{`"php://input" register_shutdown_function( proc_open(`, true},
		{"php://input file_get_contents( eval(", false},
		{"file_get_contents('php://input')" + strings.Repeat(" ", 513) + "eval(", false},
		{"file_get_contents('php://input')", false},
		{"", false},
	} {
		if got := phpMemoryBackdoorHit([]byte(tc.source)); got != tc.want {
			t.Errorf("phpMemoryBackdoorHit(%q) = %v; want %v", tc.source, got, tc.want)
		}
	}
}

func TestPHPDescriptorTarget(t *testing.T) {
	for _, tc := range []struct {
		target       string
		hit, deleted bool
	}{
		{"/var/www/entry.php (deleted)", true, true},
		{"/dev/shm/ENTRY.PHP", true, false},
		{"/tmp/../var/www/entry.php", false, false},
		{"/var/www/entry.php", false, false},
		{"/dev/shm/other.txt (deleted)", false, false},
		{"socket:[123]", false, false},
		{"", false, false},
	} {
		hit, deleted := phpScriptFD(tc.target)
		if (hit != "") != tc.hit || deleted != tc.deleted {
			t.Errorf("%q: %q, %v; want hit=%v, deleted=%v", tc.target, hit, deleted, tc.hit, tc.deleted)
		}
	}
}

func TestPHPMemoryExecTokenBoundaries(t *testing.T) {
	for _, tc := range []struct {
		call string
		want bool
	}{
		{"curl_exec(", false},
		{"$pdo->exec(", false},
		{"$pdo?-> exec(", false},
		{"PDO::exec(", false},
		{"$exec(", false},
		{"prefix1exec(", false},
		{"exec(", true},
		{"\\exec(", true},
		{"shell_exec(", true},
		{"curl_exec( ; exec(", true},
		{"", false},
	} {
		buf := []byte(strings.ToLower("ob_start( 'php://input' " + tc.call))
		hits := runtimeMemoryHits(memRuntimePHP, buf)
		if high, medium := phpMemoryBackdoorHit(buf), slices.Contains(hits, phpHookExecSignal); high != tc.want || medium != tc.want {
			t.Errorf("%q: high=%v hook=%v, want %v", tc.call, high, medium, tc.want)
		}
	}
}

func TestRuntimeAttachScope(t *testing.T) {
	old := runtimeAttachOn.Swap(false)
	t.Cleanup(func() { SetRuntimeAttach(old) })
	tr := model.NewSourceTracker()
	src := tr.Scope(model.DimMemShell, "运行时代码与钩子")
	for _, rt := range []memRuntime{memRuntimePHP, memRuntimeNode, memRuntimePython} {
		hits, note := runtimeAttachScan(src, 42, rt, nil, nil)
		if len(hits) > 0 || !strings.Contains(note, "-runtime-attach 未开启") {
			t.Fatalf("disabled runtime %d: hits=%v note=%q", rt, hits, note)
		}
	}
	if len(tr.List()) != 0 {
		t.Fatalf("disabled collectors attempted a read: %v", tr.List())
	}
	SetRuntimeAttach(true)
	hits, note := runtimeAttachScan(src, 42, memRuntimePHP, nil, nil)
	status := tr.List()
	if len(hits) > 0 || !strings.Contains(note, "不支持") || len(status) != 1 ||
		status[0].Status != model.SourceUnsupported || !status[0].Incomplete() ||
		!strings.Contains((model.ScanResult{Sources: status}).SourceHeadline(), "1 项不支持") {
		t.Fatalf("PHP unsupported coverage: hits=%v note=%q statuses=%+v", hits, note, status)
	}
}
