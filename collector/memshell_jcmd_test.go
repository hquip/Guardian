package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCollectJVMSnapshot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell fixture for jcmd")
	}
	dir := t.TempDir()
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", dir)
	path := filepath.Join(dir, "jcmd")
	script := `#!/bin/sh
printf 'fixture PID=%s command=%s\n' "$1" "$2"
if [ "$2" = VM.flags ]; then exit 3; fi
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	text, err := CollectJVMSnapshot(123, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"VM.command_line", "VM.flags", "VM.classloader_stats", "Thread.print"} {
		if !strings.Contains(text, "===== "+command+" =====") || !strings.Contains(text, "fixture PID=123 command="+command) {
			t.Errorf("snapshot did not invoke %s: %q", command, text)
		}
	}
	if !strings.Contains(text, "采集失败: exit status 3") {
		t.Errorf("partial failure missing: %q", text)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CollectJVMSnapshotContext(ctx, 123, ""); !errors.Is(err, context.Canceled) {
		t.Errorf("cancellation = %v", err)
	}
}

func TestCollectJVMSnapshotUnavailable(t *testing.T) {
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", t.TempDir())
	if text, err := CollectJVMSnapshot(123, ""); text != "" || err == nil || !strings.Contains(err.Error(), "找不到 jcmd") {
		t.Errorf("missing jcmd: text %q, err %v", text, err)
	}
	if _, err := CollectJVMSnapshot(0, ""); err == nil || !strings.Contains(err.Error(), "非法 JVM PID") {
		t.Errorf("invalid PID: %v", err)
	}
}
