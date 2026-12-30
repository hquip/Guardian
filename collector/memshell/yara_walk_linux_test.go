package memshell

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"guardian/model"
)

func TestRuleWalkSkipsFIFOSymlink(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "pipe.php")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fifo, filepath.Join(root, "link.php")); err != nil {
		t.Fatal(err)
	}
	pipe, err := os.OpenFile(fifo, os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pipe.Close()
	marker := "synthetic-marker"
	if _, err := pipe.WriteString(marker + strings.Repeat(" ", len(fifo)-len(marker))); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(root, "regular.php")
	if err := os.WriteFile(regular, []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	tr := model.NewSourceTracker()
	rules := []ScanRule{{Name: "fixture", Threshold: 1, Strings: []string{marker}}}
	got := collectRuleHits(rules, []string{root}, 10, tr.Scope("规则引擎", "文件规则扫描"))
	if len(got) != 1 || got[0].Path != regular {
		t.Fatalf("unexpected findings: %+v", got)
	}
	if states := tr.List(); len(states) != 0 {
		t.Fatalf("unexpected source statuses: %+v", states)
	}
}
