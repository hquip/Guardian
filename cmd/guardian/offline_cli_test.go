package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/model"
	"guardian/scan"
)

func TestOfflineCLIOptions(t *testing.T) {
	flags := flag.NewFlagSet("test", flag.ContinueOnError)
	options := registerOfflineFlags(flags)
	if selected, err := offlineFlagsSelected(flags); selected || err != nil {
		t.Fatalf("unexpected offline selection: %v %v", selected, err)
	}
	if err := flags.Parse([]string{"-offline-disk=disk.raw", "-offline-mem=memory.core", "-offline-evidence=evidence.tgz", "-offline-evtx=logs"}); err != nil {
		t.Fatal(err)
	}
	if selected, err := offlineFlagsSelected(flags); !selected || err != nil ||
		options.DiskPath != "disk.raw" || options.MemDumpPath != "memory.core" || options.EvidencePath != "evidence.tgz" || options.EVTXPath != "logs" {
		t.Fatalf("unexpected offline selection: %+v %v %v", options, selected, err)
	}
	if err := flags.Set("offline-evtx", ""); err != nil {
		t.Fatal(err)
	}
	if selected, err := offlineFlagsSelected(flags); !selected || err == nil {
		t.Fatalf("explicit empty input must not start web mode: %v %v", selected, err)
	}
}

func TestOfflineCLIRefusesEvidenceOverwrite(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "memory.raw")
	payload := []byte("unmodified offline evidence")
	if err := os.WriteFile(input, payload, 0600); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(t.TempDir(), "timeline.csv")
	check := func(t *testing.T, opts scan.OfflineOptions, output offlineOutput) {
		t.Helper()
		if err := runOfflineCLI(&bytes.Buffer{}, opts, "", "", "", output); err == nil || !strings.Contains(err.Error(), "拒绝覆盖") {
			t.Fatalf("got %v, want evidence overwrite refusal", err)
		}
		if data, err := os.ReadFile(input); err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("evidence changed: %q, %v", data, err)
		}
		if _, err := os.Stat(unrelated); !os.IsNotExist(err) {
			t.Fatalf("unrelated export was created before validation: %v", err)
		}
	}
	opts := scan.OfflineOptions{MemDumpPath: input}
	t.Run("clean path", func(t *testing.T) {
		alias := dir + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(input)
		check(t, opts, offlineOutput{out: alias, csv: unrelated})
	})
	t.Run("hard link", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "hardlink")
		if err := os.Link(input, alias); err != nil {
			t.Skipf("hard links unavailable: %v", err)
		}
		check(t, opts, offlineOutput{csv: alias})
	})
	t.Run("symbolic link", func(t *testing.T) {
		alias := filepath.Join(dir, "symlink")
		if err := os.Symlink(input, alias); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
		check(t, opts, offlineOutput{out: alias})
	})
	t.Run("directory entry", func(t *testing.T) {
		check(t, scan.OfflineOptions{EvidencePath: dir}, offlineOutput{out: input})
	})
}

func TestOfflineCLIExportWithUnreadableSubdirectory(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0700) })
	if _, err := os.ReadDir(blocked); !os.IsPermission(err) {
		t.Skip("runner can read the restricted directory")
	}
	input := filepath.Join(dir, "corrupt.evtx")
	if err := os.WriteFile(input, []byte("corrupt EVTX"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(out, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := runOfflineCLI(&bytes.Buffer{}, scan.OfflineOptions{EVTXPath: dir}, "", "", "", offlineOutput{out: out}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report model.ScanResult
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.IncompleteSources()) != 2 {
		t.Fatalf("expected both walk and file read gaps, got %+v", report.Sources)
	}
}

func TestOfflineCLIOutputs(t *testing.T) {
	dir := t.TempDir()
	put := func(name, data string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	input := put("memory.raw", "fixture-rule-marker allowed.example")
	ioc := put("ioc.txt", "allowed.example\n")
	allow := put("allow.txt", "allowed.example\n")
	rules := put("rules.txt", "[CLI_Fixture|test|1]\nstr:fixture-rule-marker\n")
	opts := scan.OfflineOptions{MemDumpPath: input}
	var buf bytes.Buffer
	jsonFile, csvFile := filepath.Join(dir, "result.json"), filepath.Join(dir, "timeline.csv")
	if err := runOfflineCLI(&buf, opts, ioc, allow, rules, offlineOutput{json: true, out: jsonFile, csv: csvFile, cli: true}); err != nil {
		t.Fatal(err)
	}
	var r model.ScanResult
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Runtime.Kind != model.EnvOffline || len(r.RuleHits) != 1 || r.RuleHits[0].Rule != "CLI_Fixture" ||
		len(r.MemoryAnomalies) != 1 || r.MemoryAnomalies[0].RiskLevel != model.RiskInfo ||
		r.Summary.HighCount != 1 || len(r.Findings) != 1 {
		t.Fatalf("unexpected report: %+v", r)
	}
	if data, err := os.ReadFile(jsonFile); err != nil || !bytes.Equal(data, buf.Bytes()) {
		t.Fatalf("JSON file differs from stdout: %v", err)
	}
	if data, err := os.ReadFile(csvFile); err != nil || !strings.HasPrefix(string(data), "time,unix,kind,risk,summary,detail\n") {
		t.Fatalf("unexpected CSV: %q %v", data, err)
	}
	buf.Reset()
	if err := runOfflineCLI(&buf, opts, "", "", "", offlineOutput{}); err != nil || !strings.Contains(buf.String(), "离线取证") {
		t.Fatalf("missing default CLI summary: %v %s", err, buf.String())
	}
	if err := runOfflineCLI(&buf, opts, filepath.Join(dir, "missing"), "", "", offlineOutput{}); err == nil {
		t.Fatal("missing IOC file produced no error")
	}
}
