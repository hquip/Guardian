package host

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func TestGPUMinerIndicators(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    model.ProcessInfo
		app  gpuComputeApp
		gpu  bool
		want model.RiskLevel
	}{
		{"ML with GPU", model.ProcessInfo{Name: "python"}, gpuComputeApp{"/usr/bin/python", 12288}, true, model.RiskInfo},
		{"non-miner executable in directory with miner name", model.ProcessInfo{Exe: "/opt/rigel/blender"}, gpuComputeApp{"blender", 4096}, true, model.RiskInfo},
		{"known miner without telemetry", model.ProcessInfo{Exe: `C:\Program Files\NBMiner.exe`}, gpuComputeApp{}, false, model.RiskHigh},
		{"pool without telemetry", model.ProcessInfo{Cmdline: "helper --pool stratum+ssl://example.test"}, gpuComputeApp{}, false, model.RiskMedium},
		{"pool with GPU", model.ProcessInfo{Cmdline: "helper --pool stratum2+tcp://example.test"}, gpuComputeApp{"helper", -1}, true, model.RiskHigh},
		{"telemetry identifies miner", model.ProcessInfo{}, gpuComputeApp{"/opt/lolMiner", 800}, true, model.RiskHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			busy := -1
			if tc.gpu {
				busy = 99
			}
			level := shared.LevelFromScore(gpuMinerRisk(tc.p, tc.app, tc.gpu, busy).Score)
			if level != tc.want {
				t.Fatalf("risk = %v, want %v", level, tc.want)
			}
		})
	}
}

func TestNVIDIAComputeApps(t *testing.T) {
	data := "42, /bin/python, 12288\n42, /bin/python, 1024\n15, nbminer.exe, [N/A]\n"
	apps, valid := parseNVIDIAComputeApps(data)
	if !valid || len(apps) != 2 || apps[42].mib != 12288 || apps[15] != (gpuComputeApp{"nbminer.exe", -1}) {
		t.Fatalf("parsed apps: %+v, valid=%v", apps, valid)
	}
	if apps, valid := parseNVIDIAComputeApps(data + "bad row\n"); valid || len(apps) != 2 {
		t.Fatalf("partial CSV: %+v, valid=%v", apps, valid)
	}
	for _, tc := range []struct {
		name      string
		lookupErr error
		data      string
		runErr    error
		want      model.SourceState
	}{
		{"missing utility", exec.ErrNotFound, "", nil, model.SourceMissingDep},
		{"no devices", nil, "No devices were found", errors.New("exit status 6"), model.SourceMissingDep},
		{"empty compute list", nil, "", nil, model.SourceRead},
		{"timeout", nil, "", context.DeadlineExceeded, model.SourceHitLimit},
		{"bad CSV", nil, "garbled", nil, model.SourceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := model.NewSourceTracker()
			readNVIDIAComputeApps(tracker.Scope(model.DimProcess, PartGPUMiner),
				func(string) (string, error) { return "nvidia-smi", tc.lookupErr },
				func(string) ([]byte, error) {
					if tc.lookupErr != nil {
						t.Fatal("must not run a missing utility")
					}
					return []byte(tc.data), tc.runErr
				})
			if sources := tracker.List(); len(sources) != 1 || sources[0].Status != tc.want {
				t.Fatalf("sources = %+v, want %v", sources, tc.want)
			}
		})
	}
}

func TestDRMGPUUsage(t *testing.T) {
	dir := t.TempDir()
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimProcess, PartGPUMiner)
	if busy := readDRMGPUUsage(scope, dir); busy != -1 || tracker.List()[0].Status != model.SourceMissingDep {
		t.Fatalf("empty DRM directory: busy=%d, sources=%+v", busy, tracker.List())
	}
	device := filepath.Join(dir, "card0", "device")
	if err := os.MkdirAll(device, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(device, "gpu_busy_percent"), []byte("91\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if busy := readDRMGPUUsage(scope, dir); busy != 91 {
		t.Fatalf("busy=%d, want 91", busy)
	}
}
