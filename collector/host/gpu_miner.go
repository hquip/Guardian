package host

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const PartGPUMiner = "GPU 挖矿检测"

var gpuMinerNames = []string{
	"lolminer", "t-rex", "nbminer", "gminer", "phoenixminer", "bzminer", "rigel",
	"teamredminer", "srbminer", "srbminer-multi", "ethminer", "claymore", "ethdcrminer64",
	"kawpowminer", "onezerominer", "wildrig", "wildrig-multi",
}

func processNameMatch(p model.ProcessInfo, names []string) string {
	for _, candidate := range []string{p.Name, p.Exe} {
		name := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(candidate, "\\", "/"))), ".exe")
		for _, known := range names {
			if name == known {
				return known
			}
		}
	}
	return ""
}

type gpuComputeApp struct {
	name string
	mib  int
}

func parseNVIDIAComputeApps(data string) (map[int32]gpuComputeApp, bool) {
	out := make(map[int32]gpuComputeApp)
	r := csv.NewReader(strings.NewReader(data))
	r.FieldsPerRecord = -1
	valid := true
	for {
		row, err := r.Read()
		if err == io.EOF {
			return out, valid
		}
		if err != nil || len(row) != 3 {
			valid = false
			continue
		}
		pid, err := strconv.ParseInt(strings.TrimSpace(row[0]), 10, 32)
		if err != nil || pid < 1 {
			valid = false
			continue
		}
		memory := strings.TrimSpace(row[2])
		mib, err := strconv.Atoi(memory)
		if strings.EqualFold(memory, "[N/A]") || strings.EqualFold(memory, "N/A") {
			mib = -1
		} else if err != nil || mib < 0 {
			valid = false
			continue
		}
		key := int32(pid)
		if old, ok := out[key]; !ok || mib > old.mib {
			out[key] = gpuComputeApp{strings.TrimSpace(row[1]), mib}
		}
	}
}

func readNVIDIAComputeApps(scope model.SourceScope, lookup func(string) (string, error), run func(string) ([]byte, error)) map[int32]gpuComputeApp {
	const source = "nvidia-smi"
	bin, err := lookup(source)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			scope.MissingDep(source, "未安装或不在 PATH")
		} else if !scope.RecordFileErr(source, err, "") {
			scope.Unavailable(source, err.Error())
		}
		return nil
	}
	data, err := run(bin)
	if strings.Contains(strings.ToLower(string(data)), "no devices were found") {
		scope.MissingDep(source, "未发现 NVIDIA GPU")
		return nil
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			scope.HitLimit(source, 0, "GPU 计算进程查询超时")
		} else if !scope.RecordFileErr(source, err, "") {
			scope.Unavailable(source, err.Error())
		}
		return nil
	}
	apps, valid := parseNVIDIAComputeApps(string(data))
	if valid {
		scope.Read(source, len(apps), "GPU 计算进程")
	} else {
		scope.Unavailable(source, "GPU 计算进程 CSV 不完整或格式无效")
	}
	return apps
}

func queryNVIDIAComputeApps(bin string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	abort := shared.AbortChan()
	go func() {
		select {
		case <-abort:
			cancel()
		case <-ctx.Done():
		}
	}()
	cmd := exec.CommandContext(ctx, bin, "--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader,nounits")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	data, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return data, ctx.Err()
	}
	return data, err
}

func readDRMGPUUsage(scope model.SourceScope, dir string) int {
	const pattern = "card*/device/gpu_busy_percent"
	entries, err := os.ReadDir(dir)
	if err != nil {
		source := filepath.Join(dir, pattern)
		if errors.Is(err, os.ErrNotExist) {
			scope.MissingDep(source, "未发现 DRM GPU")
		} else if !scope.RecordFileErr(source, err, "") {
			scope.Unavailable(source, err.Error())
		}
		return -1
	}
	maxBusy, cards := -1, 0
	for _, entry := range entries {
		idx, ok := strings.CutPrefix(entry.Name(), "card")
		if _, err := strconv.ParseUint(idx, 10, 32); !ok || err != nil {
			continue
		}
		cards++
		file := filepath.Join(dir, entry.Name(), "device", "gpu_busy_percent")
		b, err := os.ReadFile(file)
		if err != nil {
			if !scope.RecordFileErr(file, err, "") {
				scope.Unavailable(file, err.Error())
			}
			continue
		}
		busy, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil || busy < 0 || busy > 100 {
			scope.Unavailable(file, "GPU 使用率无效")
			continue
		}
		scope.Read(file, 1, fmt.Sprintf("GPU 使用率 %d%%", busy))
		maxBusy = max(maxBusy, busy)
	}
	if cards == 0 {
		scope.MissingDep(filepath.Join(dir, pattern), "未发现 DRM GPU")
	}
	return maxBusy
}

func gpuMinerRisk(p model.ProcessInfo, app gpuComputeApp, hasApp bool, busy int) (r shared.RiskAccumulator) {
	name := processNameMatch(p, gpuMinerNames)
	if name == "" && hasApp {
		name = processNameMatch(model.ProcessInfo{Name: app.name}, gpuMinerNames)
	}
	if name != "" {
		r.Add(75, "GPU 挖矿进程名: "+name)
	}
	if scheme, ok := shared.MatchAny(strings.ToLower(p.Cmdline), []string{"stratum+tcp://", "stratum+ssl://", "stratum2+tcp://"}); ok {
		r.Add(55, "命令行含挖矿协议: "+scheme)
	}
	if r.Score == 0 {
		return r
	}
	if hasApp {
		if app.mib >= 0 {
			r.Add(15, fmt.Sprintf("PID 命中 NVIDIA GPU 计算进程（显存 %d MiB）", app.mib))
		} else {
			r.Add(15, "PID 命中 NVIDIA GPU 计算进程（显存未知）")
		}
	}
	if busy >= 80 {
		r.Add(5, fmt.Sprintf("同时发现 DRM GPU 使用率 %d%%（设备整体，不能归因到此 PID）", busy))
	}
	return r
}

func CollectGPUMiners(procs []model.ProcessInfo) []model.ProcessInfo {
	scope := shared.SourceFor(model.DimProcess, PartGPUMiner)
	var apps map[int32]gpuComputeApp
	busy := -1
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		apps = readNVIDIAComputeApps(scope, exec.LookPath, queryNVIDIAComputeApps)
	} else {
		scope.MissingDep("nvidia-smi", "当前平台不支持 GPU 遥测")
	}
	if runtime.GOOS == "linux" {
		busy = readDRMGPUUsage(scope, "/sys/class/drm")
	}
	out := append([]model.ProcessInfo(nil), procs...)
	for i := range out {
		p := &out[i]
		app, ok := apps[p.PID]
		r := gpuMinerRisk(*p, app, ok, busy)
		if r.Score == 0 {
			continue
		}
		p.RiskScore += r.Score
		p.RiskLevel = shared.LevelFromScore(p.RiskScore)
		p.RiskReasons = append(append([]string(nil), p.RiskReasons...), r.Reasons...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].CPUPercent > out[j].CPUPercent
	})
	return out
}
