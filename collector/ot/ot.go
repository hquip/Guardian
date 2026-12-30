package ot

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part       = model.DimIndustrial
	maxEntries = 20000
)

type Options struct {
	ForceGuard   bool
	ExtraDirs    []string
	BaselinePath string
	TimelineDays int
}

type root struct {
	path, product, role string
}

func defaultRoots() []root {
	if runtime.GOOS == "windows" {
		vendors := []root{
			{"Siemens", "Siemens WinCC / TIA / STEP7", plcRole},
			{"Rockwell Automation", "Rockwell", plcRole},
			{"Rockwell Software", "Rockwell", plcRole},
			{"CODESYS", "CODESYS", plcRole},
			{"Inductive Automation", "Ignition", hmiRole},
			{"KEPServerEX", "KepServerEX", hmiRole},
			{"Kepware", "KepServerEX", hmiRole},
			{"KingView", "KingView", hmiRole},
			{"MCGS", "MCGS", hmiRole},
			{"ForceControl", "ForceControl", hmiRole},
			{"HollySys", "HollySys", hmiRole},
			{"SUPCON", "Supcon", hmiRole},
		}
		var roots []root
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
			if base := os.Getenv(env); base != "" {
				for _, vendor := range vendors {
					roots = append(roots, root{filepath.Join(base, vendor.path), vendor.product, vendor.role})
				}
			}
		}
		return roots
	}
	roots := []root{
		{"/opt/OpenPLC_v3", "OpenPLC", plcRole},
		{"/etc/CODESYSControl.cfg", "CODESYS", plcRole},
		{"/var/opt/codesys", "CODESYS", plcRole},
		{"/opt/ignition", "Ignition", hmiRole},
		{"/usr/local/bin/ignition", "Ignition", hmiRole},
		{"/opt/scadabr", "ScadaBR", hmiRole},
		{"/opt/fuxa", "FUXA", hmiRole},
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, root{filepath.Join(home, "OpenPLC_v3"), "OpenPLC", plcRole})
	}
	return roots
}

// DetectKnownRoots checks only fixed install paths; it does not walk them.
func DetectKnownRoots() bool {
	for _, r := range defaultRoots() {
		if localPath(r.path) {
			if _, err := os.Lstat(r.path); err == nil {
				return true
			}
		}
	}
	return false
}

// DetectRuntime uses snapshots of local process and socket data.
func DetectRuntime(procs []model.ProcessInfo, conns []model.Connection) bool {
	for _, p := range procs {
		if productForProcess(p).name != "" {
			return true
		}
	}
	for _, c := range conns {
		if name, _, _ := connectionProtocol(c); name != "" {
			return true
		}
	}
	return false
}

func Collect(opt Options, procs []model.ProcessInfo, conns []model.Connection) *model.IndustrialInfo {
	return CollectWithContext(context.Background(), opt, procs, conns)
}

func CollectWithContext(ctx context.Context, opt Options, procs []model.ProcessInfo, conns []model.Connection) *model.IndustrialInfo {
	return collect(ctx, opt, procs, conns, defaultRoots(), runtime.GOOS == "windows")
}

func collect(ctx context.Context, opt Options, procs []model.ProcessInfo, conns []model.Connection, roots []root, caseInsensitive bool) *model.IndustrialInfo {
	info := &model.IndustrialInfo{Forced: opt.ForceGuard, Detected: opt.ForceGuard}
	roles, productNames := map[string]bool{}, map[string]bool{}
	detect := func(p product) {
		info.Detected = true
		if p.name != "" {
			productNames[p.name] = true
			roles[p.role] = true
		}
	}
	sessions(info, procs, conns, detect)
	src := shared.SourceFor(Part, Part)
	baseline := readScanBaseline(src, opt.BaselinePath, caseInsensitive)
	for _, path := range opt.ExtraDirs {
		if path = strings.TrimSpace(path); path != "" {
			roots = append(roots, root{path: path})
		}
	}
	seenRoots, seenFiles := map[string]bool{}, map[string]bool{}
	remaining := maxEntries
	days := shared.EffectiveDays(opt.TimelineDays, 7)
	cutoff := time.Now().AddDate(0, 0, -days)
	for _, r := range roots {
		if ctx.Err() != nil {
			break
		}
		abs, err := filepath.Abs(r.path)
		if err != nil || !localPath(abs) {
			src.Unavailable(r.path, "不是有效的本地 OT 路径")
			continue
		}
		if seenRoots[abs] {
			continue
		}
		seenRoots[abs] = true
		st, err := os.Lstat(abs)
		if err != nil {
			if r.product == "" || !os.IsNotExist(err) {
				recordErr(src, abs, err)
			}
			continue
		}
		if r.product != "" {
			detect(product{name: r.product, role: r.role})
		} else if !st.IsDir() {
			src.Unavailable(abs, "指定的 OT 路径不是常规目录")
			continue
		}
		if !st.IsDir() && !st.Mode().IsRegular() {
			src.Unavailable(abs, "OT 采集不跟随符号链接或读取特殊文件")
			continue
		}
		count := 0
		rootFailed := false
		walkErr := filepath.WalkDir(abs, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				rootFailed = rootFailed || path == abs
				recordErr(src, path, err)
				return nil
			}
			if remaining == 0 || ctx.Err() != nil {
				return fs.SkipAll
			}
			remaining--
			key := baseline.key(path)
			if entry.IsDir() || seenFiles[key] {
				return nil
			}
			name := strings.ToLower(entry.Name())
			p, project := projectProduct(name, r)
			log := strings.HasSuffix(name, ".log")
			if !project && !log {
				return nil
			}
			if !entry.Type().IsRegular() {
				src.Unavailable(path, "OT 采集不跟随符号链接或读取特殊文件")
				return nil
			}
			seenFiles[key] = true
			count++
			if project {
				detect(p)
				inspectProject(info, src, entry, path, p.name, cutoff, baseline)
			} else {
				detect(product{})
				inspectLog(info, src, path)
			}
			return nil
		})
		switch {
		case walkErr != nil:
			recordErr(src, abs, walkErr)
		case remaining == 0:
			src.HitLimit(abs, count, "达到 OT 文件遍历上限")
		case !rootFailed && ctx.Err() == nil:
			src.Read(abs, count, "OT 项目与日志清单")
		}
	}
	if ctx.Err() == nil {
		checkMissing(ctx, info, src, baseline, seenFiles)
	}
	if !info.Detected {
		return nil
	}
	info.HostRole = icsRole
	if len(roles) == 1 {
		for role := range roles {
			info.HostRole = role
		}
	}
	for name := range productNames {
		info.Products = append(info.Products, name)
	}
	sort.Strings(info.Products)
	sort.Slice(info.ProjectFiles, func(i, j int) bool { return info.ProjectFiles[i].Path < info.ProjectFiles[j].Path })
	info.GuardrailsBlocked = []string{"isolate", "kill"}
	return info
}

func localPath(path string) bool {
	path = strings.ReplaceAll(path, "\\", "/")
	return !strings.HasPrefix(path, "//")
}

func recordErr(src model.SourceScope, path string, err error) {
	if !src.RecordFileErr(path, err, "") {
		src.Unavailable(path, err.Error())
	}
}

func addFinding(info *model.IndustrialInfo, category, target, detail string, level model.RiskLevel) {
	score := 50
	if level == model.RiskHigh {
		score = 80
	}
	info.Findings = append(info.Findings, model.OTFinding{
		Category: category, Target: target, Detail: detail, RiskLevel: level,
		RiskScore: score, RiskReasons: []string{detail},
	})
}
