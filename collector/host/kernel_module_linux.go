//go:build linux

package host

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func CollectKernelModuleNames() []string {
	return collectKernelModuleNames("/proc/modules", shared.SourceFor(model.DimPersistence, KernelBaselinePart))
}

func collectKernelModuleNames(path string, src model.SourceScope) []string {
	body, state, detail := shared.ReadLinuxSnapshot(path, 4<<20)
	names := slices.Sorted(maps.Keys(parseProcModules(body)))
	src.Record(path, state, len(names), detail)
	return names
}

func kernelModuleTree() string {
	var uts syscall.Utsname
	if syscall.Uname(&uts) != nil {
		return ""
	}
	var release []byte
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		release = append(release, byte(c))
	}
	return filepath.Join("/lib/modules", string(release))
}

func auditKernelModules(proc, sysModules, tree string, src model.SourceScope, signer func(string) (string, bool), verify shared.PkgFileVerifier, dkmsOwner func(string, string) string) []model.PersistenceItem {
	const limit = 4 << 20
	procPath := filepath.Join(proc, "modules")
	txt, procState, detail := shared.ReadLinuxSnapshot(procPath, limit)
	modules := parseProcModules(txt)
	src.Record(procPath, procState, len(modules), detail)

	sys := make(map[string]string)
	entries, sysErr := os.ReadDir(sysModules)
	sysOK := sysErr == nil
	if sysOK {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			p := filepath.Join(sysModules, entry.Name(), "initstate")
			body, state, _ := shared.ReadLinuxSnapshot(p, 256)
			switch state {
			case model.SourceRead:
				sys[entry.Name()] = strings.TrimSpace(body)
			case model.SourceNotFound:
				// Built-in modules do not have initstate.
			default:
				sysOK = false
			}
		}
		shared.RecordLinuxSnapshot(src, sysModules, len(sys), false, !sysOK)
	} else {
		src.RecordFileErr(sysModules, sysErr, "")
	}

	depPath := filepath.Join(tree, "modules.dep")
	var dep map[string]string
	depOK := false
	if tree == "" {
		src.MissingDep("/lib/modules/<release>/modules.dep", "无法取得运行内核版本")
	} else {
		body, state, detail := shared.ReadLinuxSnapshot(depPath, limit)
		dep = parseModulesDep(body)
		src.Record(depPath, state, len(dep), detail)
		depOK = state == model.SourceRead
	}
	var root *os.Root
	if depOK {
		var err error
		root, err = os.OpenRoot(tree)
		if err != nil {
			src.RecordFileErr(tree, err, "")
		} else {
			defer root.Close()
		}
	}

	var out []model.PersistenceItem
	taintPath := filepath.Join(proc, "sys/kernel/tainted")
	taintBody, taintState, detail := shared.ReadLinuxSnapshot(taintPath, 256)
	globalTaint, taintErr := strconv.ParseUint(strings.TrimSpace(taintBody), 10, 64)
	if taintState == model.SourceRead && taintErr != nil {
		taintState, detail = model.SourceNoPermission, "无法读取有效的内核污染位掩码"
	}
	src.Record(taintPath, taintState, 0, detail)
	if taintState == model.SourceRead && globalTaint != 0 {
		var r shared.RiskAccumulator
		r.Add(5, "内核污染位掩码非零；该标记可在模块卸载后保留")
		if globalTaint&(1<<1|1<<12|1<<13) != 0 {
			r.Add(25, "内核曾加载强制加载、树外或未签名模块")
		}
		out = append(out, shared.ScoredPersistence("内核模块", "内核污染状态", strings.TrimSpace(taintBody), taintPath, r))
	}

	names := make([]string, 0, len(modules)+len(sys))
	for name := range modules {
		names = append(names, name)
	}
	for _, entry := range entries {
		if _, present := modules[entry.Name()]; entry.IsDir() && !present {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	taintRead, taintDenied, filesRead, filesDenied := 0, false, 0, false
	type moduleFinding struct {
		name, path, detail string
		risk               shared.RiskAccumulator
		signerMissing      bool
		signer             string
	}
	var findingsToEmit []moduleFinding
	signerFieldAvailable := false
	trustedSigners := make(map[string]bool)
	for _, name := range names {
		if !filepath.IsLocal(name) || filepath.Base(name) != name {
			continue
		}
		live, inProc := modules[name]
		init, inSys := sys[name]
		var r shared.RiskAccumulator
		path := filepath.Join(sysModules, name)
		if hit, ok := shared.MatchAny(strings.ToLower(name), knownRootkitModules); ok {
			r.Add(90, "命中已知内核级 Rootkit 模块特征: "+hit)
		}
		if (live && sysOK && !inSys) || (init == "live" && procState == model.SourceRead && !inProc) {
			r.Add(60, "/proc/modules 与 /sys/module/initstate 不一致，核实隐藏模块或采集期间加载/卸载")
		}
		var findings []string
		unsignedTaint := false
		signerMissing := false
		var diskSigner string
		if inProc || inSys {
			body, state, _ := shared.ReadLinuxSnapshot(filepath.Join(path, "taint"), 256)
			taintDenied = taintDenied || (state != model.SourceRead && state != model.SourceNotFound)
			if state == model.SourceRead {
				taintRead++
				flags := strings.TrimSpace(body)
				unsignedTaint = strings.Contains(flags, "E")
				if flags != "" {
					findings = append(findings, "taint="+flags)
				}
				for _, taint := range []struct{ flag, label string }{{"O", "树外"}, {"E", "未签名"}, {"F", "强制加载"}} {
					if strings.Contains(flags, taint.flag) {
						r.Add(20, "模块标记为"+taint.label+" ("+taint.flag+")")
					}
				}
			}
			if depOK {
				file, found := dep[name]
				switch {
				case !found:
					r.Add(25, "运行中的模块未列入该内核的 modules.dep")
				case !filepath.IsLocal(file):
					r.Add(60, "模块文件路径位于内核模块目录之外")
				case root != nil:
					info, err := root.Stat(file)
					switch {
					case err == nil && info.Mode().IsRegular():
						filesRead++
						modulePath := filepath.Join(tree, file)
						status := verify(modulePath, src)
						switch status {
						case shared.PkgUnowned:
							owner := ""
							if dkmsOwner != nil {
								owner = dkmsOwner(name, file)
							}
							if owner == "" {
								r.Add(60, "运行中的内核模块文件未归属任何系统软件包")
							} else {
								findings = append(findings, "DKMS 源软件包="+owner)
							}
						case shared.PkgModified:
							r.Add(65, "运行中的内核模块文件与软件包校验和不符，疑似被篡改")
						}
						if signer != nil {
							if name, ok := signer(modulePath); ok {
								if name != "" {
									diskSigner = name
									if status == shared.PkgVerified {
										trustedSigners[name] = true
									}
									signerFieldAvailable = true
									findings = append(findings, "磁盘签名者="+name)
								} else if !unsignedTaint {
									signerMissing = true
								}
							}
						}
					case err != nil && symlinkOutsideTree(tree, file):
						r.Add(60, "模块文件链接目标位于内核模块目录之外")
					case err == nil || os.IsNotExist(err):
						r.Add(35, "modules.dep 对应文件缺失或不是常规文件")
					default:
						filesDenied = true
					}
				}
				if found {
					findings = append(findings, file)
				}
			}
		}
		if len(r.Reasons) > 0 || signerMissing || diskSigner != "" {
			findingsToEmit = append(findingsToEmit, moduleFinding{name, path, strings.Join(findings, "; "), r, signerMissing, diskSigner})
		}
	}
	for _, finding := range findingsToEmit {
		if finding.signerMissing && signerFieldAvailable {
			finding.risk.Add(20, "磁盘模块没有签名者元数据；不代表运行中的映像未经签名")
		}
		if finding.signer != "" && len(trustedSigners) != 0 && !trustedSigners[finding.signer] {
			finding.risk.Add(max(0, 60-finding.risk.Score), "磁盘模块签名者未匹配软件包校验通过的内核模块签名者")
		}
		if len(finding.risk.Reasons) > 0 {
			out = append(out, shared.ScoredPersistence("内核模块", finding.name, finding.detail, finding.path, finding.risk))
		}
	}
	if sysErr == nil || procState == model.SourceRead {
		shared.RecordLinuxSnapshot(src, filepath.Join(sysModules, "*/taint"), taintRead, false, taintDenied)
	}
	if root != nil {
		shared.RecordLinuxSnapshot(src, filepath.Join(tree, "**/*.ko*"), filesRead, false, filesDenied)
		if filesRead > 0 && len(trustedSigners) == 0 {
			src.MissingDep("内核模块签名者参考", "未取得软件包校验通过的签名者元数据")
		}
	}
	return out
}

func moduleSignerProbe(tree string, src model.SourceScope) func(string) (string, bool) {
	if tree == "" {
		return nil
	}
	config, _, _ := shared.ReadLinuxSnapshot(filepath.Join("/boot", "config-"+filepath.Base(tree)), 1<<20)
	param, state, _ := shared.ReadLinuxSnapshot("/sys/module/module/parameters/sig_enforce", 32)
	signingSupported := moduleSigningSupported(config, state == model.SourceRead, param)
	const source = "modinfo -F signer"
	bin, err := exec.LookPath("modinfo")
	if err != nil {
		src.MissingDep(source, "缺少 modinfo；仍检查运行模块的 taint")
		return nil
	}
	return budgetedModuleSigner(src, 5*time.Second, signingSupported, func(timeout time.Duration, file string) (string, model.SourceState, string) {
		return shared.RunLinuxSnapshotCommand(timeout, bin, "-F", "signer", file)
	}, time.Now)
}

func budgetedModuleSigner(src model.SourceScope, budget time.Duration, signingSupported bool, run func(time.Duration, string) (string, model.SourceState, string), now func() time.Time) func(string) (string, bool) {
	const source = "modinfo -F signer"
	var elapsed time.Duration
	count := 0
	limited := false
	return func(file string) (string, bool) {
		if remaining := budget - elapsed; remaining > 0 && count < 256 {
			count++
			start := now()
			body, state, detail := run(min(remaining, time.Second), file)
			elapsed += now().Sub(start)
			if state != model.SourceRead {
				src.Record(source+" "+file, state, 0, detail)
				return "", false
			}
			src.Read(source+" "+file, 1, "")
			return parseModuleSigner(body, signingSupported)
		}
		if !limited {
			src.HitLimit(source, count, "磁盘模块签名元数据检查达到时间或数量上限")
			limited = true
		}
		return "", false
	}
}

func symlinkOutsideTree(tree, file string) bool {
	base, err := filepath.EvalSymlinks(tree)
	if err != nil {
		return false
	}
	target, err := filepath.EvalSymlinks(filepath.Join(base, file))
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(base, target)
	return err == nil && !fs.ValidPath(filepath.ToSlash(rel))
}
