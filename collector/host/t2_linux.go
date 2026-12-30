//go:build linux

package host

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectReverseShell 实时检测反弹 shell：shell 进程的 stdin/stdout/stderr 指向 socket。
func CollectReverseShell() []model.PersistenceItem {
	shells := map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "ash": true}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []model.PersistenceItem
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm := ""
		if c, e2 := os.ReadFile("/proc/" + e.Name() + "/comm"); e2 == nil {
			comm = shared.TrimLinuxLine(string(c))
		}
		if !shells[comm] {
			continue
		}
		sockFds := 0
		for _, fd := range []string{"0", "1", "2"} {
			if tgt, e3 := os.Readlink("/proc/" + e.Name() + "/fd/" + fd); e3 == nil && strings.HasPrefix(tgt, "socket:") {
				sockFds++
			}
		}
		if sockFds == 0 {
			continue
		}
		var r shared.RiskAccumulator
		r.Add(70, "shell 进程的标准输入/输出绑定到 socket（典型反弹 shell，"+strconv.Itoa(sockFds)+" 个 std fd 为 socket）")
		out = append(out, shared.ScoredPersistence("反弹shell", comm+" (PID "+e.Name()+")", shared.ProcCmdline(e.Name()), "/proc/"+e.Name(), r))
	}
	return out
}

func CollectEbpf() ([]model.PersistenceItem, []string) {
	return collectEbpfSnapshot(shared.RunLinuxSnapshotCommand, "/sys/fs/bpf", "/proc", shared.SourceFor(model.DimPersistence, "eBPF"), shared.NewPackageVerifier())
}

func collectEbpfSnapshot(run func(time.Duration, string, ...string) (string, model.SourceState, string), pinRoot, proc string, src model.SourceScope, verify shared.PkgFileVerifier) ([]model.PersistenceItem, []string) {
	const timeout = 5 * time.Second
	source := "bpftool -j prog show"
	body, state, detail := run(timeout, "bpftool", "-j", "prog", "show")
	progs, jsonErr := parseEbpfJSON(body)
	if (state == model.SourceRead && jsonErr != nil) || state == model.SourceNoPermission || (state == model.SourceHitLimit && body != "") {
		source = "bpftool prog show"
		body, state, detail = run(timeout, "bpftool", "prog", "show")
		progs = parseEbpfText(body)
		if state == model.SourceRead && strings.TrimSpace(body) != "" && len(progs) == 0 {
			state, detail = model.SourceNoPermission, "无法读取有效的 bpftool 程序列表"
		}
	}
	if state == model.SourceRead && len(progs) == 0 {
		state, detail = model.SourceNotFound, "未发现已加载的 eBPF 程序"
	}
	src.Record(source, state, len(progs), detail)
	findEbpfOwnersInProc(progs, proc, src)
	type ownerEvidence struct {
		exe    string
		status shared.PkgFileStatus
	}
	owners := make(map[int]ownerEvidence)
	read, limited, denied := 0, false, false
	var out []model.PersistenceItem
	var inventory []string
	for _, prog := range progs {
		inventory = append(inventory, "EBPF|"+shared.BaselineField.Replace(prog.Type)+"|"+shared.BaselineField.Replace(prog.Name)+"|"+shared.BaselineField.Replace(prog.Tag))
		var r shared.RiskAccumulator
		hook := prog.highRiskHook()
		if !baselineEbpfName(prog.Name) {
			r.Add(10, "程序名称未匹配常见 eBPF 基线；名称仅用于筛查，需核实来源")
			if hook {
				r.Add(25, "非基线 eBPF 程序使用高风险内核/网络挂钩")
			}
		}
		seen := make(map[int]bool)
		for _, owner := range prog.PIDs {
			if owner.PID <= 0 || seen[owner.PID] {
				continue
			}
			seen[owner.PID] = true
			evidence, cached := owners[owner.PID]
			if !cached {
				if len(owners) >= 4096 {
					limited = true
					continue
				}
				var err error
				exeLink := filepath.Join(proc, strconv.Itoa(owner.PID), "exe")
				evidence.exe, err = os.Readlink(exeLink)
				if err == nil {
					read++
					evidence.status = verifyEbpfOwner(exeLink, evidence.exe, src, verify)
				} else if !os.IsNotExist(err) {
					denied = true
				}
				owners[owner.PID] = evidence
			}
			if reason := ebpfOwnerRisk(evidence.exe); reason != "" {
				r.Add(max(0, 45-r.Score), fmt.Sprintf("持有进程 PID %d：%s (%s)", owner.PID, reason, evidence.exe))
			}
			if evidence.status.Suspicious() {
				r.Add(max(0, 65-r.Score), fmt.Sprintf("eBPF 持有进程可执行文件未通过软件包完整性校验：PID %d，%s (%s)", owner.PID, evidence.status.Detail(), evidence.exe))
			}
		}
		if len(seen) == 0 {
			score := 30
			if hook {
				score = 50
			}
			r.Add(max(0, score-r.Score), "未见持有进程，无法建立 eBPF 程序的可信身份；核实挂钩或固定对象来源")
		}
		if len(r.Reasons) > 0 {
			out = append(out, shared.ScoredPersistence("eBPF", "程序 "+strconv.Itoa(prog.ID), prog.describe(), source, r))
		}
	}
	if len(owners) > 0 || limited {
		path := filepath.Join(proc, "<pid>/exe")
		if read == 0 && !limited && !denied {
			src.NotFound(path, "未读取到持有进程的可执行文件链接")
		} else {
			shared.RecordLinuxSnapshot(src, path, read, limited, denied)
		}
	}
	pins := collectEbpfPins(pinRoot, src)
	for _, pin := range pins {
		inventory = append(inventory, "EBPF_PIN|"+shared.BaselineField.Replace(pin.Location))
	}
	return append(out, pins...), inventory
}

func findEbpfOwnersInProc(progs []ebpfProgram, proc string, src model.SourceScope) {
	missing := make(map[int]*ebpfProgram)
	for i := range progs {
		if len(progs[i].PIDs) == 0 && progs[i].ID > 0 {
			missing[progs[i].ID] = &progs[i]
		}
	}
	if len(missing) == 0 {
		return
	}
	source := filepath.Join(proc, "<pid>/fdinfo")
	entries, err := os.ReadDir(proc)
	if err != nil {
		shared.RecordIntegrityError(src, source, err)
		return
	}
	const limit = 16384
	deadline := time.Now().Add(2 * time.Second)
	checked, matched, denied := 0, 0, false
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		dir := filepath.Join(proc, entry.Name(), "fdinfo")
		fds, err := os.ReadDir(dir)
		if err != nil {
			denied = denied || !os.IsNotExist(err)
			continue
		}
		seen := make(map[int]bool)
		for _, fd := range fds {
			if checked >= limit || time.Now().After(deadline) {
				shared.RecordLinuxSnapshot(src, source, matched, true, denied)
				return
			}
			checked++
			body, state, _ := shared.ReadLinuxSnapshot(filepath.Join(dir, fd.Name()), 4096)
			denied = denied || (state != model.SourceRead && state != model.SourceNotFound)
			if state != model.SourceRead {
				continue
			}
			id, tag := ebpfFDIdentity(body)
			if prog := missing[id]; prog != nil && !seen[id] && (prog.Tag == "" || prog.Tag == tag) {
				prog.PIDs = append(prog.PIDs, ebpfPID{PID: pid})
				seen[id] = true
				matched++
			}
		}
	}
	shared.RecordLinuxSnapshot(src, source, matched, false, denied)
}

func verifyEbpfOwner(exeLink, exe string, src model.SourceScope, verify shared.PkgFileVerifier) shared.PkgFileStatus {
	source := "eBPF 持有进程完整性: " + exeLink
	if !filepath.IsAbs(exe) || strings.HasSuffix(exe, " (deleted)") {
		src.NoPermission(source, "持有进程的可执行文件已删除或不能映射到本机软件包路径")
		return shared.PkgUnknown
	}
	running, err := os.Stat(exeLink)
	if err != nil {
		shared.RecordIntegrityError(src, source, err)
		return shared.PkgUnknown
	}
	onDisk, err := os.Stat(exe)
	if err != nil {
		shared.RecordIntegrityError(src, source, err)
		return shared.PkgUnknown
	}
	if !os.SameFile(running, onDisk) {
		src.NoPermission(source, "持有进程的可执行文件与本机软件包路径不是同一文件")
		return shared.PkgUnknown
	}
	return verify(exe, src)
}

func collectEbpfPins(root string, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
	visited := 0
	limited, denied, missing := false, false, false
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if path == root && os.IsNotExist(err) {
				missing = true
			} else {
				denied = true
			}
			return nil
		}
		visited++
		if visited > 4096 || len(out) >= 256 {
			limited = true
			return filepath.SkipAll
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		var r shared.RiskAccumulator
		r.Add(20, "发现 pinned eBPF 对象，核实持久化来源")
		out = append(out, shared.ScoredPersistence("eBPF", "pinned 对象", path, path, r))
		return nil
	})
	if missing {
		src.NotFound(root, "未找到 BPF 文件系统路径")
	} else {
		shared.RecordLinuxSnapshot(src, root, len(out), limited, denied)
	}
	return out
}

// immutableEligible 校验 lsattr 属性字段是否为合法的属性串（只含旗标字符），避免把目录头行/路径误当属性。
func immutableEligible(attrs string) bool {
	if len(attrs) < 5 || !strings.Contains(attrs, "i") {
		return false
	}
	for _, c := range attrs {
		if !strings.ContainsRune("-aAcCdDeFijmPsStTuNbE", c) {
			return false
		}
	}
	return true
}

// CollectHiddenImmutable 检测不可变(chattr +i)文件与异常隐藏文件后门。
// 不用 lsattr -R 递归（会扫进 node_modules/go 等海量目录产生噪音），改为只查关键敏感文件 + 关键目录的直接子项。
func CollectHiddenImmutable() []model.PersistenceItem {
	var out []model.PersistenceItem
	targets := []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/crontab",
		"/etc/ld.so.preload", "/etc/ssh/sshd_config", "/etc/rc.local", "/etc/hosts", "/etc/resolv.conf",
	}
	for _, home := range shared.LinuxHomeDirs() {
		targets = append(targets, filepath.Join(home, ".ssh", "authorized_keys"),
			filepath.Join(home, ".bashrc"), filepath.Join(home, ".profile"))
	}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/usr/local/bin",
		"/usr/local/sbin", "/tmp", "/dev/shm", "/var/tmp", "/etc/update-motd.d", "/var/www"} {
		targets = append(targets, shared.GlobFiles(d)...)
	}
	seen := map[string]bool{}
	for _, p := range targets {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if _, err := os.Stat(p); err != nil {
			continue
		}
		txt := strings.TrimSpace(shared.RunCmd("lsattr", "-d", p))
		if txt == "" || strings.HasPrefix(txt, "lsattr:") {
			continue
		}
		f := strings.Fields(txt)
		if len(f) < 2 || !immutableEligible(f[0]) {
			continue
		}
		var r shared.RiskAccumulator
		r.Add(40, "文件被设为不可变(chattr +i)（攻击者常锁定后门防删/防改，核实是否应如此）")
		out = append(out, shared.ScoredPersistence("不可变文件", filepath.Base(p), f[0]+" "+p, p, r))
		if len(out) > 60 {
			break
		}
	}
	for _, dir := range []string{"/tmp", "/dev/shm", "/var/tmp", "/run"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			n := e.Name()
			if n == "." || n == ".." {
				continue
			}
			weird := n == "..." || n == ".. " || strings.HasPrefix(n, "...") ||
				strings.HasPrefix(n, ". ") || strings.HasPrefix(n, " ") ||
				(strings.HasPrefix(n, ".") && strings.Trim(n, ". ") == "")
			if !weird {
				continue
			}
			var r shared.RiskAccumulator
			r.Add(45, "可写目录下异常隐藏命名（'...'/前导空格，典型藏匿后门/载荷）")
			out = append(out, shared.ScoredPersistence("隐藏文件", n, filepath.Join(dir, n), dir, r))
		}
	}
	return out
}
