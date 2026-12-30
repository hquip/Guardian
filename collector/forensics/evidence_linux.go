//go:build linux

package forensics

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardian/buildinfo"
	"guardian/collector/shared"
	"guardian/model"
)

const (
	evidenceMaxLogSize    = 50 << 20
	evidenceMaxPerLogKind = 12
)

type evidenceTarget struct {
	path     string
	maxBytes int64
	skip     model.SourceState
	reason   string
}

// evidenceTargets 证据采集的关键文件（日志、账号、SSH、持久化配置、shell 历史）。
func evidenceTargets(scope model.SourceScope, middleware func(model.SourceScope) MiddlewareEvidence) []evidenceTarget {
	t := []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers",
		"/etc/crontab", "/etc/rc.local", "/etc/ld.so.preload", "/etc/hosts", "/etc/resolv.conf",
		"/etc/ssh/sshd_config", "/etc/nsswitch.conf", "/etc/passwd-", "/etc/shadow-",
		"/var/log/auth.log", "/var/log/auth.log.1", "/var/log/secure", "/var/log/secure.1",
		"/var/log/syslog", "/var/log/messages", "/var/log/cron", "/var/log/dpkg.log",
		"/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/faillog",
		"/var/log/nginx/access.log", "/var/log/nginx/error.log",
	}
	dirs := []string{
		"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
		"/etc/sudoers.d", "/etc/ssh/sshd_config.d", "/etc/update-motd.d", "/etc/pam.d",
	}
	for _, d := range dirs {
		for _, e := range evidenceReadDir(d, scope) {
			if !e.IsDir() {
				t = append(t, filepath.Join(d, e.Name()))
			}
		}
	}
	homes := []string{"/root"}
	for _, e := range evidenceReadDir("/home", scope) {
		if e.IsDir() {
			homes = append(homes, filepath.Join("/home", e.Name()))
		}
	}
	for _, home := range homes {
		t = append(t, filepath.Join(home, ".bash_history"), filepath.Join(home, ".zsh_history"),
			filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(home, ".ssh", "known_hosts"))
	}
	if middleware != nil {
		return mergeEvidenceTargets(t, middlewareEvidenceTargets(middleware(scope)))
	}
	return mergeEvidenceTargets(t, nil)
}

func mergeEvidenceTargets(baseline []string, middleware []evidenceTarget) []evidenceTarget {
	var out []evidenceTarget
	seen := make(map[string]bool)
	add := func(t evidenceTarget) {
		if t.path != "" && !seen[shared.PathKey(t.path)] {
			seen[shared.PathKey(t.path)] = true
			out = append(out, t)
		}
	}
	for _, p := range baseline {
		add(evidenceTarget{path: p})
	}
	for _, t := range middleware {
		add(t)
	}
	return out
}

func middlewareEvidenceTargets(d MiddlewareEvidence) []evidenceTarget {
	var keyConfigs, otherConfigs []string
	for _, p := range d.ConfigFiles {
		switch filepath.Base(p) {
		case "nginx.conf", "apache2.conf", "httpd.conf", "server.xml", "tomcat-users.xml", "web.xml", "logging.properties",
			"applicationHost.config", "php.ini", "php-fpm.conf":
			keyConfigs = append(keyConfigs, p)
		default:
			otherConfigs = append(otherConfigs, p)
		}
	}
	configs := shared.DedupPaths(d.FindingConfigs, d.RoutingConfigs, keyConfigs, otherConfigs)
	var selectedConfigs []string
	for _, p := range configs {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			selectedConfigs = append(selectedConfigs, p)
			if len(selectedConfigs) == evidenceMaxPerLogKind {
				break
			}
		}
	}
	var logs, skipped []evidenceTarget
	for _, paths := range [][]string{d.AccessLogs, d.ErrorLogs, d.TomcatLogs} {
		selected, omitted := recentMiddlewareEvidenceLogs(paths)
		logs = append(logs, selected...)
		skipped = append(skipped, omitted...)
	}
	return mergeEvidenceTargets(selectedConfigs, append(logs, skipped...))
}

func recentMiddlewareEvidenceLogs(paths []string) (selected, omitted []evidenceTarget) {
	type entry struct {
		target evidenceTarget
		mod    time.Time
	}
	var eligible []entry
	for _, p := range shared.DedupPaths(paths) {
		t := evidenceTarget{path: p, maxBytes: evidenceMaxLogSize}
		fi, err := os.Stat(p)
		switch {
		case err != nil:
			state, ok := model.ClassifyFileErr(err)
			if !ok {
				state = model.SourceHitLimit
			}
			t.skip, t.reason = state, "无法访问中间件日志；未归档: "+err.Error()
		case !fi.Mode().IsRegular():
			t.skip, t.reason = model.SourceNoPermission, "中间件日志不是普通文件；未归档"
		case fi.Size() > t.maxBytes:
			t.skip, t.reason = model.SourceHitLimit, fmt.Sprintf("中间件日志超过单文件字节上限: %d；未归档", t.maxBytes)
		default:
			eligible = append(eligible, entry{t, fi.ModTime()})
		}
		if t.skip != "" {
			omitted = append(omitted, t)
		}
	}
	sort.SliceStable(eligible, func(i, j int) bool { return eligible[i].mod.After(eligible[j].mod) })
	for i, e := range eligible {
		if i < evidenceMaxPerLogKind {
			selected = append(selected, e.target)
		} else {
			e.target.skip, e.target.reason = model.SourceHitLimit, fmt.Sprintf("中间件同类日志超过归档数量上限: %d；未归档", evidenceMaxPerLogKind)
			omitted = append(omitted, e.target)
		}
	}
	return selected, omitted
}

func evidenceReadDir(path string, scope model.SourceScope) []os.DirEntry {
	entries, err := os.ReadDir(path)
	if err != nil {
		CollectionFileError(scope, path, err)
	} else {
		scope.Read(path, len(entries), "已枚举目录")
	}
	return entries
}

func OpenEvidenceFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("不是普通文件")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type evidenceArchive struct {
	tar      *tar.Writer
	output   os.FileInfo
	scope    model.SourceScope
	manifest strings.Builder
	count    int
	bytes    int64
}

const evidenceMaxFile = 64 << 20
const evidenceMaxArchive = 512 << 20

func (a *evidenceArchive) write(name string, data []byte, mtime time.Time) error {
	if err := a.tar.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: mtime}); err != nil {
		return err
	}
	_, err := a.tar.Write(data)
	return err
}

func (a *evidenceArchive) store(path string, data []byte, mtime time.Time) error {
	if err := a.write("evidence"+path, data, mtime); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	fmt.Fprintf(&a.manifest, "%s  %s\n", hex.EncodeToString(sum[:]), path)
	a.count++
	a.bytes += int64(len(data))
	return nil
}

func (a *evidenceArchive) file(path string, limit int64) (int64, error) {
	f, err := OpenEvidenceFile(path)
	if err != nil {
		CollectionFileError(a.scope, path, err)
		return 0, nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		CollectionFileError(a.scope, path, err)
		return 0, nil
	}
	if a.output != nil && os.SameFile(info, a.output) {
		return 0, nil
	}
	limit = min(limit, evidenceMaxArchive-a.bytes)
	if limit <= 0 || info.Size() > limit {
		a.scope.HitLimit(path, 0, fmt.Sprintf("文件或归档剩余字节上限: %d；未归档（保留完整文件）", limit))
		return 0, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		CollectionFileError(a.scope, path, err)
		return 0, nil
	}
	if int64(len(data)) > limit || int64(len(data)) < info.Size() {
		a.scope.HitLimit(path, 0, "文件超过读取上限或在采集中截断；未归档")
		return 0, nil
	}
	if err := a.store(path, data, info.ModTime()); err != nil {
		return 0, err
	}
	a.scope.Read(path, len(data), "字节")
	return int64(len(data)), nil
}

func (a *evidenceArchive) collectTargets(targets []evidenceTarget) error {
	for _, src := range targets {
		if src.skip != "" {
			a.scope.Record(src.path, src.skip, 0, src.reason)
			continue
		}
		limit := int64(evidenceMaxFile)
		if src.maxBytes > 0 {
			limit = min(limit, src.maxBytes)
		}
		if _, err := a.file(src.path, limit); err != nil {
			return err
		}
	}
	return nil
}

func (a *evidenceArchive) journals(root string, budget *int64, count *int) error {
	found := false
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			CollectionFileError(a.scope, path, err)
			return nil
		}
		if d.IsDir() {
			a.scope.Read(path, 0, "已访问目录")
			return nil
		}
		if !strings.HasSuffix(path, ".journal") {
			return nil
		}
		found = true
		if *count >= 32 || *budget <= 0 {
			a.scope.HitLimit(path, 0, "journal 文件数或总字节数上限")
			return nil
		}
		*count = *count + 1
		n, err := a.file(path, min(evidenceMaxFile, *budget))
		*budget -= n
		return err
	})
	if !found {
		a.scope.NotFound(filepath.Join(root, "**/*.journal"), "没有发现 .journal 文件（另见目录读取状态）")
	}
	return err
}

func (a *evidenceArchive) snapshots() error {
	now := time.Now()
	processes := collectLinuxCommand(a.scope, "ps", 8<<20, "ps", "-ww", "-eo", "pid,ppid,user,uid,gid,lstart,stat,comm,args")
	if err := a.store("/snapshots/processes.txt", processes, now); err != nil {
		return err
	}

	var network strings.Builder
	for _, command := range [][]string{
		{"ss", "-H", "-a", "-n", "-p", "-e"},
		{"ip", "-4", "route", "show", "table", "all"},
		{"ip", "-6", "route", "show", "table", "all"},
		{"ip", "neigh", "show"},
		{"nft", "list", "ruleset"},
		{"iptables-save"},
		{"ip6tables-save"},
	} {
		source := strings.Join(command, " ")
		fmt.Fprintf(&network, "=== %s ===\n", source)
		network.Write(collectLinuxCommand(a.scope, source, 4<<20, command[0], command[1:]...))
		network.WriteByte('\n')
	}
	if err := a.store("/snapshots/network.txt", []byte(network.String()), now); err != nil {
		return err
	}
	for _, snapshot := range []struct {
		name string
		data []byte
	}{
		{"proc_fds", evidenceProcSnapshot("/proc", "fd", a.scope, 8<<20, 32768)},
		{"proc_maps", evidenceProcSnapshot("/proc", "maps", a.scope, 16<<20, 4096)},
		{"netns", evidenceNetNSSnapshot("/proc", "/run/netns", a.scope, collectLinuxCommand)},
	} {
		if err := a.store("/snapshots/"+snapshot.name+".txt", snapshot.data, now); err != nil {
			return err
		}
	}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6", "raw", "raw6", "unix", "route", "ipv6_route", "arp"} {
		if _, err := a.file(filepath.Join("/proc/net", name), 8<<20); err != nil {
			return err
		}
	}
	return nil
}

func evidenceProcSnapshot(root, kind string, scope model.SourceScope, maxBytes, maxEntries int) []byte {
	source := filepath.Join(root, "*", kind)
	pids, err := os.ReadDir(root)
	if err != nil {
		CollectionFileError(scope, source, err)
		return nil
	}
	var out strings.Builder
	count := 0
	for _, pid := range pids {
		if n, err := strconv.Atoi(pid.Name()); err != nil || n <= 0 || !pid.IsDir() {
			continue
		}
		if count >= maxEntries || out.Len() >= maxBytes {
			scope.HitLimit(source, count, "进程快照条目或字节数上限")
			return []byte(out.String())
		}
		path := filepath.Join(root, pid.Name(), kind)
		if kind == "fd" {
			var limited bool
			count, limited = evidenceProcFDs(path, scope, &out, count, maxBytes, maxEntries)
			if limited {
				scope.HitLimit(source, count, "进程快照条目或字节数上限")
				return []byte(out.String())
			}
			continue
		}
		count++
		header := fmt.Sprintf("=== PID %s ===\n", pid.Name())
		budget := maxBytes - out.Len() - len(header) - 1
		if budget <= 0 {
			scope.HitLimit(source, count-1, "进程快照字节数上限")
			return []byte(out.String())
		}
		f, err := OpenEvidenceFile(path)
		if err != nil {
			CollectionFileError(scope, path, err)
			continue
		}
		limit := min(budget, 1<<20)
		data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
		f.Close()
		if err != nil {
			CollectionFileError(scope, path, err)
			continue
		}
		if len(data) > limit {
			data = data[:limit]
			scope.HitLimit(path, len(data), "进程映射字节数上限")
		} else {
			scope.Read(path, len(data), "字节")
		}
		out.WriteString(header)
		out.Write(data)
		out.WriteByte('\n')
	}
	scope.Read(source, count, "已遍历进程")
	return []byte(out.String())
}

func evidenceProcFDs(path string, scope model.SourceScope, out *strings.Builder, count, maxBytes, maxEntries int) (int, bool) {
	dir, err := os.Open(path)
	if err != nil {
		CollectionFileError(scope, path, err)
		return count, false
	}
	defer dir.Close()
	read := 0
	for {
		entries, err := dir.ReadDir(64)
		for _, fd := range entries {
			if count >= maxEntries {
				scope.HitLimit(path, read, "文件描述符条目上限")
				return count, true
			}
			count++
			name := filepath.Join(path, fd.Name())
			target, err := os.Readlink(name)
			if err != nil {
				CollectionFileError(scope, name, err)
				continue
			}
			line := fmt.Sprintf("%s -> %q\n", name, target)
			if len(line) > maxBytes-out.Len() {
				scope.HitLimit(path, read, "文件描述符快照字节数上限")
				return count, true
			}
			out.WriteString(line)
			read++
		}
		if err == io.EOF {
			scope.Read(path, read, "已枚举文件描述符")
			return count, false
		}
		if err != nil {
			CollectionFileError(scope, path, err)
			return count, false
		}
	}
}

type evidenceCommand func(model.SourceScope, string, int64, string, ...string) []byte

var evidenceNetNSCommands = [][]string{
	{"ss", "-anp"}, {"ip", "addr"},
	{"ip", "-4", "route", "show", "table", "all"},
	{"ip", "-6", "route", "show", "table", "all"},
}

func evidenceNetNSSnapshot(procRoot, namedRoot string, scope model.SourceScope, run evidenceCommand) []byte {
	var out strings.Builder
	seen := map[string]bool{}
	evidenceNamedNetNS(namedRoot, scope, run, &out, seen)
	for _, ns := range evidenceProcNetNS(procRoot, scope, seen, 16) {
		evidenceCaptureProcNetNS(procRoot, ns, scope, run, &out)
	}
	return []byte(out.String())
}

func evidenceNamedNetNS(root string, scope model.SourceScope, run evidenceCommand, out *strings.Builder, seen map[string]bool) {
	const list = "ip netns list"
	const namespaces = "命名网络命名空间"
	data := run(scope, list, 64<<10, "ip", "netns", "list")
	if len(data) == 0 {
		for _, s := range scope.RecordedSources() {
			if s.Source == list && s.Status == model.SourceRead {
				scope.NotFound(namespaces, "没有命名网络命名空间")
			}
		}
		return
	}
	names := map[string]bool{}
	lines := string(data)
	lines = lines[:strings.LastIndexByte(lines, '\n')+1]
	for ns := range strings.SplitSeq(lines, "\n") {
		if i := strings.LastIndex(ns, " (id: "); i >= 0 && strings.HasSuffix(ns, ")") {
			ns = ns[:i]
		}
		if ns == "" || names[ns] {
			continue
		}
		if len(names) >= 16 {
			scope.HitLimit(namespaces, len(names), "命名网络命名空间数量上限")
			return
		}
		names[ns] = true
		if filepath.Base(ns) == ns && ns != "." && ns != ".." {
			if info, err := os.Stat(filepath.Join(root, ns)); err == nil {
				if stat, ok := info.Sys().(*syscall.Stat_t); ok {
					target := fmt.Sprintf("net:[%d]", stat.Ino)
					if seen[target] {
						continue
					}
					seen[target] = true
				}
			}
		}
		evidenceRunNetNS(scope, run, out, fmt.Sprintf("ip netns exec %q", ns), "ip", "netns", "exec", ns)
	}
	scope.Read(namespaces, len(names), "已枚举命名网络命名空间")
}

type evidenceNetNSProcess struct {
	pid, target string
}

func evidenceProcNetNS(root string, scope model.SourceScope, seen map[string]bool, limit int) []evidenceNetNSProcess {
	source := filepath.Join(root, "*", "ns", "net")
	self := filepath.Join(root, "self", "ns", "net")
	target, err := os.Readlink(self)
	if err != nil {
		CollectionFileError(scope, self, err)
		return nil
	}
	seen[target] = true
	pids, err := os.ReadDir(root)
	if err != nil {
		CollectionFileError(scope, source, err)
		return nil
	}
	var namespaces []evidenceNetNSProcess
	examined := 0
	for _, dir := range pids {
		pid := dir.Name()
		if n, err := strconv.Atoi(pid); err != nil || n <= 0 || !dir.IsDir() {
			continue
		}
		examined++
		if examined > 32768 {
			scope.HitLimit(source, len(namespaces), "扫描进程数量上限")
			return namespaces
		}
		path := filepath.Join(root, pid, "ns", "net")
		target, err := os.Readlink(path)
		if err != nil {
			CollectionFileError(scope, path, err)
			continue
		}
		if seen[target] {
			continue
		}
		if len(namespaces) >= limit {
			scope.HitLimit(source, len(namespaces), "未命名网络命名空间数量上限")
			return namespaces
		}
		seen[target] = true
		namespaces = append(namespaces, evidenceNetNSProcess{pid, target})
	}
	scope.Read(source, len(namespaces), "已枚举未命名网络命名空间")
	return namespaces
}

func evidenceCaptureProcNetNS(root string, ns evidenceNetNSProcess, scope model.SourceScope, run evidenceCommand, out *strings.Builder) {
	proc := filepath.Join(root, ns.pid)
	nsPath := filepath.Join(proc, "ns", "net")
	f, err := os.Open(nsPath)
	if err != nil {
		CollectionFileError(scope, nsPath, err)
		return
	}
	defer f.Close()
	// Pin the namespace across all commands even if the representative PID exits.
	pinned := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())
	target, err := os.Readlink(pinned)
	if err != nil {
		CollectionFileError(scope, nsPath, err)
		return
	}
	if target != ns.target {
		scope.HitLimit(nsPath, 0, "网络命名空间在采集前已改变")
		return
	}
	comm, _ := os.ReadFile(filepath.Join(proc, "comm"))
	label := fmt.Sprintf("nsenter PID %s (%s process %q)", ns.pid, target, strings.TrimSpace(string(comm)))
	evidenceRunNetNS(scope, run, out, label, "nsenter", "--net="+pinned, "--")
}

func evidenceRunNetNS(scope model.SourceScope, run evidenceCommand, out *strings.Builder, label, binary string, prefix ...string) {
	for _, command := range evidenceNetNSCommands {
		source := label + " " + strings.Join(command, " ")
		fmt.Fprintf(out, "=== %s ===\n", source)
		if command[0] == "ss" || binary == "nsenter" {
			if _, err := exec.LookPath(command[0]); err != nil {
				if os.IsPermission(err) || err == exec.ErrDot {
					scope.NoPermission(source, err.Error())
				} else {
					scope.MissingDep(source, err.Error())
				}
				continue
			}
		}
		out.Write(run(scope, source, 256<<10, binary, append(prefix, command...)...))
		out.WriteByte('\n')
	}
}

func (a *evidenceArchive) finish(statuses []model.SourceStatus) error {
	data, err := json.MarshalIndent(statuses, "", "  ")
	if err != nil {
		return err
	}
	if err := a.store("/SOURCES.json", data, time.Now()); err != nil {
		return err
	}
	a.manifest.WriteString("\n未完整读取/缺失来源清单（完整状态见 evidence/SOURCES.json）\n")
	for _, s := range statuses {
		if s.Status != model.SourceRead {
			fmt.Fprintf(&a.manifest, "%s  %q  %q\n", s.Status, s.Source, s.Detail)
		}
	}
	return a.write("evidence/MANIFEST.txt", []byte(a.manifest.String()), time.Now())
}

// CollectEvidence 把关键取证文件打包为 tar.gz 并生成 SHA256 清单(MANIFEST.txt)，
// 形成可归档、可法证、防篡改的证据包（取证工具区别于纯扫描器的核心能力）。
func CollectEvidence(outPath string, collectHost func() model.HostInfo, middleware func(model.SourceScope) MiddlewareEvidence) (string, error) {
	if outPath == "" {
		outPath = "guardian-evidence-" + time.Now().Format("20060102-150405") + ".tar.gz"
	}
	f, err := os.CreateTemp(filepath.Dir(outPath), ".guardian-evidence-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return "", err
	}
	target, err := f.Stat()
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	host := collectHost()
	tracker := model.NewSourceTracker()
	scope := tracker.Scope("证据留存", "证据包")
	a := evidenceArchive{tar: tw, output: target, scope: scope}
	// 采集工具版本写进清单：证据包会脱离本机流转（归档、送检、交付甲方），落地之后
	// 「这份包是什么工具、哪个版本、按什么范围采的」只能靠清单自证。
	a.manifest.WriteString("Guardian 证据包\n采集工具: Guardian " + buildinfo.Short() + "\n")
	a.manifest.WriteString("采集时间: " + time.Now().Format(time.RFC3339) + "\n")
	fmt.Fprintf(&a.manifest, "主机: %s  系统: %s %s (%s)\n\n", host.Hostname, host.Platform, host.PlatformVer, host.KernelArch)
	a.manifest.WriteString("SHA256（每个文件的完整性哈希）  路径\n")

	if err := a.snapshots(); err != nil {
		return "", err
	}
	budget, journalCount := int64(256<<20), 0
	for _, root := range []string{"/var/log/journal", "/run/log/journal"} {
		if err := a.journals(root, &budget, &journalCount); err != nil {
			return "", err
		}
	}

	if err := a.collectTargets(mergeEvidenceTargets(auditLogPaths(auditDir, scope), evidenceTargets(scope, middleware))); err != nil {
		return "", err
	}
	count := a.count
	if err := a.finish(tracker.List()); err != nil {
		return "", err
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(f.Name(), outPath); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s（已固定 %d 个证据文件 + MANIFEST.txt + SOURCES.json）", outPath, count), nil
}
