package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// CollectPersistence 采集 Linux 自启/持久化项：
// ld.so.preload、cron、systemd 单元、rc.local、profile 脚本、SUID/SGID 提权文件。
func CollectPersistence() []model.PersistenceItem {
	var items []model.PersistenceItem
	items = append(items, collectLdPreload()...)
	items = append(items, collectCron()...)
	items = append(items, collectSystemd()...)
	items = append(items, collectSysV()...)
	items = append(items, collectRcLocal()...)
	items = append(items, collectProfiles()...)
	items = append(items, collectSuid()...)
	addPersistenceModTimes(items)
	if items == nil {
		items = []model.PersistenceItem{}
	}
	return shared.SortPersistence(items)
}

func addPersistenceModTimes(items []model.PersistenceItem) {
	times := make(map[string]int64)
	for i := range items {
		p := &items[i]
		file := p.Location
		if (p.Category == "cron" || p.Category == "SUID/SGID") && filepath.Dir(p.Command) == file {
			file = p.Command
		}
		if stamp, ok := times[file]; ok {
			p.ModUnix = stamp
			continue
		}
		if filepath.IsAbs(file) {
			if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
				p.ModUnix = info.ModTime().Unix()
			}
		}
		times[file] = p.ModUnix
	}
}

func persistenceLines(src model.SourceScope, path string) []string {
	lines, err := shared.ScanLinuxLines(path)
	if err != nil && !os.IsNotExist(err) {
		forensics.CollectionFileError(src, path, err)
	}
	return lines
}

func persistenceEntries(src model.SourceScope, dir string) []os.DirEntry {
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		forensics.CollectionFileError(src, dir, err)
	}
	return entries
}

func persistenceFiles(src model.SourceScope, dir string) []string {
	var files []string
	for _, entry := range persistenceEntries(src, dir) {
		if !entry.IsDir() {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files
}

func isCommentOrBlank(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, "#")
}

func collectLdPreload() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "ld.so.preload")
	const path = "/etc/ld.so.preload"
	var out []model.PersistenceItem
	for _, line := range persistenceLines(src, path) {
		if isCommentOrBlank(line) {
			continue
		}
		item := shared.NewPersistItem("ld.so.preload", filepath.Base(strings.TrimSpace(line)),
			strings.TrimSpace(line), path, "")
		item = shared.BumpPersistence(item, 70, "ld.so.preload 全局劫持，强 rootkit 指征")
		out = append(out, item)
	}
	return out
}

func collectCron() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "cron")
	var out []model.PersistenceItem

	// 含 user 字段的系统 cron
	for _, path := range append([]string{"/etc/crontab"}, persistenceFiles(src, "/etc/cron.d")...) {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			out = append(out, shared.NewPersistItem("cron", filepath.Base(path), strings.TrimSpace(line), path, "system"))
		}
	}

	// 每用户 crontab（文件名即用户名）
	for _, base := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		for _, e := range persistenceEntries(src, base) {
			if e.IsDir() {
				continue
			}
			path := filepath.Join(base, e.Name())
			for _, line := range persistenceLines(src, path) {
				if isCommentOrBlank(line) {
					continue
				}
				out = append(out, shared.NewPersistItem("cron", e.Name(), strings.TrimSpace(line), path, e.Name()))
			}
		}
	}

	// 周期目录里的脚本
	for _, dir := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		for _, f := range persistenceFiles(src, dir) {
			out = append(out, shared.NewPersistItem("cron", filepath.Base(f), f, dir, "system"))
		}
	}
	return out
}

func collectRcLocal() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "rc.local")
	var out []model.PersistenceItem
	for _, path := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			t := strings.TrimSpace(line)
			if t == "exit 0" {
				continue
			}
			out = append(out, shared.NewPersistItem("rc.local", filepath.Base(path), t, path, "system"))
		}
	}
	return out
}

func collectProfiles() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "profile 脚本")
	files := []string{"/etc/profile", "/etc/bash.bashrc"}
	files = append(files, persistenceFiles(src, "/etc/profile.d")...)
	homes := []string{"/root"}
	for _, entry := range persistenceEntries(src, "/home") {
		if entry.IsDir() {
			homes = append(homes, filepath.Join("/home", entry.Name()))
		}
	}
	for _, home := range homes {
		for _, name := range []string{".bashrc", ".bash_profile", ".profile", ".zshrc"} {
			files = append(files, filepath.Join(home, name))
		}
	}

	var out []model.PersistenceItem
	for _, path := range files {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			low := strings.ToLower(line)
			_, susCmd := shared.MatchAny(low, shared.SuspiciousCmd)
			_, susMiner := shared.MatchAny(low, shared.MinerNames)
			if !susCmd && !susMiner {
				continue // profile 脚本只上报可疑行，避免噪声
			}
			out = append(out, shared.NewPersistItem("profile 脚本", filepath.Base(path), strings.TrimSpace(line), path, ""))
		}
	}
	return out
}

// globFiles 已移到 util.go 供双平台共用（实现是纯 os.ReadDir，与平台无关）。

// knownSuid 常见合法 SUID/SGID 系统程序（位于标准 bin/sbin 时降噪跳过）。
var knownSuid = map[string]bool{
	"passwd": true, "sudo": true, "su": true, "sudoedit": true, "chsh": true,
	"chfn": true, "newgrp": true, "gpasswd": true, "mount": true, "umount": true,
	"ping": true, "ping6": true, "pkexec": true, "fusermount": true, "fusermount3": true,
	"crontab": true, "at": true, "ssh-agent": true, "expiry": true, "chage": true,
	"unix_chkpwd": true, "pam_extrausers_chkpwd": true, "pam_timestamp_check": true,
	"dbus-daemon-launch-helper": true, "ssh-keysign": true, "utempter": true,
	"bsd-write": true, "dotlockfile": true,
	"polkit-agent-helper-1": true, "write": true, "wall": true, "Xorg": true,
	"mount.nfs": true, "ntfs-3g": true, "vmware-user-suid-wrapper": true,
}

// suidShellLike SUID/SGID 设在这些解释器/工具上 = 等价提权后门（GTFOBins 风格）。
var suidShellLike = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "csh": true,
	"tcsh": true, "ash": true, "python": true, "python2": true, "python3": true,
	"perl": true, "ruby": true, "php": true, "lua": true, "tclsh": true, "expect": true,
	"nc": true, "ncat": true, "netcat": true, "awk": true, "gawk": true, "find": true,
	"vim": true, "vi": true, "nmap": true, "env": true, "nohup": true, "node": true,
}

// collectSuid 扫描常见目录，上报「白名单外 / 可写目录 / shell 解释器 / 全局可写」的 SUID/SGID 文件。
func collectSuid() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "SUID/SGID")
	dirs := []string{
		"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/tmp", "/var/tmp", "/dev/shm", "/opt", "/root", "/home",
	}
	var out []model.PersistenceItem
	seen := map[string]bool{}
	for _, d := range dirs {
		filepath.Walk(d, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if !os.IsNotExist(err) {
					forensics.CollectionFileError(src, path, err)
				}
				return nil
			}
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			mode := info.Mode()
			if mode&os.ModeSetuid == 0 && mode&os.ModeSetgid == 0 {
				return nil
			}
			if seen[path] {
				return nil
			}
			seen[path] = true

			base := filepath.Base(path)
			std := strings.HasPrefix(path, "/usr/bin/") || strings.HasPrefix(path, "/usr/sbin/") ||
				strings.HasPrefix(path, "/bin/") || strings.HasPrefix(path, "/sbin/")
			if std && knownSuid[base] {
				return nil // 标准目录里的已知合法 SUID，降噪跳过
			}

			bit := "SGID"
			if mode&os.ModeSetuid != 0 {
				bit = "SUID"
			}
			item := shared.NewPersistItem("SUID/SGID", base, path, filepath.Dir(path), shared.LinuxFileOwner(info))
			item = shared.BumpPersistence(item, 45, "非常规 "+bit+" 提权文件")
			if shared.InTempDir(path) || strings.HasPrefix(path, "/home/") ||
				strings.HasPrefix(path, "/root/") || strings.HasPrefix(path, "/dev/shm") {
				item = shared.BumpPersistence(item, 35, bit+" 文件位于临时/用户可写目录（高危后门特征）")
			}
			if suidShellLike[strings.ToLower(base)] {
				item = shared.BumpPersistence(item, 40, "可执行为 shell/解释器，"+bit+" 等价直接提权后门")
			}
			lb := strings.ToLower(base)
			if strings.Contains(lb, "shell") || strings.Contains(lb, "backdoor") || strings.Contains(lb, "door") || strings.Contains(lb, "rootkit") {
				item = shared.BumpPersistence(item, 30, "文件名含可疑关键字")
			}
			if mode&0o002 != 0 {
				item = shared.BumpPersistence(item, 20, "全局可写")
			}
			out = append(out, item)
			return nil
		})
	}
	return out
}
