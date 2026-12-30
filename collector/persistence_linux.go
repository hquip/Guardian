package collector

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CollectPersistence 采集 Linux 自启/持久化项：
// ld.so.preload、cron、systemd 单元、rc.local、profile 脚本、SUID/SGID 提权文件。
func CollectPersistence() []PersistenceItem {
	var items []PersistenceItem
	items = append(items, collectLdPreload()...)
	items = append(items, collectCron()...)
	items = append(items, collectSystemd()...)
	items = append(items, collectSysV()...)
	items = append(items, collectRcLocal()...)
	items = append(items, collectProfiles()...)
	items = append(items, collectSuid()...)
	if items == nil {
		items = []PersistenceItem{}
	}
	return sortPersistence(items)
}

func readLines(path string) []string {
	lines, _ := scanTextLines(path)
	return lines
}

func scanTextLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}

func persistenceLines(src SourceScope, path string) []string {
	lines, err := scanTextLines(path)
	if err != nil && !os.IsNotExist(err) {
		collectionFileError(src, path, err)
	}
	return lines
}

func persistenceEntries(src SourceScope, dir string) []os.DirEntry {
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		collectionFileError(src, dir, err)
	}
	return entries
}

func persistenceFiles(src SourceScope, dir string) []string {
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

func collectLdPreload() []PersistenceItem {
	src := SourceFor(DimPersistence, "ld.so.preload")
	const path = "/etc/ld.so.preload"
	var out []PersistenceItem
	for _, line := range persistenceLines(src, path) {
		if isCommentOrBlank(line) {
			continue
		}
		item := newPersistItem("ld.so.preload", filepath.Base(strings.TrimSpace(line)),
			strings.TrimSpace(line), path, "")
		item = bump(item, 70, "ld.so.preload 全局劫持，强 rootkit 指征")
		out = append(out, item)
	}
	return out
}

func collectCron() []PersistenceItem {
	src := SourceFor(DimPersistence, "cron")
	var out []PersistenceItem

	// 含 user 字段的系统 cron
	for _, path := range append([]string{"/etc/crontab"}, persistenceFiles(src, "/etc/cron.d")...) {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			out = append(out, newPersistItem("cron", filepath.Base(path), strings.TrimSpace(line), path, "system"))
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
				out = append(out, newPersistItem("cron", e.Name(), strings.TrimSpace(line), path, e.Name()))
			}
		}
	}

	// 周期目录里的脚本
	for _, dir := range []string{"/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"} {
		for _, f := range persistenceFiles(src, dir) {
			out = append(out, newPersistItem("cron", filepath.Base(f), f, dir, "system"))
		}
	}
	return out
}

func collectRcLocal() []PersistenceItem {
	src := SourceFor(DimPersistence, "rc.local")
	var out []PersistenceItem
	for _, path := range []string{"/etc/rc.local", "/etc/rc.d/rc.local"} {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			t := strings.TrimSpace(line)
			if t == "exit 0" {
				continue
			}
			out = append(out, newPersistItem("rc.local", filepath.Base(path), t, path, "system"))
		}
	}
	return out
}

func collectProfiles() []PersistenceItem {
	src := SourceFor(DimPersistence, "profile 脚本")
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

	var out []PersistenceItem
	for _, path := range files {
		for _, line := range persistenceLines(src, path) {
			if isCommentOrBlank(line) {
				continue
			}
			low := strings.ToLower(line)
			_, susCmd := matchAny(low, suspiciousCmd)
			_, susMiner := matchAny(low, minerNames)
			if !susCmd && !susMiner {
				continue // profile 脚本只上报可疑行，避免噪声
			}
			out = append(out, newPersistItem("profile 脚本", filepath.Base(path), strings.TrimSpace(line), path, ""))
		}
	}
	return out
}

// globFiles 已移到 util.go 供双平台共用（实现是纯 os.ReadDir，与平台无关）。

func homeDirs() []string {
	dirs := []string{"/root"}
	entries, err := os.ReadDir("/home")
	if err == nil {
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join("/home", e.Name()))
			}
		}
	}
	return dirs
}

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
func collectSuid() []PersistenceItem {
	src := SourceFor(DimPersistence, "SUID/SGID")
	dirs := []string{
		"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin",
		"/tmp", "/var/tmp", "/dev/shm", "/opt", "/root", "/home",
	}
	var out []PersistenceItem
	seen := map[string]bool{}
	for _, d := range dirs {
		filepath.Walk(d, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if !os.IsNotExist(err) {
					collectionFileError(src, path, err)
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
			item := newPersistItem("SUID/SGID", base, path, filepath.Dir(path), suidOwner(info))
			item = bump(item, 45, "非常规 "+bit+" 提权文件")
			if inTempDir(path) || strings.HasPrefix(path, "/home/") ||
				strings.HasPrefix(path, "/root/") || strings.HasPrefix(path, "/dev/shm") {
				item = bump(item, 35, bit+" 文件位于临时/用户可写目录（高危后门特征）")
			}
			if suidShellLike[strings.ToLower(base)] {
				item = bump(item, 40, "可执行为 shell/解释器，"+bit+" 等价直接提权后门")
			}
			lb := strings.ToLower(base)
			if strings.Contains(lb, "shell") || strings.Contains(lb, "backdoor") || strings.Contains(lb, "door") || strings.Contains(lb, "rootkit") {
				item = bump(item, 30, "文件名含可疑关键字")
			}
			if mode&0o002 != 0 {
				item = bump(item, 20, "全局可写")
			}
			out = append(out, item)
			return nil
		})
	}
	return out
}

func suidOwner(info os.FileInfo) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid == 0 {
			return "root"
		}
		return "uid=" + strconv.FormatUint(uint64(st.Uid), 10)
	}
	return ""
}
