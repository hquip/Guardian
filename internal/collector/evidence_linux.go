//go:build linux

package collector

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/internal/buildinfo"
)

// evidenceTargets 证据采集的关键文件（日志、账号、SSH、持久化配置、shell 历史）。
func evidenceTargets() []string {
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
		t = append(t, globFiles(d)...)
	}
	for _, home := range homeDirs() {
		t = append(t, filepath.Join(home, ".bash_history"), filepath.Join(home, ".zsh_history"),
			filepath.Join(home, ".ssh", "authorized_keys"), filepath.Join(home, ".ssh", "known_hosts"))
	}
	return t
}

// CollectEvidence 把关键取证文件打包为 tar.gz 并生成 SHA256 清单(MANIFEST.txt)，
// 形成可归档、可法证、防篡改的证据包（取证工具区别于纯扫描器的核心能力）。
func CollectEvidence(outPath string) (string, error) {
	if outPath == "" {
		outPath = "guardian-evidence-" + time.Now().Format("20060102-150405") + ".tar.gz"
	}
	f, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	host := CollectHost()
	var manifest strings.Builder
	// 采集工具版本写进清单：证据包会脱离本机流转（归档、送检、交付甲方），落地之后
	// 「这份包是什么工具、哪个版本、按什么范围采的」只能靠清单自证。
	manifest.WriteString("Guardian 证据包\n采集工具: Guardian " + buildinfo.Short() + "\n")
	manifest.WriteString("采集时间: " + time.Now().Format(time.RFC3339) + "\n")
	manifest.WriteString(fmt.Sprintf("主机: %s  系统: %s %s (%s)\n\n", host.Hostname, host.Platform, host.PlatformVer, host.KernelArch))
	manifest.WriteString("SHA256（每个文件的完整性哈希）  路径\n")

	seen := map[string]bool{}
	count := 0
	for _, p := range evidenceTargets() {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		if err := tw.WriteHeader(&tar.Header{Name: "evidence" + p, Mode: 0o600, Size: int64(len(data)), ModTime: fi.ModTime()}); err != nil {
			continue
		}
		if _, err := tw.Write(data); err != nil {
			continue
		}
		manifest.WriteString(hex.EncodeToString(sum[:]) + "  " + p + "\n")
		count++
	}

	mb := []byte(manifest.String())
	if err := tw.WriteHeader(&tar.Header{Name: "evidence/MANIFEST.txt", Mode: 0o600, Size: int64(len(mb)), ModTime: time.Now()}); err == nil {
		_, _ = tw.Write(mb)
	}
	return fmt.Sprintf("%s（已固定 %d 个证据文件 + MANIFEST.txt）", outPath, count), nil
}
