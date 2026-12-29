//go:build linux

package collector

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"guardian/internal/buildinfo"
)

const (
	evidenceMaxLogSize    = 50 << 20
	evidenceMaxPerLogKind = 12
)

type evidenceTarget struct {
	path     string
	maxBytes int64
}

func (t evidenceTarget) accepts(fi os.FileInfo) bool {
	return fi.Mode().IsRegular() && (t.maxBytes == 0 || fi.Size() <= t.maxBytes)
}

// evidenceTargets 证据采集的关键文件（日志、账号、SSH、持久化配置、shell 历史）。
func evidenceTargets() []evidenceTarget {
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
	return mergeEvidenceTargets(t, middlewareEvidenceTargets(discoverMiddleware(defaultMiddlewareConfigs(), SourceScope{})))
}

func mergeEvidenceTargets(baseline []string, middleware []evidenceTarget) []evidenceTarget {
	var out []evidenceTarget
	seen := make(map[string]bool)
	add := func(t evidenceTarget) {
		if t.path != "" && !seen[pathKey(t.path)] {
			seen[pathKey(t.path)] = true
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

func middlewareEvidenceTargets(d middlewareDiscovery) []evidenceTarget {
	var findingConfigs []string
	for _, item := range auditMiddleware(d) {
		findingConfigs = append(findingConfigs, item.Location)
	}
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
	configs := dedupPaths(findingConfigs, d.routingConfigs, keyConfigs, otherConfigs)
	var selectedConfigs []string
	for _, p := range configs {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			selectedConfigs = append(selectedConfigs, p)
			if len(selectedConfigs) == evidenceMaxPerLogKind {
				break
			}
		}
	}
	var logs []evidenceTarget
	for _, paths := range [][]string{d.accessLogs, d.errorLogs, d.tomcatLogs} {
		logs = append(logs, recentMiddlewareEvidenceLogs(paths)...)
	}
	return mergeEvidenceTargets(selectedConfigs, logs)
}

func recentMiddlewareEvidenceLogs(paths []string) []evidenceTarget {
	type entry struct {
		target evidenceTarget
		mod    time.Time
	}
	var eligible []entry
	for _, p := range dedupPaths(paths) {
		t := evidenceTarget{path: p, maxBytes: evidenceMaxLogSize}
		if fi, err := os.Stat(p); err == nil && t.accepts(fi) {
			eligible = append(eligible, entry{t, fi.ModTime()})
		}
	}
	sort.SliceStable(eligible, func(i, j int) bool { return eligible[i].mod.After(eligible[j].mod) })
	var out []evidenceTarget
	for _, e := range eligible[:min(len(eligible), evidenceMaxPerLogKind)] {
		out = append(out, e.target)
	}
	return out
}

func readEvidenceFile(src evidenceTarget, target os.FileInfo) ([]byte, os.FileInfo, error) {
	f, err := os.Open(src.path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !src.accepts(fi) || os.SameFile(fi, target) {
		return nil, nil, fmt.Errorf("跳过非常规、超限或输出文件")
	}
	var r io.Reader = f
	if src.maxBytes > 0 {
		r = io.LimitReader(f, src.maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err == nil && src.maxBytes > 0 && int64(len(data)) > src.maxBytes {
		err = fmt.Errorf("证据文件超过大小限制")
	}
	return data, fi, err
}

// CollectEvidence 把关键取证文件打包为 tar.gz 并生成 SHA256 清单(MANIFEST.txt)，
// 形成可归档、可法证、防篡改的证据包（取证工具区别于纯扫描器的核心能力）。
func CollectEvidence(outPath string) (string, error) {
	if outPath == "" {
		outPath = "guardian-evidence-" + time.Now().Format("20060102-150405") + ".tar.gz"
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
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

	host := CollectHost()
	var manifest strings.Builder
	// 采集工具版本写进清单：证据包会脱离本机流转（归档、送检、交付甲方），落地之后
	// 「这份包是什么工具、哪个版本、按什么范围采的」只能靠清单自证。
	manifest.WriteString("Guardian 证据包\n采集工具: Guardian " + buildinfo.Short() + "\n")
	manifest.WriteString("采集时间: " + time.Now().Format(time.RFC3339) + "\n")
	manifest.WriteString(fmt.Sprintf("主机: %s  系统: %s %s (%s)\n\n", host.Hostname, host.Platform, host.PlatformVer, host.KernelArch))
	manifest.WriteString("SHA256（每个文件的完整性哈希）  路径\n")

	count := 0
	for _, src := range evidenceTargets() {
		p := src.path
		fi, err := os.Stat(p)
		if err != nil || !src.accepts(fi) {
			continue
		}
		data, fi, err := readEvidenceFile(src, target)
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
