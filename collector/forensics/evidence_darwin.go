//go:build darwin

package forensics

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"guardian/buildinfo"
	"guardian/model"
)

const darwinEvidenceMaxFile = 50 << 20

// CollectEvidence 在 macOS 上打包关键取证证据（LaunchAgents/Daemons、系统配置、日志、SSH 与 Shell 历史）
// 为 .tar.gz 归档，附带 host.json 与全量 SHA-256 MANIFEST.txt。
func CollectEvidence(outPath string, collectHost func() model.HostInfo, _ func(model.SourceScope) MiddlewareEvidence) (string, error) {
	if outPath == "" || strings.EqualFold(outPath, "auto") {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "macos"
		}
		outPath = fmt.Sprintf("guardian-evidence-%s-%s.tar.gz", hn, time.Now().Format("20060102-150405"))
	}
	if !strings.HasSuffix(strings.ToLower(outPath), ".tar.gz") && !strings.HasSuffix(strings.ToLower(outPath), ".tgz") {
		outPath += ".tar.gz"
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	var manifest strings.Builder
	fmt.Fprintf(&manifest, "# Guardian macOS Evidence Manifest\n# Tool: %s\n# CollectedAt: %s\n\n",
		buildinfo.Short(), time.Now().UTC().Format(time.RFC3339))

	writeBytes := func(arcName string, data []byte) error {
		hdr := &tar.Header{
			Name:    arcName,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: time.Now(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&manifest, "%s  %s (%d bytes)\n", hex.EncodeToString(sum[:]), arcName, len(data))
		return nil
	}

	if collectHost != nil {
		if b, err := json.MarshalIndent(collectHost(), "", "  "); err == nil {
			_ = writeBytes("host.json", b)
		}
	}

	for _, path := range darwinEvidenceTargets() {
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if fi.Size() > darwinEvidenceMaxFile {
			fmt.Fprintf(&manifest, "# SKIPPED (too large %d bytes): %s\n", fi.Size(), path)
			continue
		}
		in, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(&manifest, "# SKIPPED (open error: %v): %s\n", err, path)
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(in, darwinEvidenceMaxFile+1))
		in.Close()
		if rerr != nil {
			fmt.Fprintf(&manifest, "# SKIPPED (read error: %v): %s\n", rerr, path)
			continue
		}
		arcName := "files/" + strings.TrimPrefix(filepath.ToSlash(filepath.Clean(path)), "/")
		if err := writeBytes(arcName, data); err != nil {
			tw.Close()
			gz.Close()
			f.Close()
			return "", err
		}
	}

	if err := writeBytes("MANIFEST.txt", []byte(manifest.String())); err != nil {
		tw.Close()
		gz.Close()
		f.Close()
		return "", err
	}
	if err := tw.Close(); err != nil {
		gz.Close()
		f.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return outPath, nil
	}
	return abs, nil
}

func darwinEvidenceTargets() []string {
	targets := []string{
		"/etc/hosts", "/etc/resolv.conf", "/etc/sudoers", "/etc/ssh/sshd_config",
		"/etc/pf.conf", "/etc/crontab", "/var/log/system.log", "/var/log/install.log",
		"/Library/Preferences/com.apple.alf.plist",
	}
	plistDirs := []string{
		"/Library/LaunchDaemons",
		"/Library/LaunchAgents",
		"/etc/sudoers.d",
		"/etc/ssh/sshd_config.d",
	}
	for _, dir := range plistDirs {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					targets = append(targets, filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	if users, err := os.ReadDir("/Users"); err == nil {
		for _, u := range users {
			if !u.IsDir() || strings.HasPrefix(u.Name(), ".") || u.Name() == "Shared" {
				continue
			}
			home := filepath.Join("/Users", u.Name())
			targets = append(targets,
				filepath.Join(home, ".zsh_history"),
				filepath.Join(home, ".bash_history"),
				filepath.Join(home, ".ssh", "authorized_keys"),
				filepath.Join(home, ".ssh", "known_hosts"),
			)
			uaDir := filepath.Join(home, "Library", "LaunchAgents")
			if entries, err := os.ReadDir(uaDir); err == nil {
				for _, e := range entries {
					if !e.IsDir() {
						targets = append(targets, filepath.Join(uaDir, e.Name()))
					}
				}
			}
		}
	}
	return targets
}
