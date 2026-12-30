package collector

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

const (
	winAuthRootSource = `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates`
	winOrgRootEnv     = "GUARDIAN_TRUSTED_ROOTS"
	winOrgRootLimit   = 2 << 20
)

type winRootThumbprints map[string]bool

func normalizeWinRootThumbprint(raw string, digits int) string {
	normalized := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == ':' || r == '-' || r == '\u200e' || r == '\u200f' {
			return -1
		}
		return r
	}, raw)
	if len(normalized) != digits {
		return ""
	}
	if _, err := hex.DecodeString(normalized); err != nil {
		return ""
	}
	return strings.ToUpper(normalized)
}

func loadWinOrgRoots(path string, src SourceScope, localPath func(string) bool) winRootThumbprints {
	if path == "" {
		return nil
	}
	source := winOrgRootEnv + ": " + path
	if !filepath.IsAbs(path) || !localPath(path) {
		src.NoPermission(source, "组织证书基线必须为本地绝对文件路径")
		return nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		recordIntegrityError(src, source, err)
		return nil
	}
	if !localPath(resolved) {
		src.NoPermission(source, "不读取网络路径上的组织证书基线")
		return nil
	}
	info, err := os.Stat(resolved)
	if err != nil {
		recordIntegrityError(src, source, err)
		return nil
	}
	if !info.Mode().IsRegular() {
		src.NoPermission(source, "组织证书基线不是常规文件")
		return nil
	}
	f, err := os.Open(resolved)
	if err != nil {
		recordIntegrityError(src, source, err)
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, winOrgRootLimit+1))
	if err != nil {
		recordIntegrityError(src, source, err)
		return nil
	}
	if len(data) > winOrgRootLimit {
		src.HitLimit(source, 0, "组织证书基线超过读取上限")
		return nil
	}
	roots, valid := parseWinOrgRoots(data)
	if !valid {
		src.Record(source, SourceNoPermission, len(roots), "组织证书基线包含无法解析的条目")
	} else {
		src.Read(source, len(roots), "")
	}
	return roots
}

func parseWinOrgRoots(data []byte) (winRootThumbprints, bool) {
	roots := make(winRootThumbprints)
	if cert, err := x509.ParseCertificate(data); err == nil {
		roots[fmt.Sprintf("%X", sha256.Sum256(cert.Raw))] = true
		return roots, true
	}
	marker := []byte("-----BEGIN CERTIFICATE-----")
	if expected := bytes.Count(data, marker); expected != 0 {
		parsed := 0
		for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
			if block.Type == "CERTIFICATE" {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					roots[fmt.Sprintf("%X", sha256.Sum256(cert.Raw))] = true
					parsed++
				}
			}
		}
		return roots, parsed == expected
	}
	valid := true
	for raw := range strings.SplitSeq(strings.TrimPrefix(string(data), "\uFEFF"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToLower(line), "sha256:"):
			line = line[len("sha256:"):]
			if thumb := normalizeWinRootThumbprint(line, 64); thumb != "" {
				roots[thumb] = true
				continue
			}
		case strings.HasPrefix(strings.ToLower(line), "sha1:"):
			line = line[len("sha1:"):]
			if thumb := normalizeWinRootThumbprint(line, 40); thumb != "" {
				roots[thumb] = true
				continue
			}
		default:
			if thumb := normalizeWinRootThumbprint(line, 64); thumb != "" {
				roots[thumb] = true
				continue
			}
			if thumb := normalizeWinRootThumbprint(line, 40); thumb != "" {
				roots[thumb] = true
				continue
			}
		}
		valid = false
	}
	return roots, valid
}
