package shared

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"

	"guardian/model"
)

const (
	WinAuthRootSource = `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates`
	WinOrgRootEnv     = "GUARDIAN_TRUSTED_ROOTS"
	winOrgRootLimit   = 2 << 20
)

type WinRootThumbprints map[string]bool

// Windows Server 2022 ships these roots outside AuthRoot. These fingerprints
// identify stock entries, not certificates to install or use for validation.
// References: https://www.microsoft.com/pkiops/docs/repository.htm and https://isc.sans.edu/diary/23030
var WinBuiltinMicrosoftRoots = WinRootThumbprints{
	"CDD4EEAE6000AC7F40C3802C171E30148030C072": true, // Microsoft Root Certificate Authority
	"A43489159A520F0D93D032CCAF37E7FE20A8B419": true, // Microsoft Root Authority
	"7F88CD7223F3C813818C994614A89C99FA3B5247": true, // Microsoft Authenticode Root Authority
	"245C97DF7514E7CF2DF8BE72AE957B9E04741E85": true, // Microsoft Time Stamping Service Root
	"18F7C1FCC3090203FD5BAA2F861A754976C8DD25": true, // VeriSign Time Stamping Service Root
	"BE36A4562FB2EE05DBB3D32323ADF445084ED656": true, // Thawte Timestamping CA
	"8F43288AD272F3103B6FB1428485EA3014C0BCFE": true, // Microsoft Root Certificate Authority 2011
	"3B1EFD3A66EA28B16697394703A72CA340A05BD5": true, // Microsoft Root Certificate Authority 2010
	"31F9FC8BA3805986B721EA7295C65B3A44534274": true, // Microsoft ECC TS Root Certificate Authority 2018
	"06F1AA330B927B753A40E68CDF22E34BCBEF3352": true, // Microsoft ECC Product Root Certificate Authority 2018
	"0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8": true, // Microsoft Time Stamp Root Certificate Authority 2014
	"92B46C76E13054E104F230517E6E504D43AB10B5": true, // Symantec Enterprise Mobile Root for Microsoft
}

func NormalizeWinRootThumbprint(raw string, digits int) string {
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

func LoadWinOrgRoots(path string, src model.SourceScope, localPath func(string) bool) WinRootThumbprints {
	if path == "" {
		return nil
	}
	source := WinOrgRootEnv + ": " + path
	if !filepath.IsAbs(path) || !localPath(path) {
		src.NoPermission(source, "组织证书基线必须为本地绝对文件路径")
		return nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		RecordIntegrityError(src, source, err)
		return nil
	}
	if !localPath(resolved) {
		src.NoPermission(source, "不读取网络路径上的组织证书基线")
		return nil
	}
	info, err := os.Stat(resolved)
	if err != nil {
		RecordIntegrityError(src, source, err)
		return nil
	}
	if !info.Mode().IsRegular() {
		src.NoPermission(source, "组织证书基线不是常规文件")
		return nil
	}
	f, err := os.Open(resolved)
	if err != nil {
		RecordIntegrityError(src, source, err)
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, winOrgRootLimit+1))
	if err != nil {
		RecordIntegrityError(src, source, err)
		return nil
	}
	if len(data) > winOrgRootLimit {
		src.HitLimit(source, 0, "组织证书基线超过读取上限")
		return nil
	}
	roots, valid := parseWinOrgRoots(data)
	if !valid {
		src.Record(source, model.SourceNoPermission, len(roots), "组织证书基线包含无法解析的条目")
	} else {
		src.Read(source, len(roots), "")
	}
	return roots
}

func parseWinOrgRoots(data []byte) (WinRootThumbprints, bool) {
	roots := make(WinRootThumbprints)
	if cert, err := x509.ParseCertificate(data); err == nil {
		roots[fmt.Sprintf("%X", sha256.Sum256(cert.Raw))] = true
		return roots, true
	}
	text, ok := decodeWinRootBaselineText(data)
	if !ok {
		return roots, false
	}
	var content strings.Builder
	const marker = "-----BEGIN CERTIFICATE-----"
	expected := 0
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") {
			continue
		}
		if line == marker {
			expected++
		}
		content.WriteString(line)
		content.WriteByte('\n')
	}
	if expected != 0 {
		parsed := 0
		for block, rest := pem.Decode([]byte(content.String())); block != nil; block, rest = pem.Decode(rest) {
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
	for raw := range strings.SplitSeq(content.String(), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToLower(line), "sha256:"):
			line = line[len("sha256:"):]
			if thumb := NormalizeWinRootThumbprint(line, 64); thumb != "" {
				roots[thumb] = true
				continue
			}
		case strings.HasPrefix(strings.ToLower(line), "sha1:"):
			line = line[len("sha1:"):]
			if thumb := NormalizeWinRootThumbprint(line, 40); thumb != "" {
				roots[thumb] = true
				continue
			}
		default:
			if thumb := NormalizeWinRootThumbprint(line, 64); thumb != "" {
				roots[thumb] = true
				continue
			}
			if thumb := NormalizeWinRootThumbprint(line, 40); thumb != "" {
				roots[thumb] = true
				continue
			}
		}
		valid = false
	}
	return roots, valid
}

func decodeWinRootBaselineText(data []byte) (string, bool) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(data), "\uFEFF"), true
	}
	data = data[2:]
	if len(data)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[i*2:])
	}
	return string(utf16.Decode(units)), true
}

func InterceptionRoot(subject, issuer string) string {
	for _, name := range []string{"superfish", "edellroot", "dsdtestprovider", "do_not_trust_fiddlerroot",
		"portswigger", "burp suite", "charles proxy", "mitmproxy", "proxyman", "privdog"} {
		if strings.Contains(strings.ToLower(subject), name) || strings.Contains(strings.ToLower(issuer), name) {
			return name
		}
	}
	return ""
}
