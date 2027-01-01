package email

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"guardian/collector/shared"
)

const (
	maxZipEntries   = 64
	maxZipEntrySize = 8 << 20
)

var (
	highRiskExts = map[string]bool{
		".exe": true, ".dll": true, ".scr": true, ".pif": true, ".com": true,
		".hta": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
		".wsf": true, ".wsh": true, ".ps1": true, ".bat": true, ".cmd": true,
		".lnk": true, ".msi": true, ".msp": true, ".chm": true, ".cpl": true,
		".iso": true, ".img": true, ".vhd": true, ".vhdx": true, ".one": true,
		".iqy": true, ".slk": true, ".xll": true, ".mobileconfig": true,
	}

	benignDocExts = map[string]bool{
		".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
		".ppt": true, ".pptx": true, ".txt": true, ".jpg": true, ".jpeg": true,
		".png": true, ".gif": true, ".csv": true, ".rtf": true,
	}

	ooxmlExts = map[string]bool{
		".docx": true, ".docm": true, ".dotm": true, ".dotx": true,
		".xlsx": true, ".xlsm": true, ".xltm": true, ".xlam": true,
		".pptx": true, ".pptm": true, ".ppsm": true, ".potm": true,
	}

	legacyOfficeExts = map[string]bool{
		".doc": true, ".dot": true, ".xls": true, ".xlt": true, ".xla": true, ".ppt": true,
	}
)

// AnalyzeAttachment performs deep static forensic inspection of an email attachment or standalone file.
func AnalyzeAttachment(name, contentType string, data []byte, depth int, nestedIn string) AttachmentFinding {
	att := AttachmentFinding{
		Name:        name,
		ContentType: contentType,
		Size:        len(data),
		SHA256:      sha256Hex(data),
		NestedIn:    nestedIn,
	}
	var acc shared.RiskAccumulator

	// 1. Right-to-Left Override / BiDi spoofing in filename.
	if hasBiDiOverride(name) {
		acc.Add(70, "附件文件名包含 Unicode 双向覆盖字符(RLO/BiDi)，疑似后缀伪装: "+name)
	}

	ext := strings.ToLower(filepath.Ext(name))
	prevExt := secondLastExt(name)

	// 2. Double extension spoofing (e.g., invoice.pdf.exe / report.docx.lnk).
	if benignDocExts[prevExt] && highRiskExts[ext] {
		acc.Add(70, "附件使用双后缀伪装("+prevExt+ext+"): "+name)
	} else if highRiskExts[ext] && ext != ".lnk" && ext != ".hta" {
		// .lnk and .hta get dedicated deeper scoring below; other executables/scripts score directly.
		acc.Add(60, "高危可执行/脚本/镜像类型附件("+ext+"): "+name)
	}

	// 3. Magic-byte vs declared extension mismatch.
	checkMagicMismatch(name, ext, data, &acc)

	// 4. Format-specific deep analysis.
	switch {
	case ext == ".lnk" || (len(data) >= len(lnkMagic) && bytes.Equal(data[:len(lnkMagic)], lnkMagic)):
		att.ExtractedURLs = append(att.ExtractedURLs, AnalyzeLNK(name, data, &acc)...)

	case ext == ".hta":
		if reHTADanger.Match(data) {
			acc.Add(75, "高危 HTA 附件包含脚本/命令执行代码: "+name)
		} else {
			acc.Add(60, "高危 HTML 应用程序(.hta)附件: "+name)
		}

	case ext == ".html" || ext == ".htm" || strings.Contains(strings.ToLower(contentType), "text/html"):
		text := string(data[:min(len(data), maxBodyBytes)])
		if detectHTMLSmuggling(text) {
			acc.Add(65, "HTML 附件检出 HTML Smuggling（JS 解码 Blob/自动下载载荷）: "+name)
		} else if reFormAction.MatchString(text) && rePassInput.MatchString(text) {
			acc.Add(55, "HTML 附件包含钓鱼密码表单: "+name)
		}

	case ext == ".svg" || strings.Contains(strings.ToLower(contentType), "image/svg"):
		text := string(data[:min(len(data), maxBodyBytes)])
		if reSVGScript.MatchString(text) {
			acc.Add(65, "SVG 附件包含内嵌脚本/事件处理器(疑似 SVG 钓鱼/载荷投递): "+name)
		}

	case ooxmlExts[ext]:
		u, trunc := AnalyzeOOXML(name, data, depth, &acc)
		att.ExtractedURLs = append(att.ExtractedURLs, u...)
		att.Truncated = att.Truncated || trunc

	case legacyOfficeExts[ext]:
		if IsOLE2(data) {
			u, trunc := AnalyzeLegacyOLE2Doc(name, data, &acc)
			att.ExtractedURLs = append(att.ExtractedURLs, u...)
			att.Truncated = att.Truncated || trunc
		} else if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{\\rtf")) {
			// Attacker renamed an RTF exploit as .doc!
			acc.Add(30, name+" 扩展名为 "+ext+" 但实际内容为 RTF 文档（常见漏洞利用伪装手法）")
			att.ExtractedURLs = append(att.ExtractedURLs, AnalyzeRTF(name, data, &acc)...)
		} else if isZipMagic(data) {
			u, trunc := AnalyzeOOXML(name, data, depth, &acc)
			att.ExtractedURLs = append(att.ExtractedURLs, u...)
			att.Truncated = att.Truncated || trunc
		}

	case ext == ".rtf" || bytes.HasPrefix(bytes.TrimSpace(data), []byte("{\\rtf")):
		att.ExtractedURLs = append(att.ExtractedURLs, AnalyzeRTF(name, data, &acc)...)

	case ext == ".pdf" || bytes.HasPrefix(data, []byte("%PDF-")):
		att.ExtractedURLs = append(att.ExtractedURLs, AnalyzePDF(name, data, &acc)...)

	case ext == ".zip" || (isZipMagic(data) && !ooxmlExts[ext]):
		if depth < maxMIMEDepth {
			u, trunc := analyzeZipAttachment(name, data, depth, nestedIn, &acc)
			att.ExtractedURLs = append(att.ExtractedURLs, u...)
			att.Truncated = att.Truncated || trunc
		} else {
			att.Truncated = true
		}
	}

	att.RiskLevel, att.RiskScore, att.RiskReasons = acc.Result()
	return att
}

func analyzeZipAttachment(name string, data []byte, depth int, nestedIn string, acc *shared.RiskAccumulator) (urls []string, truncated bool) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false
	}
	var encryptedFiles []string
	var checked int
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if checked >= maxZipEntries {
			truncated = true
			break
		}
		checked++
		innerName := filepath.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if (f.Flags & 0x1) != 0 {
			encryptedFiles = append(encryptedFiles, innerName)
			innerExt := strings.ToLower(filepath.Ext(innerName))
			if highRiskExts[innerExt] || (benignDocExts[secondLastExt(innerName)] && highRiskExts[innerExt]) {
				acc.Add(65, "加密压缩包 "+name+" 内含高危文件("+innerName+")")
			}
			continue
		}
		b, trunc, err := readZipLimited(f, maxZipEntrySize)
		if trunc {
			truncated = true
		}
		if err != nil {
			continue
		}
		sub := AnalyzeAttachment(innerName, "", b, depth+1, joinNest(nestedIn, name))
		if sub.Truncated {
			truncated = true
		}
		for _, u := range sub.ExtractedURLs {
			urls = appendUnique(urls, u)
		}
		if sub.RiskScore > 0 {
			acc.Merge(sub.RiskScore, prefixReasons("压缩包("+name+")内文件 "+innerName, sub.RiskReasons))
		}
	}
	if len(encryptedFiles) > 0 {
		acc.Add(35, "附件 "+name+" 为密码保护加密压缩包（常用于绕过邮件网关查杀，含 "+strings.Join(encryptedFiles[:min(len(encryptedFiles), 3)], ", ")+"）")
	}
	return urls, truncated
}

func checkMagicMismatch(name, ext string, data []byte, acc *shared.RiskAccumulator) {
	if len(data) < 4 || ext == "" {
		return
	}
	if benignDocExts[ext] {
		switch {
		case data[0] == 'M' && data[1] == 'Z':
			acc.Add(75, "附件 "+name+" 扩展名为 "+ext+" 但文件头为 PE 可执行程序(MZ)，存在明显伪装")
		case bytes.HasPrefix(data, []byte{0x7F, 'E', 'L', 'F'}):
			acc.Add(75, "附件 "+name+" 扩展名为 "+ext+" 但文件头为 Linux ELF 可执行程序")
		case len(data) >= len(lnkMagic) && bytes.Equal(data[:len(lnkMagic)], lnkMagic):
			acc.Add(70, "附件 "+name+" 扩展名为 "+ext+" 但实际为 Windows 快捷方式(.lnk)")
		}
	}
}

func hasBiDiOverride(s string) bool {
	for _, r := range s {
		if r == '\u202E' || r == '\u202D' || (r >= '\u2066' && r <= '\u2069') {
			return true
		}
	}
	return false
}

func secondLastExt(name string) string {
	ext := filepath.Ext(name)
	if ext == "" {
		return ""
	}
	base := strings.TrimSuffix(name, ext)
	return strings.ToLower(filepath.Ext(base))
}

func isZipMagic(data []byte) bool {
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && (data[2] == 0x03 || data[2] == 0x05) && (data[3] == 0x04 || data[3] == 0x06)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
