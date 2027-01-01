package email

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"html"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"guardian/collector/shared"
)

const (
	maxOOXMLEntries   = 256
	maxOOXMLEntrySize = 4 << 20
)

var (
	reRelTag         = regexp.MustCompile(`(?is)<Relationship\b[^>]*>`)
	reRelTarget      = regexp.MustCompile(`(?i)\bTarget\s*=\s*["']([^"']+)["']`)
	reRelType        = regexp.MustCompile(`(?i)\bType\s*=\s*["']([^"']+)["']`)
	reRelExternal    = regexp.MustCompile(`(?i)\bTargetMode\s*=\s*["']External["']`)
	reDDE            = regexp.MustCompile(`(?i)\bDDEAUTO\b|\bDDE\s+[^<]{0,40}(cmd|powershell|mshta|wscript|cscript)`)
	reXMLComment     = regexp.MustCompile(`(?s)<!--.*?-->`)
	reExcelDDELink   = regexp.MustCompile(`(?i)<(?:[a-z0-9_.\-]+:)?ddeLink\b`)
	reRTFObj         = regexp.MustCompile(`(?i)\\objdata\b|\\objautlink\b|\\objupdate\b|\\objocx\b`)
	reRTFExploit     = regexp.MustCompile(`(?i)(equation\.3|4571756174696f6e2e33|\\objclass\s+package)`)
	reRTFExtLink     = regexp.MustCompile(`(?i)(includepicture|link)\s+["']?(https?://|\\\\\\\\)`)
	rePDFJS          = regexp.MustCompile(`(?i)/(JavaScript|JS)\b`)
	rePDFLaunch      = regexp.MustCompile(`(?i)/Launch\b`)
	rePDFAction      = regexp.MustCompile(`(?i)/(OpenAction|AA)\b`)
	rePDFEmbed       = regexp.MustCompile(`(?i)/EmbeddedFile\b`)
	rePDFSubmit      = regexp.MustCompile(`(?i)/SubmitForm\b`)
	reHTADanger      = regexp.MustCompile(`(?i)(<hta:application|wscript\.shell|activexobject|shell\.application|powershell|cmd\.exe)`)
	reSVGScript      = regexp.MustCompile(`(?is)(<script\b|onload\s*=|onerror\s*=)`)
	reLNKSuspicious  = regexp.MustCompile(`(?i)(powershell(\.exe)?|cmd(\.exe)?|mshta(\.exe)?|wscript(\.exe)?|cscript(\.exe)?|rundll32(\.exe)?|regsvr32(\.exe)?|certutil(\.exe)?|bitsadmin(\.exe)?|curl(\.exe)?|-enc(odedcommand)?\b|https?://|\\\\[a-z0-9._\-]+\\)`)
	reASCIIPrintable = regexp.MustCompile(`[ -~]{5,}`)
)

var lnkMagic = []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}

// AnalyzeOOXML inspects an Office Open XML document (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm)
// for VBA macros, Excel 4.0 XLM macro sheets, remote template injection, Follina (ms-msdt),
// DDE/DDEAUTO, and embedded OLE objects.
func AnalyzeOOXML(name string, data []byte, depth int, acc *shared.RiskAccumulator) (urls []string, truncated bool) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, false
	}
	var checked int
	for _, f := range zr.File {
		if checked >= maxOOXMLEntries {
			truncated = true
			break
		}
		checked++
		low := strings.ToLower(strings.ReplaceAll(f.Name, "\\", "/"))

		switch {
		case strings.HasSuffix(low, "vbaproject.bin"):
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil {
				continue
			}
			if ole, err := OpenOLE2(b); err == nil {
				vba := AnalyzeVBAOLE2(ole)
				vba.HasMacros = true
				vba.Score(acc, name)
				urls = append(urls, vba.ExtractedURLs...)
			} else {
				acc.Add(40, name+" 包含 vbaProject.bin 宏工程（未能完整解析流）")
			}

		case strings.Contains(low, "/macrosheets/") && strings.HasSuffix(low, ".xml"):
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil {
				continue
			}
			vba := AnalyzeMacroText(string(b))
			vba.Score(acc, name+" (Excel 4.0 XLM)")
			urls = append(urls, vba.ExtractedURLs...)

		case strings.HasSuffix(low, ".rels"):
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil {
				continue
			}
			for _, tag := range reRelTag.FindAllString(string(b), 100) {
				if !reRelExternal.MatchString(tag) {
					continue
				}
				tm := reRelTarget.FindStringSubmatch(tag)
				if len(tm) != 2 {
					continue
				}
				target := html.UnescapeString(strings.TrimSpace(tm[1]))
				lowTarget := strings.ToLower(target)
				relType := ""
				if rtm := reRelType.FindStringSubmatch(tag); len(rtm) == 2 {
					relType = strings.ToLower(rtm[1])
				}

				switch {
				case strings.Contains(lowTarget, "ms-msdt:") || strings.Contains(lowTarget, "mhtml:"):
					acc.Add(75, name+" 外部关系利用 ms-msdt/mhtml 协议（疑似 Follina/CVE-2022-30190: "+target+"）")
				case strings.Contains(relType, "attachedtemplate") || strings.Contains(relType, "oleobject") || strings.Contains(relType, "frame"):
					acc.Add(65, name+" 存在远程模板注入/外部 OLE 关系("+target+")")
				case strings.HasPrefix(lowTarget, "file://") || strings.HasPrefix(lowTarget, "\\\\"):
					acc.Add(55, name+" 外部关系指向 UNC/SMB 路径（疑似 NTLM 凭据窃取: "+target+"）")
				case strings.Contains(relType, "externallink"):
					acc.Add(40, name+" 包含外部数据链接("+target+")")
				}
				if target != "" {
					urls = appendUnique(urls, target)
				}
			}

		case low == "word/document.xml" || strings.HasPrefix(low, "xl/worksheets/"):
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil {
				continue
			}
			if reDDE.Match(b) {
				acc.Add(65, name+" 检出 DDE/DDEAUTO 命令执行字段")
			}

		case strings.HasPrefix(low, "xl/externallinks/") && strings.HasSuffix(low, ".xml"):
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil {
				continue
			}
			cleaned := reXMLComment.ReplaceAll(b, nil)
			if reExcelDDELink.Match(cleaned) {
				acc.Add(65, name+" 检出 Excel DDE 外部命令执行链接("+filepath.Base(f.Name)+")")
			}

		case strings.Contains(low, "/embeddings/") && depth < maxMIMEDepth:
			b, trunc, err := readZipLimited(f, maxOOXMLEntrySize)
			if trunc {
				truncated = true
			}
			if err != nil || len(b) == 0 {
				continue
			}
			embName := filepath.Base(f.Name)
			sub := AnalyzeAttachment(embName, "", b, depth+1, name)
			if sub.Truncated {
				truncated = true
			}
			for _, u := range sub.ExtractedURLs {
				urls = appendUnique(urls, u)
			}
			if sub.RiskScore > 0 {
				acc.Merge(sub.RiskScore, prefixReasons("嵌入对象("+embName+")", sub.RiskReasons))
			}
		}
	}
	return urls, truncated
}

// AnalyzeLegacyOLE2Doc inspects legacy Office .doc/.xls/.ppt files.
func AnalyzeLegacyOLE2Doc(name string, data []byte, acc *shared.RiskAccumulator) (urls []string, truncated bool) {
	ole, err := OpenOLE2(data)
	if err != nil {
		return nil, false
	}
	vba := AnalyzeVBAOLE2(ole)
	if vba.HasMacros {
		vba.Score(acc, name)
		urls = append(urls, vba.ExtractedURLs...)
	}
	for _, e := range ole.Entries() {
		low := strings.ToLower(e.Name)
		switch {
		case low == "equation native":
			acc.Add(65, name+" 包含 Equation Native 对象流（高危：疑似 CVE-2017-11882/CVE-2018-0802 公式编辑器漏洞利用）")
		case low == "powerpoint document" && e.Type == ole2ObjStream:
			if b, err := ole.ReadStream(e); err == nil {
				u, trunc := inspectCompressedPPTStorages(name, b, acc)
				urls = append(urls, u...)
				truncated = truncated || trunc
			}
		case strings.Contains(low, "ole10native") || low == "package":
			if e.Type == ole2ObjStream {
				if b, err := ole.ReadStream(e); err == nil {
					if bytes.Contains(b, []byte("MZ")) || bytes.Contains(bytes.ToLower(b), []byte(".exe")) || bytes.Contains(bytes.ToLower(b), []byte(".vbs")) || bytes.Contains(bytes.ToLower(b), []byte("powershell")) {
						acc.Add(60, name+" 的 OLE 嵌入流("+e.Name+")包含可执行/脚本载荷")
					} else {
						acc.Add(35, name+" 包含 OLE 嵌入对象流("+e.Name+")")
					}
				}
			}
		}
	}
	return urls, truncated
}

// inspectCompressedPPTStorages scans a PowerPoint Document stream for zlib-compressed
// embedded OLE2 storages (VBAProjectStg / ExOleObjStg) and inspects VBA macros or LNK payloads.
func inspectCompressedPPTStorages(name string, stream []byte, acc *shared.RiskAccumulator) (urls []string, truncated bool) {
	const (
		maxZlibAttempts = 32
		maxTotalDecomp  = 16 << 20
	)
	var attempts, found int
	var totalDecomp int64
	for i := 0; i+2 < len(stream); i++ {
		if stream[i] != 0x78 || (stream[i+1] != 0x01 && stream[i+1] != 0x5E && stream[i+1] != 0x9C && stream[i+1] != 0xDA) {
			continue
		}
		br := bytes.NewReader(stream[i:])
		zr, err := zlib.NewReader(br)
		if err != nil {
			continue
		}
		if attempts >= maxZlibAttempts || found >= 8 || totalDecomp >= maxTotalDecomp {
			zr.Close()
			truncated = true
			break
		}
		attempts++
		budget := int64(maxOOXMLEntrySize)
		if rem := maxTotalDecomp - totalDecomp; rem < budget {
			budget = rem
		}
		decomp, err := io.ReadAll(io.LimitReader(zr, budget+1))
		zr.Close()
		totalDecomp += int64(len(decomp))
		if int64(len(decomp)) > budget {
			truncated = true
			continue
		}
		if err != nil || len(decomp) < 64 {
			continue
		}
		if consumed := int(br.Size()) - br.Len(); consumed > 1 {
			i += consumed - 1
		}
		if IsOLE2(decomp) {
			found++
			if subOLE, err := OpenOLE2(decomp); err == nil {
				vba := AnalyzeVBAOLE2(subOLE)
				if vba.HasMacros {
					vba.Score(acc, name+" (PPT内嵌VBA)")
					urls = append(urls, vba.ExtractedURLs...)
				}
				for _, se := range subOLE.Entries() {
					if se.Type != ole2ObjStream {
						continue
					}
					sb, err := subOLE.ReadStream(se)
					if err != nil || len(sb) == 0 {
						continue
					}
					if bytes.Contains(sb, lnkMagic) {
						acc.Add(65, name+" 内嵌 OLE 对象包含 Windows 快捷方式(.lnk)")
						urls = append(urls, AnalyzeLNK(name+"/"+se.Name, sb, acc)...)
					} else if bytes.Contains(bytes.ToLower(sb), []byte(".lnk\x00")) || bytes.Contains(bytes.ToLower(sb), []byte(".exe\x00")) {
						acc.Add(55, name+" 内嵌 OLE 包对象引用可执行/快捷方式载荷("+se.Name+")")
					}
				}
			}
		}
	}
	return urls, truncated
}

// AnalyzeRTF inspects RTF documents for embedded exploit objects and external links.
func AnalyzeRTF(name string, data []byte, acc *shared.RiskAccumulator) (urls []string) {
	text := string(data[:min(len(data), maxBodyBytes)])
	hasObj := reRTFObj.MatchString(text)
	hasExploit := reRTFExploit.MatchString(text)
	hasExtLink := reRTFExtLink.MatchString(text)

	if hasExploit {
		acc.Add(70, name+" RTF 包含 Equation.3/Package 嵌入式对象（疑似 CVE-2017-11882/漏洞利用）")
	} else if hasObj {
		acc.Add(45, name+" RTF 包含 \\objdata/\\objupdate 嵌入或自动更新对象")
	}
	if hasExtLink {
		acc.Add(50, name+" RTF 包含外部远程链接(INCLUDEPICTURE/LINK)")
	}
	for _, u := range reGenericURL.FindAllString(text, 10) {
		urls = appendUnique(urls, u)
	}
	return urls
}

// AnalyzePDF inspects PDF files for embedded JavaScript, Launch/OpenAction, and suspicious actions.
func AnalyzePDF(name string, data []byte, acc *shared.RiskAccumulator) (urls []string) {
	text := string(data[:min(len(data), maxBodyBytes)])
	hasJS := rePDFJS.MatchString(text)
	hasLaunch := rePDFLaunch.MatchString(text)
	hasAction := rePDFAction.MatchString(text)
	hasEmbed := rePDFEmbed.MatchString(text)
	hasSubmit := rePDFSubmit.MatchString(text)

	switch {
	case hasLaunch:
		acc.Add(65, name+" PDF 包含 /Launch 外部程序启动动作")
	case hasJS && hasAction:
		acc.Add(60, name+" PDF 同时包含自动触发(/OpenAction|/AA)与内嵌 /JavaScript")
	case hasJS:
		acc.Add(40, name+" PDF 包含内嵌 /JavaScript 脚本")
	case hasSubmit:
		acc.Add(40, name+" PDF 包含 /SubmitForm 外部表单提交动作")
	case hasEmbed && hasAction:
		acc.Add(45, name+" PDF 包含自动触发动作与 /EmbeddedFile 嵌入文件")
	case hasEmbed:
		acc.Add(25, name+" PDF 包含 /EmbeddedFile 嵌入文件")
	}
	for _, u := range reGenericURL.FindAllString(text, 10) {
		urls = appendUnique(urls, u)
	}
	return urls
}

// AnalyzeLNK inspects a Windows Shell Link (.lnk) binary for weaponized command-line execution.
func AnalyzeLNK(name string, data []byte, acc *shared.RiskAccumulator) (urls []string) {
	if len(data) < 76 {
		return nil
	}
	ascii := strings.Join(reASCIIPrintable.FindAllString(string(data), 100), " ")
	u16 := extractUTF16Strings(data)
	combined := ascii + " " + u16
	hits := reLNKSuspicious.FindAllString(combined, 10)
	if len(hits) > 0 {
		var uniq []string
		for _, h := range hits {
			uniq = appendUnique(uniq, strings.ToLower(strings.TrimSpace(h)))
		}
		acc.Add(70, name+" Windows 快捷方式(.lnk)调用高危命令/远程路径("+strings.Join(uniq, ", ")+")")
	} else {
		acc.Add(45, name+" 为 Windows 快捷方式(.lnk)附件，常用于钓鱼载荷投递")
	}
	for _, u := range reGenericURL.FindAllString(combined, 10) {
		urls = appendUnique(urls, u)
	}
	return urls
}

func extractUTF16Strings(data []byte) string {
	var out strings.Builder
	var run []uint16
	flush := func() {
		if len(run) >= 5 {
			out.WriteString(string(utf16.Decode(run)))
			out.WriteByte(' ')
		}
		run = run[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		v := uint16(data[i]) | uint16(data[i+1])<<8
		if v >= 0x20 && v <= 0x7E {
			run = append(run, v)
		} else {
			flush()
		}
	}
	flush()
	return out.String()
}

func readZipLimited(f *zip.File, limit int64) ([]byte, bool, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()
	buf, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(buf)) > limit {
		return buf[:limit], true, nil
	}
	return buf, false, nil
}
