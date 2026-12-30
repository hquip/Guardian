package email

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

const vbaMaxDecompressBytes = 2 << 20

// VBAResult summarizes macro detection and static analysis on a document or vbaProject.bin.
type VBAResult struct {
	HasMacros      bool
	Modules        []string
	AutoExec       []string
	SuspiciousAPIs []string
	Obfuscation    []string
	ExtractedURLs  []string
}

var (
	vbaAutoExecPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"AutoOpen", regexp.MustCompile(`(?i)\bauto_?open\b`)},
		{"AutoExec", regexp.MustCompile(`(?i)\bauto_?exec\b`)},
		{"AutoClose", regexp.MustCompile(`(?i)\bauto_?close\b`)},
		{"Document_Open", regexp.MustCompile(`(?i)\bdocument_open\b`)},
		{"Document_Close", regexp.MustCompile(`(?i)\bdocument_close\b`)},
		{"Workbook_Open", regexp.MustCompile(`(?i)\bworkbook_open\b`)},
		{"Workbook_Activate", regexp.MustCompile(`(?i)\bworkbook_activate\b`)},
		{"Worksheet_Activate", regexp.MustCompile(`(?i)\bworksheet_activate\b`)},
		{"Presentation_Open", regexp.MustCompile(`(?i)\bpresentation_open\b`)},
		{"InkPicture_Painted", regexp.MustCompile(`(?i)\b_painted\b`)},
	}

	vbaDangerPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"WScript.Shell", regexp.MustCompile(`(?i)wscript\.shell`)},
		{"Shell", regexp.MustCompile(`(?i)\bshell\s*(\(|")`)},
		{"CreateObject", regexp.MustCompile(`(?i)\bcreateobject\s*\(`)},
		{"GetObject", regexp.MustCompile(`(?i)\bgetobject\s*\(`)},
		{"PowerShell", regexp.MustCompile(`(?i)\bpowershell(\.exe)?\b`)},
		{"cmd.exe", regexp.MustCompile(`(?i)\bcmd(\.exe)?\b`)},
		{"mshta", regexp.MustCompile(`(?i)\bmshta(\.exe)?\b`)},
		{"rundll32", regexp.MustCompile(`(?i)\brundll32(\.exe)?\b`)},
		{"regsvr32", regexp.MustCompile(`(?i)\bregsvr32(\.exe)?\b`)},
		{"certutil", regexp.MustCompile(`(?i)\bcertutil(\.exe)?\b`)},
		{"bitsadmin", regexp.MustCompile(`(?i)\bbitsadmin(\.exe)?\b`)},
		{"URLDownloadToFile", regexp.MustCompile(`(?i)\burldownloadtofile[aw]?\b`)},
		{"XMLHTTP", regexp.MustCompile(`(?i)(msxml2\.xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)`)},
		{"ADODB.Stream", regexp.MustCompile(`(?i)adodb\.stream`)},
		{"VirtualAlloc", regexp.MustCompile(`(?i)\bvirtualalloc(ex)?\b`)},
		{"CreateThread", regexp.MustCompile(`(?i)\bcreatethread\b`)},
		{"RtlMoveMemory", regexp.MustCompile(`(?i)\brtlmovememory\b`)},
		{"WriteProcessMemory", regexp.MustCompile(`(?i)\bwriteprocessmemory\b`)},
		{"CallByName", regexp.MustCompile(`(?i)\bcallbyname\b`)},
		{"ExecuteExcel4Macro", regexp.MustCompile(`(?i)\bexecuteexcel4macro\b`)},
		{"Win32_Process", regexp.MustCompile(`(?i)win32_process`)},
	}

	vbaObfPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"Chr/ChrW拼接", regexp.MustCompile(`(?i)(chrw?\s*\(\s*\d+\s*\)\s*[&+]\s*){3,}`)},
		{"StrReverse", regexp.MustCompile(`(?i)\bstrreverse\s*\(`)},
		{"Environ", regexp.MustCompile(`(?i)\benviron\s*\(`)},
		{"Base64解码", regexp.MustCompile(`(?i)(frombase64|bin\.base64|-enc(odedcommand)?\b)`)},
	}

	reGenericURL = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>()\[\]{}\\,;]+`)
)

// AnalyzeVBAOLE2 inspects an OLE2 container (either a standalone vbaProject.bin or a legacy
// .doc/.xls/.ppt file) for VBA macro streams and suspicious macro behavior.
func AnalyzeVBAOLE2(ole *OLE2) VBAResult {
	var res VBAResult
	if ole == nil {
		return res
	}
	var sources []string
	for _, e := range ole.Entries() {
		lowPath := strings.ToLower(e.Path)
		lowName := strings.ToLower(e.Name)
		if !isVBAPath(lowPath, lowName) {
			continue
		}
		res.HasMacros = true
		if e.Type != ole2ObjStream {
			continue
		}
		if lowName == "_vba_project" || lowName == "dir" || lowName == "project" || lowName == "projectwm" || strings.HasPrefix(lowName, "__srp_") {
			continue
		}
		raw, err := ole.ReadStream(e)
		if err != nil || len(raw) == 0 {
			continue
		}
		res.Modules = appendUnique(res.Modules, e.Name)
		if src := extractVBASource(raw); src != "" {
			sources = append(sources, src)
		} else {
			// Fallback: scan printable ASCII/UTF-8 text in case of uncompressed or partial stream.
			sources = append(sources, string(raw))
		}
	}
	if len(sources) > 0 {
		res.analyzeText(strings.Join(sources, "\n"))
	}
	return res
}

func isVBAPath(lowPath, lowName string) bool {
	if strings.Contains(lowPath, "/vba/") || strings.HasPrefix(lowPath, "vba/") {
		return true
	}
	if strings.Contains(lowPath, "macros/") || strings.Contains(lowPath, "_vba_project_cur/") {
		return true
	}
	return lowName == "_vba_project" || lowName == "vba"
}

// AnalyzeMacroText scans plain macro/XLM text directly (used for Excel 4.0 XLM XML sheets and tests).
func AnalyzeMacroText(text string) VBAResult {
	res := VBAResult{HasMacros: true}
	res.analyzeText(text)
	return res
}

func (r *VBAResult) analyzeText(text string) {
	for _, p := range vbaAutoExecPatterns {
		if p.re.MatchString(text) {
			r.AutoExec = appendUnique(r.AutoExec, p.name)
		}
	}
	for _, p := range vbaDangerPatterns {
		if p.re.MatchString(text) {
			r.SuspiciousAPIs = appendUnique(r.SuspiciousAPIs, p.name)
		}
	}
	for _, p := range vbaObfPatterns {
		if p.re.MatchString(text) {
			r.Obfuscation = appendUnique(r.Obfuscation, p.name)
		}
	}
	for _, u := range reGenericURL.FindAllString(text, 10) {
		r.ExtractedURLs = appendUnique(r.ExtractedURLs, strings.TrimRight(u, ".,;)"))
	}
}

// Score applies VBA macro risk scoring to a RiskAccumulator.
func (r VBAResult) Score(acc *shared.RiskAccumulator, label string) {
	if !r.HasMacros {
		return
	}
	prefix := "包含 VBA 宏"
	if label != "" {
		prefix = label + " 包含 VBA 宏"
	}
	switch {
	case len(r.AutoExec) > 0 && len(r.SuspiciousAPIs) > 0:
		acc.Add(70, prefix+"：自动执行("+strings.Join(r.AutoExec, "/")+") + 危险调用("+strings.Join(r.SuspiciousAPIs, "/")+")")
	case len(r.SuspiciousAPIs) >= 2:
		acc.Add(65, prefix+"：多项危险调用("+strings.Join(r.SuspiciousAPIs, "/")+")")
	case len(r.SuspiciousAPIs) == 1:
		acc.Add(50, prefix+"：危险调用("+r.SuspiciousAPIs[0]+")")
	case len(r.AutoExec) > 0:
		acc.Add(40, prefix+"：自动执行入口("+strings.Join(r.AutoExec, "/")+")")
	default:
		acc.Add(30, prefix+"（未检出高危 API，仍需人工复核）")
	}
	if len(r.Obfuscation) > 0 {
		acc.Add(15, "宏代码存在混淆特征("+strings.Join(r.Obfuscation, "/")+")")
	}
	if len(r.ExtractedURLs) > 0 {
		acc.Add(15, "宏代码内嵌外联 URL("+strings.Join(r.ExtractedURLs, ", ")+")")
	}
}

// extractVBASource locates and decompresses the MS-OVBA compressed container inside a VBA module stream.
func extractVBASource(raw []byte) string {
	// If the stream already contains plain VBA text, return it directly.
	if bytes.Contains(raw, []byte("Attribute VB_Name")) && !bytes.Contains(raw[:min(len(raw), 64)], []byte{0x01}) {
		return string(raw)
	}
	// Scan for the MS-OVBA compressed container signature 0x01 followed by a valid chunk header
	// (bits 12..14 must be 0b011 == 0x3). Prefer containers that decompress to VBA source.
	var best string
	for i := 0; i+3 < len(raw); i++ {
		if raw[i] != 0x01 {
			continue
		}
		hdr := binary.LittleEndian.Uint16(raw[i+1 : i+3])
		if (hdr>>12)&0x7 != 0x3 {
			continue
		}
		out, ok := DecompressOVBA(raw[i:])
		if !ok || len(out) == 0 {
			continue
		}
		s := string(out)
		if strings.Contains(s, "Attribute VB_") || strings.Contains(strings.ToLower(s), "sub ") || strings.Contains(strings.ToLower(s), "function ") {
			return s
		}
		if len(s) > len(best) {
			best = s
		}
	}
	return best
}

// DecompressOVBA implements the MS-OVBA (2.4.1.3) RLE decompression algorithm.
func DecompressOVBA(src []byte) ([]byte, bool) {
	if len(src) < 3 || src[0] != 0x01 {
		return nil, false
	}
	var out bytes.Buffer
	pos := 1
	for pos+2 <= len(src) && out.Len() < vbaMaxDecompressBytes {
		hdr := binary.LittleEndian.Uint16(src[pos : pos+2])
		pos += 2
		if (hdr>>12)&0x7 != 0x3 {
			break
		}
		chunkSize := int(hdr&0x0FFF) + 3
		compressed := (hdr & 0x8000) != 0
		chunkEnd := pos + chunkSize - 2
		if chunkEnd > len(src) {
			chunkEnd = len(src)
		}
		if !compressed {
			out.Write(src[pos:chunkEnd])
			pos = chunkEnd
			continue
		}
		chunkStart := out.Len()
		for pos < chunkEnd && out.Len() < vbaMaxDecompressBytes {
			flagByte := src[pos]
			pos++
			for bit := 0; bit < 8 && pos < chunkEnd && out.Len() < vbaMaxDecompressBytes; bit++ {
				if (flagByte & (1 << bit)) == 0 {
					out.WriteByte(src[pos])
					pos++
					continue
				}
				if pos+2 > chunkEnd {
					pos = chunkEnd
					break
				}
				token := binary.LittleEndian.Uint16(src[pos : pos+2])
				pos += 2
				decompressedOffset := out.Len() - chunkStart
				lengthMask, offsetMask, bitCount := ovbaCopyTokenHelp(decompressedOffset)
				length := int(token&lengthMask) + 3
				offset := int((token&offsetMask)>>(16-bitCount)) + 1
				if offset <= 0 || offset > out.Len() {
					return out.Bytes(), out.Len() > 0
				}
				for k := 0; k < length && out.Len() < vbaMaxDecompressBytes; k++ {
					b := out.Bytes()[out.Len()-offset]
					out.WriteByte(b)
				}
			}
		}
	}
	return out.Bytes(), out.Len() > 0
}

func ovbaCopyTokenHelp(decompressedOffset int) (lengthMask, offsetMask uint16, bitCount uint) {
	bitCount = 4
	for (1 << bitCount) < decompressedOffset {
		bitCount++
	}
	if bitCount > 12 {
		bitCount = 12
	}
	lengthMask = uint16(0xFFFF) >> bitCount
	offsetMask = ^lengthMask
	return lengthMask, offsetMask, bitCount
}

func appendUnique(dst []string, v string) []string {
	for _, existing := range dst {
		if existing == v {
			return dst
		}
	}
	return append(dst, v)
}
