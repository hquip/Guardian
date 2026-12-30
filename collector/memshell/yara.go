package memshell

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
	"guardian/rules"
)

// ScanRule 一条轻量规则：多模式（字符串/hex/正则）+ 命中阈值（命中 >= Threshold 个模式即判定）。
type ScanRule struct {
	Name      string
	Family    string
	Threshold int
	Strings   []string // 小写明文子串
	Hexes     [][]byte // 字节序列
	Regexps   []*regexp.Regexp
	diskType  ruleDiskType
	standard  *rules.YARA
}

type ruleDiskType uint8

const (
	ruleDiskAny ruleDiskType = iota
	ruleDiskBinary
	ruleDiskScript
	ruleDiskBinaryOrJavaArchive
)

const (
	ruleScanMaxFileSize = 4 * 1024 * 1024
	ruleScanMaxFiles    = 60000
	ruleScanMaxItems    = 300
)

var (
	extraRulesMu sync.RWMutex
	extraRules   []ScanRule
)

// SetExtraRulesText 解析并设置用户自定义规则（追加在内置规则之外）。
func SetExtraRulesText(text string) {
	extraRulesMu.Lock()
	defer extraRulesMu.Unlock()
	extraRules = ParseRules(text)
}

func IsSimplifiedRuleText(text string) bool {
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && len(ParseRules(text)) != 0
	}
	return false
}

func AllRules() []ScanRule {
	extraRulesMu.RLock()
	defer extraRulesMu.RUnlock()
	out := builtinRules()
	return append(out, extraRules...)
}

func WithStandardYARA(legacy []ScanRule, imported []*rules.YARA) []ScanRule {
	for _, r := range imported {
		legacy = append(legacy, ScanRule{Name: r.Name, Family: r.Meta["family"], Threshold: 1, standard: r})
	}
	return legacy
}

func builtinRules() []ScanRule {
	rules := ParseRules(builtinRulesText)
	for i := range rules {
		switch rules[i].Name {
		case "Mimikatz":
			rules[i].diskType = ruleDiskBinary
		case "Meterpreter":
			rules[i].diskType = ruleDiskBinaryOrJavaArchive
		case "Linux_Reverse_Shell":
			rules[i].diskType = ruleDiskScript
		}
	}
	return rules
}

// parseRules 解析简化规则格式（每条规则一个块）：
//
//	[规则名|家族|阈值]
//	str:明文      hex:4D5A90      re:正则
//
// ParseRules parses custom rules without changing the active rules.
func ParseRules(text string) []ScanRule {
	var rules []ScanRule
	var cur *ScanRule
	flush := func() {
		if cur != nil && len(cur.Strings)+len(cur.Hexes)+len(cur.Regexps) > 0 {
			if cur.Threshold < 1 {
				cur.Threshold = 1
			}
			rules = append(rules, *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			parts := strings.Split(strings.Trim(line, "[]"), "|")
			r := ScanRule{Name: strings.TrimSpace(parts[0]), Threshold: 1}
			if len(parts) > 1 {
				r.Family = strings.TrimSpace(parts[1])
			}
			if len(parts) > 2 {
				if n, err := strconv.Atoi(strings.TrimSpace(parts[2])); err == nil {
					r.Threshold = n
				}
			}
			cur = &r
			continue
		}
		if cur == nil {
			continue
		}
		switch {
		case strings.HasPrefix(line, "str:"):
			if s := strings.TrimSpace(line[4:]); s != "" {
				cur.Strings = append(cur.Strings, strings.ToLower(s))
			}
		case strings.HasPrefix(line, "hex:"):
			if b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(line[4:]), " ", "")); err == nil && len(b) > 0 {
				cur.Hexes = append(cur.Hexes, b)
			}
		case strings.HasPrefix(line, "re:"):
			if pattern := strings.TrimSpace(line[3:]); pattern != "" {
				if re, err := regexp.Compile(pattern); err == nil {
					cur.Regexps = append(cur.Regexps, re)
				}
			}
		}
	}
	flush()
	return rules
}

// builtinRulesText 内置示例规则（常见框架 / Webshell / 反弹 shell）；可用 -rules 追加更多。
const builtinRulesText = `
[CobaltStrike_Beacon|Cobalt Strike|2]
str:reflectiveloader
str:%s as %s
str:beacon.dll
str:can_dataflush

[Mimikatz|Mimikatz|2]
str:sekurlsa
str:gentilkiwi
str:logonpasswords
str:mimikatz

[Generic_Webshell|WebShell|2]
str:eval(
str:base64_decode
str:system(
str:assert(
str:$_post[
str:$_request[

[Meterpreter|Metasploit|1]
str:meterpreter
str:metsrv.dll

[Linux_Reverse_Shell|ReverseShell|1]
str:/dev/tcp/
re:bash\s+-i\s+>&

[PowerShell_Obfuscation|Obfuscation|2]
str:frombase64string
str:-encodedcommand
str:gzipstream
str:deflatestream
str:reflection.assembly
str:[convert]::frombase64string
str:invoke-expression
str:iex(

[Script_Download_Exec|Download-Exec|2]
str:downloadstring
str:invoke-expression
str:iex(
str:iex (
`

func ruleScanExt(ext string) bool {
	return forensics.TimelineScriptExt[ext] || forensics.TimelineExecExt[ext] || shared.DisguiseExt[ext] || obfScriptExt[ext]
}

// obfScriptExt 脚本宿主类后缀（混淆/下载执行规则的作用范围）。含 .js/.hta/.wsf 等
// 文件时间线默认不收录、但常被混淆载荷利用的脚本类型。
var obfScriptExt = map[string]bool{
	".ps1": true, ".psm1": true, ".psd1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".wsf": true, ".wsh": true,
	".hta": true, ".sh": true, ".bash": true, ".py": true,
	".php": true, ".jsp": true, ".asp": true, ".aspx": true,
}

// webScriptExt 服务端 Web 脚本扩展名（Webshell 仅应出现在这些文件里）。
var webScriptExt = map[string]bool{
	".php": true, ".php3": true, ".php4": true, ".php5": true, ".phtml": true, ".pht": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".asp": true, ".aspx": true, ".ashx": true,
	".asmx": true, ".cer": true, ".cdx": true,
}

// ruleAppliesToExt 限定规则可作用的文件类型：Webshell 家族规则只扫服务端 Web 脚本，
// 避免在 PE/二进制/JSON/文本等文件上因含 eval(/system(/base64_decode 等常见字符串而误报
// （微信更新器、调试器 DLL、工具自身输出文件都曾被 Generic_Webshell 误命中）。
func ruleAppliesToExt(r ScanRule, ext string) bool {
	switch strings.ToLower(r.Family) {
	case "webshell":
		return webScriptExt[ext]
	case "obfuscation", "download-exec":
		// 混淆/下载执行规则只扫脚本类，避免 .NET/PE 里含 FromBase64String/Invoke 等字符串而误报。
		return obfScriptExt[ext]
	}
	return true
}

// matchRule 在文件内容上统计某规则命中的模式数。
func matchRule(content []byte, low string, r ScanRule) (int, []string) {
	hits := 0
	var what []string
	for _, s := range r.Strings {
		if s != "" && strings.Contains(low, s) {
			hits++
			what = append(what, s)
		}
	}
	for _, h := range r.Hexes {
		if strings.Contains(string(content), string(h)) {
			hits++
			what = append(what, "hex:"+hex.EncodeToString(h))
		}
	}
	for _, re := range r.Regexps {
		if re.Match(content) {
			hits++
			what = append(what, "re:"+re.String())
		}
	}
	return hits, what
}

func matchDiskRule(content []byte, low, ext string, r ScanRule) (int, []string) {
	if r.standard != nil {
		if matched, evidence := r.standard.Match(content); matched {
			return 1, evidence
		}
		return 0, nil
	}
	if !ruleAppliesToExt(r, ext) {
		return 0, nil
	}
	switch r.diskType {
	case ruleDiskBinary, ruleDiskBinaryOrJavaArchive:
		binary := bytes.HasPrefix(content, []byte("MZ")) || bytes.HasPrefix(content, []byte("\x7fELF"))
		javaArchive := r.diskType == ruleDiskBinaryOrJavaArchive && ext == ".jar" && bytes.HasPrefix(content, []byte("PK\x03\x04"))
		if !binary && !javaArchive {
			return 0, nil
		}
	case ruleDiskScript:
		if !forensics.TimelineScriptExt[ext] && !obfScriptExt[ext] && !bytes.HasPrefix(content, []byte("#!")) {
			return 0, nil
		}
	}
	return matchRule(content, low, r)
}

// MatchCollectedText evaluates rules on archived scripts, history, and logs.
// Generic text signatures need corroboration before they can be rated high.
func MatchCollectedText(path string, content []byte, rules []ScanRule) []model.RuleHit {
	low := strings.ToLower(string(content))
	var out []model.RuleHit
	for _, r := range rules {
		n, patterns := matchRule(content, low, r)
		if r.Threshold <= 0 || n < r.Threshold {
			continue
		}
		score := 70
		switch strings.ToLower(r.Family) {
		case "webshell", "obfuscation", "download-exec", "reverseshell":
			score = 35
		}
		matched := strings.Join(patterns, ", ")
		out = append(out, model.RuleHit{
			Rule: r.Name, Family: r.Family, Path: path, Matched: matched,
			RiskLevel: shared.LevelFromScore(score), RiskScore: score,
			RiskReasons: []string{"规则命中 [" + r.Name + "]：" + matched},
		})
	}
	return out
}

// CollectRuleHits 用规则集扫描落地目录中的脚本 / 可执行文件，命中阈值即上报。
func CollectRuleHits(rules []ScanRule) []model.RuleHitItem {
	return CollectRuleHitsScoped(rules, shared.SourceFor("规则引擎", "文件规则扫描"))
}

func collectRuleHits(rules []ScanRule, roots []string, maxFiles int, scope model.SourceScope) []model.RuleHitItem {
	return scanRuleFiles(roots, rules, false, maxFiles, ruleScanMaxItems, scope)
}

func ScanRuleDirs(roots []string, rules []ScanRule) []model.RuleHitItem {
	return scanRuleFiles(roots, rules, false, ruleScanMaxFiles, ruleScanMaxItems, model.SourceScope{})
}

func CollectRuleHitsScoped(rules []ScanRule, scope model.SourceScope) []model.RuleHitItem {
	return scanRuleFiles(forensics.TimelineDirs(), rules, false, ruleScanMaxFiles, ruleScanMaxItems, scope)
}

func scanRuleFiles(roots []string, rules []ScanRule, broad bool, maxFiles, maxHits int, scope model.SourceScope) []model.RuleHitItem {
	if len(rules) == 0 {
		return nil
	}
	hasStandard := false
	for _, r := range rules {
		hasStandard = hasStandard || r.standard != nil
	}
	var out []model.RuleHitItem
	seen := map[string]bool{}
	cnt := 0
	limit := fmt.Errorf("file scan limit reached")
	for _, root := range roots {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if !scope.RecordFileErr(path, err, "") {
					scope.Unavailable(path, err.Error())
				}
				return nil
			}
			if info.IsDir() {
				if broad && (path == "/proc" || path == "/sys" || path == "/dev" || path == "/run") ||
					forensics.TimelineSkipDirNames[strings.ToLower(info.Name())] {
					return filepath.SkipDir
				}
				return nil
			}
			if !info.Mode().IsRegular() || seen[path] {
				return nil
			}
			cnt++
			if cnt > maxFiles {
				return limit
			}
			ext := strings.ToLower(filepath.Ext(path))
			legacyEligible := ruleScanExt(ext) && info.Size() > 0
			importEligible := hasStandard && (broad || ruleScanExt(ext))
			if !legacyEligible && !importEligible {
				return nil
			}
			if info.Size() > ruleScanMaxFileSize {
				scope.HitLimit(path, 0, "file exceeds YARA scan size limit")
				return nil
			}
			f, err := os.Open(path)
			if err != nil {
				if !scope.RecordFileErr(path, err, "") {
					scope.Unavailable(path, err.Error())
				}
				return nil
			}
			content, err := io.ReadAll(io.LimitReader(f, ruleScanMaxFileSize+1))
			f.Close()
			if err != nil {
				scope.Unavailable(path, err.Error())
				return nil
			}
			if len(content) > ruleScanMaxFileSize {
				scope.HitLimit(path, 0, "file exceeds YARA scan size limit")
				return nil
			}
			seen[path] = true
			low := strings.ToLower(string(content))
			legacyHit := false
			for _, r := range rules {
				if r.standard == nil && (!legacyEligible || legacyHit) || r.standard != nil && !importEligible {
					continue
				}
				if h, what := matchDiskRule(content, low, ext, r); h >= r.Threshold {
					item := model.RuleHitItem{Rule: r.Name, Family: r.Family, Path: path, Matched: strings.Join(what, ", ")}
					var ra shared.RiskAccumulator
					if r.standard == nil {
						legacyHit = true
						fam := ""
						if r.Family != "" {
							fam = "（家族 " + r.Family + "）"
						}
						if broad {
							ra.Add(70, "全盘 YARA 命中规则 "+r.Name+fam)
						} else {
							ra.Add(70, "规则命中 ["+r.Name+"]"+fam+"："+item.Matched)
						}
					} else {
						ra.Add(50, "YARA 命中 ["+r.Name+"]："+r.standard.Source)
					}
					item.RiskLevel, item.RiskScore, item.RiskReasons = ra.Result()
					out = append(out, item)
					if len(out) >= maxHits {
						return limit
					}
				}
			}
			return nil
		})
		if err == limit {
			if cnt > maxFiles {
				scope.HitLimit(root, maxFiles, "文件规则扫描达到文件访问上限")
			} else {
				scope.HitLimit(root, len(out), "文件规则扫描达到上报条数上限")
			}
			break
		}
	}
	return out
}
