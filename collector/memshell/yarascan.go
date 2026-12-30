package memshell

import (
	"os"
	"path/filepath"
	"strings"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// YaraScanDir 全盘/指定目录 YARA filescan：复用内置规则引擎(allRules + matchRule)递归扫描 root 下文件，
// 命中即上报（像 Loki/THOR 的 FILESCAN）。跳过伪文件系统与噪音目录，受单文件大小与总数上限保护。
func YaraScanDir(root string) []model.RuleHitItem {
	rules := AllRules()
	if len(rules) == 0 {
		return nil
	}
	skipAbs := map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true}
	var out []model.RuleHitItem
	seen := map[string]bool{}
	cnt := 0
	const maxFiles = 300000

	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() {
			if skipAbs[path] || forensics.TimelineSkipDirNames[strings.ToLower(info.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		cnt++
		if cnt > maxFiles {
			return filepath.SkipDir
		}
		if info.Size() <= 0 || info.Size() > ruleScanMaxFileSize {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if !ruleScanExt(ext) || seen[path] {
			return nil
		}
		content := shared.ReadHead(path, int(info.Size()))
		if len(content) == 0 {
			return nil
		}
		low := strings.ToLower(string(content))
		for _, r := range rules {
			if h, what := matchDiskRule(content, low, ext, r); h >= r.Threshold {
				seen[path] = true
				fam := ""
				if r.Family != "" {
					fam = "（家族 " + r.Family + "）"
				}
				out = append(out, model.RuleHitItem{
					Rule: r.Name, Family: r.Family, Path: path, Matched: strings.Join(what, ", "),
					RiskLevel: model.RiskHigh, RiskScore: 70,
					RiskReasons: []string{"全盘 YARA 命中规则 " + r.Name + fam},
				})
				break
			}
		}
		return nil
	})
	return out
}
