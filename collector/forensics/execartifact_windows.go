//go:build windows

package forensics

import (
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

const execArtifactMaxItems = 600

// execSuspectNames 已移到 attack_tools.go：那张表同时被回收站删除记录的判定消费，
// 而且它是纯数据、没有平台依赖，留在 *_windows.go 里就永远无法在开发机上验证。

// CollectExecArtifacts 采集 Windows 程序执行痕迹及相关文件、使用记录。
func CollectExecArtifacts() []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
	out = append(out, collectPrefetch()...)
	out = append(out, collectUserAssist()...)
	out = append(out, collectAmcache()...)
	out = append(out, collectBAM()...)              // B 组：BAM/DAM 运行时间
	out = append(out, collectMUICache()...)         // B 组：MUICache
	out = append(out, collectRDPClientHistory()...) // B 组：出站 RDP 历史
	out = append(out, collectRecentLNK()...)        // B 组：最近访问 LNK
	out = append(out, collectRecentApps()...)       // B 组：RecentApps
	out = append(out, collectRecentDocs()...)       // B 组：RecentDocs
	out = append(out, collectJumpLists()...)        // B 组：JumpLists
	out = append(out, collectRDPBitmapCache()...)   // B 组：RDP 位图缓存
	out = append(out, collectShellBags()...)        // B 组：ShellBags 存在性
	out = append(out, collectShimCache()...)
	out = append(out, collectSRUM()...)
	out = append(out, collectZoneIdentifiers()...)
	out = append(out, collectUSNJournal()...)
	out = append(out, collectMFTCheck()...)
	sort.SliceStable(out, func(i, j int) bool {
		if shared.RiskRank(out[i].RiskLevel) != shared.RiskRank(out[j].RiskLevel) {
			return shared.RiskRank(out[i].RiskLevel) > shared.RiskRank(out[j].RiskLevel)
		}
		return out[i].Time > out[j].Time
	})
	if len(out) > execArtifactMaxItems {
		out = out[:execArtifactMaxItems]
	}
	return out
}

func collectPrefetch() []model.ExecArtifactItem {
	src := shared.SourceFor(model.DimExecArtifacts, "Prefetch")
	var out []model.ExecArtifactItem
	readWinArtifactDir(src, filepath.Join(windowsForensicsRoot(), "Prefetch"), 2048, func(name string) bool {
		return strings.HasSuffix(strings.ToLower(name), ".pf")
	}, func(name, mt string, data []byte) bool {
		info, ok := ParsePrefetch(name, data)
		if info.Compressed {
			if unpacked, decoded := decompressPrefetchMAM(data); decoded {
				data = unpacked
				_, ok = ParsePrefetch(name, data)
			}
		}
		out = append(out, PrefetchToItem(name, mt, data))
		return ok
	})
	return out
}

func collectUserAssist() []model.ExecArtifactItem {
	base := `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	k, err := registry.OpenKey(registry.CURRENT_USER, base, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	guids, _ := k.ReadSubKeyNames(-1)
	k.Close()

	var out []model.ExecArtifactItem
	for _, g := range guids {
		ck, err := registry.OpenKey(registry.CURRENT_USER, base+`\`+g+`\Count`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := ck.ReadValueNames(-1)
		for _, vn := range names {
			val, _, err := ck.GetBinaryValue(vn)
			if err != nil {
				continue
			}
			name := rot13(vn)
			if !strings.Contains(name, `\`) && !strings.Contains(strings.ToLower(name), ".exe") {
				continue // 跳过 GUID/无意义项
			}
			runCount := 0
			if len(val) >= 8 {
				runCount = int(uint32(val[4]) | uint32(val[5])<<8 | uint32(val[6])<<16 | uint32(val[7])<<24)
			}
			it := model.ExecArtifactItem{Source: "UserAssist", Name: name, Detail: "运行 " + shared.Itoa(runCount) + " 次", RiskLevel: model.RiskInfo}
			if hit, ok := shared.MatchAny(strings.ToLower(name), execSuspectNames); ok {
				it.RiskLevel = model.RiskMedium
				it.RiskReasons = []string{"运行过攻击/红队工具: " + hit}
			}
			out = append(out, it)
		}
		ck.Close()
	}
	return out
}

// rot13 解码 UserAssist 的 ROT13 值名。
func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}
