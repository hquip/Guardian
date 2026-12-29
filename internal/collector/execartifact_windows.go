//go:build windows

package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const execArtifactMaxItems = 600

// execSuspectNames 已移到 attack_tools.go：那张表同时被回收站删除记录的判定消费，
// 而且它是纯数据、没有平台依赖，留在 *_windows.go 里就永远无法在开发机上验证。

// CollectExecArtifacts 采集程序执行痕迹：Prefetch(需管理员) + UserAssist(当前用户)。
// 证明"某程序在某时间运行过"，命中攻击工具名则升为可疑，其余为信息项。
func CollectExecArtifacts() []ExecArtifactItem {
	var out []ExecArtifactItem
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
	sort.SliceStable(out, func(i, j int) bool {
		if riskRank(out[i].RiskLevel) != riskRank(out[j].RiskLevel) {
			return riskRank(out[i].RiskLevel) > riskRank(out[j].RiskLevel)
		}
		return out[i].Time > out[j].Time
	})
	if len(out) > execArtifactMaxItems {
		out = out[:execArtifactMaxItems]
	}
	return out
}

func collectPrefetch() []ExecArtifactItem {
	dir := filepath.Join(os.Getenv("SystemRoot"), "Prefetch")
	if !strings.Contains(dir, `\`) {
		dir = `C:\Windows\Prefetch`
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil // 非管理员通常无权读 Prefetch
	}
	var out []ExecArtifactItem
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(strings.ToLower(n), ".pf") {
			continue
		}
		base := n
		if i := strings.LastIndex(n, "-"); i > 0 {
			base = n[:i] // PROG.EXE-XXXXXXXX.pf → PROG.EXE
		}
		mt := ""
		if info, e2 := e.Info(); e2 == nil && info != nil {
			mt = info.ModTime().Format("2006-01-02 15:04:05")
		}
		it := ExecArtifactItem{Source: "Prefetch", Name: base, Detail: "已执行(Prefetch 记录)", Time: mt, RiskLevel: RiskInfo}
		if hit, ok := matchAny(strings.ToLower(base), execSuspectNames); ok {
			it.RiskLevel = RiskMedium
			it.RiskReasons = []string{"执行过攻击/红队工具: " + hit}
		}
		out = append(out, it)
	}
	return out
}

func collectUserAssist() []ExecArtifactItem {
	base := `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	k, err := registry.OpenKey(registry.CURRENT_USER, base, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	guids, _ := k.ReadSubKeyNames(-1)
	k.Close()

	var out []ExecArtifactItem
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
			it := ExecArtifactItem{Source: "UserAssist", Name: name, Detail: "运行 " + itoa(runCount) + " 次", RiskLevel: RiskInfo}
			if hit, ok := matchAny(strings.ToLower(name), execSuspectNames); ok {
				it.RiskLevel = RiskMedium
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
