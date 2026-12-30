//go:build windows

package host

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type rawWinUser struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	SID     string `json:"sid"`
	PwReq   bool   `json:"pwReq"`
	Desc    string `json:"desc"`
}

type winAccts struct {
	Users  []rawWinUser `json:"users"`
	Admins []string     `json:"admins"`
}

// CollectAccounts 枚举 Windows 本地账号并做安全评分：来宾启用、隐藏账号($结尾)、
// 非内置账号属于 Administrators、无需密码（可空口令）等。
func CollectAccounts() []model.AccountItem {
	src := shared.SourceFor(model.DimAccounts, "账号")
	body := `$ErrorActionPreference='SilentlyContinue'
$admins=@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { ($_.Name -split '\\')[-1] })
$users=Get-LocalUser -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name=$_.Name; enabled=[bool]$_.Enabled; sid=$_.SID.Value; pwReq=[bool]$_.PasswordRequired; desc=$_.Description } }
$json=ConvertTo-Json -InputObject @{ users=@($users); admins=@($admins) } -Compress -Depth 4`

	data := shared.PSRunJSON(body, 30*time.Second)
	var parsed winAccts
	if json.Unmarshal(data, &parsed) != nil || parsed.Users == nil {
		src.HitLimit("Get-LocalUser", 0, "未取得有效的本地账号清单")
		return []model.AccountItem{}
	}
	src.Read("Get-LocalUser", len(parsed.Users), "")
	adminSet := map[string]bool{}
	for _, a := range parsed.Admins {
		adminSet[strings.ToLower(strings.TrimSpace(a))] = true
	}

	out := make([]model.AccountItem, 0, len(parsed.Users))
	for _, u := range parsed.Users {
		rid := ridFromSID(u.SID)
		isAdmin := adminSet[strings.ToLower(u.Name)]
		a := model.AccountItem{
			Username: u.Name,
			SID:      u.SID,
			UID:      rid,
			Shell:    "—",
			HomeDir:  u.Desc,
		}
		if isAdmin {
			a.Groups = "Administrators"
		}
		switch {
		case !u.Enabled:
			a.PasswdStatus = "已禁用"
		case !u.PwReq:
			a.PasswdStatus = "无需密码(可空口令)"
		default:
			a.PasswdStatus = "已启用"
		}

		var r shared.RiskAccumulator
		if strings.HasSuffix(u.Name, "$") {
			r.Add(60, "隐藏账号（用户名以 $ 结尾，net user 默认不显示）")
		}
		if rid == 501 && u.Enabled {
			r.Add(60, "来宾账号(Guest)已启用")
		}
		if rid == 500 && u.Enabled {
			r.Add(20, "内置 Administrator 账号已启用")
		}
		if isAdmin && rid >= 1000 {
			r.Add(45, "非内置账号属于本地 Administrators 管理员组")
			a.Sudo = "Administrators"
		}
		if u.Enabled && !u.PwReq {
			r.Add(50, "账号无需密码即可登录（可空口令）")
		}
		a.RiskLevel, a.RiskScore, a.RiskReasons = r.Result()
		out = append(out, a)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].UID < out[j].UID
	})
	return out
}

func ridFromSID(sid string) int {
	i := strings.LastIndex(sid, "-")
	if i < 0 {
		return -1
	}
	r, err := strconv.Atoi(sid[i+1:])
	if err != nil {
		return -1
	}
	return r
}
