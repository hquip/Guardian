package host

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"guardian/collector/shared"
	"guardian/model"
)

type darwinRawAccount struct {
	Username   string
	UID        int
	GID        int
	HomeDir    string
	Shell      string
	IsAdmin    bool
	SSHKeys    int
	SSHKeyInfo string
	LastChange string
	RecentHome bool
}

// parseDSCLUserAttrMap 解析 `dscl . -list /Users <Attr>` 的两列输出。
func parseDSCLUserAttrMap(out string) map[string]string {
	res := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		res[fields[0]] = strings.Join(fields[1:], " ")
	}
	return res
}

// parseDSCLGroupMembers 解析 `dscl . -read /Groups/admin GroupMembership` 输出。
func parseDSCLGroupMembers(out string) map[string]bool {
	members := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "GroupMembership:") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "GroupMembership:"))
		for _, name := range strings.Fields(rest) {
			members[name] = true
		}
	}
	return members
}

func darwinInteractiveShell(shell string) bool {
	s := strings.TrimSpace(shell)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	return !strings.HasSuffix(lower, "/false") &&
		!strings.HasSuffix(lower, "/nologin") &&
		!strings.HasSuffix(lower, "/true")
}

func hasSuspiciousUsernameChars(name string) bool {
	for _, r := range name {
		if unicode.IsControl(r) || r == '\u200b' || r == '\u202e' || r == '\ufeff' || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// scoreDarwinAccounts 对采集到的 macOS 本地账号进行安全评分与排序。
func scoreDarwinAccounts(raws []darwinRawAccount) []model.AccountItem {
	uidCount := make(map[int]int, len(raws))
	for _, ra := range raws {
		uidCount[ra.UID]++
	}

	out := make([]model.AccountItem, 0, len(raws))
	for _, ra := range raws {
		// 跳过默认无交互登录能力的内置守护账号（下划线开头、UID<500、非 admin、无 SSH 公钥），
		// 避免把几十个系统服务账号铺满表格；若这类账号被改出交互 shell、进了 admin 组或挂了 SSH 公钥则必须检出。
		interactive := darwinInteractiveShell(ra.Shell)
		builtinDaemon := strings.HasPrefix(ra.Username, "_") && ra.UID > 0 && ra.UID < 500
		if builtinDaemon && !interactive && !ra.IsAdmin && ra.SSHKeys == 0 && !hasSuspiciousUsernameChars(ra.Username) {
			continue
		}

		var r shared.RiskAccumulator
		if ra.UID == 0 && ra.Username != "root" {
			r.Add(85, "影子/克隆 root 账号（UID=0 但用户名非 root）")
		}
		if uidCount[ra.UID] > 1 && ra.UID != -2 {
			r.Add(45, fmt.Sprintf("存在相同 UID=%d 的重复账号，需核实是否克隆后门", ra.UID))
		}
		if hasSuspiciousUsernameChars(ra.Username) {
			r.Add(65, "用户名含不可见/空白/控制字符，疑似伪装隐藏账号")
		}
		if builtinDaemon && interactive {
			r.Add(60, "系统守护账号被赋予可登录 Shell: "+ra.Shell)
		}
		if builtinDaemon && ra.IsAdmin {
			r.Add(70, "系统守护账号被加入 admin 管理员组")
		}
		if ra.IsAdmin && ra.Username != "root" {
			r.Add(15, "属于 macOS admin 管理员组（拥有 sudo 提权能力）")
		}
		if ra.SSHKeys > 0 {
			pts := 25
			if ra.UID == 0 || ra.IsAdmin || builtinDaemon {
				pts = 45
			}
			r.Add(pts, fmt.Sprintf("~/.ssh/authorized_keys 含 %d 条免密公钥（%s）", ra.SSHKeys, ra.SSHKeyInfo))
		}
		if ra.RecentHome && ra.UID >= 500 {
			r.Add(25, "家目录近期变更（"+ra.LastChange+"），疑似近期新建或被植入后门账号")
		}

		groups := fmt.Sprintf("gid=%d", ra.GID)
		sudo := ""
		if ra.IsAdmin {
			groups = "admin," + groups
			sudo = "admin 组"
		}
		lvl, score, reasons := r.Result()
		out = append(out, model.AccountItem{
			Username:     ra.Username,
			UID:          ra.UID,
			GID:          ra.GID,
			Shell:        ra.Shell,
			HomeDir:      ra.HomeDir,
			Groups:       groups,
			PasswdStatus: "由 DirectoryService 管理",
			Sudo:         sudo,
			SSHKeys:      ra.SSHKeys,
			SSHKeyInfo:   ra.SSHKeyInfo,
			LastChange:   ra.LastChange,
			RiskLevel:    lvl,
			RiskScore:    score,
			RiskReasons:  reasons,
		})
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].Username < out[j].Username
	})
	return out
}

func parseDarwinInt(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return -1
	}
	return n
}
