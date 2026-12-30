package host

import (
	"guardian/collector/shared"
	"guardian/model"
	"path"
	"strconv"
	"strings"
)

// interactiveShells 可交互登录 shell（出现在系统/服务账号上通常可疑）。
var interactiveShells = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "ash": true, "dash": true,
	"ksh": true, "csh": true, "tcsh": true, "fish": true,
}

// ScoreAccount scores a normalized local Unix account.
func ScoreAccount(a *model.AccountItem, uidCount map[int]int, nopw bool) {
	var r shared.RiskAccumulator

	if a.UID == 0 && a.Username != "root" {
		r.Add(80, "UID=0 但非 root（影子账号，等价 root 权限）")
	} else if a.UID > 0 && uidCount[a.UID] > 1 {
		r.Add(55, "与其它账号共享 UID="+strconv.Itoa(a.UID)+"（克隆账号）")
	}

	if a.PasswdStatus == "空口令" {
		r.Add(70, "空口令账号，可无密码直接登录")
	}

	if hasHiddenChar(a.Username) {
		r.Add(55, "用户名含空白/隐藏字符（伪装账号）")
	}

	shellBase := path.Base(strings.TrimSpace(a.Shell))
	loginable := interactiveShells[shellBase]
	if loginable && a.UID != 0 && a.UID < 1000 {
		r.Add(35, "系统账号(uid<1000)却分配了可登录 shell（"+shellBase+"）")
	}

	if a.Sudo != "" {
		if nopw {
			r.Add(35, "具备 sudo 免密(NOPASSWD)提权："+a.Sudo)
		} else {
			r.Add(10, "具备 sudo 提权权限："+a.Sudo)
		}
	}

	if a.SSHKeys > 0 {
		r.Add(15, "存在 "+strconv.Itoa(a.SSHKeys)+" 条 SSH 免密登录公钥（核实是否为后门公钥）")
		if a.UID == 0 || a.Username == "root" {
			r.Add(15, "root 账号配置了 SSH 免密公钥，风险更高")
		}
	}

	a.RiskLevel, a.RiskScore, a.RiskReasons = r.Result()
}

func hasHiddenChar(s string) bool {
	for _, r := range s {
		if r == ' ' || r == '\t' || r < 0x20 {
			return true
		}
	}
	return false
}
