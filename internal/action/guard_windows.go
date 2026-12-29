//go:build windows

package action

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// wellKnownCriticalSIDs 删除即导致系统服务不可用的内置服务账号。
var wellKnownCriticalSIDs = map[string]string{
	"S-1-5-18": "LocalSystem",
	"S-1-5-19": "LocalService",
	"S-1-5-20": "NetworkService",
}

// criticalAccountReason 判断账号是否为不可删除的系统关键账号，返回拒绝原因（空串表示可删）。
//
// 按 SID 判定而非按名字：Windows 账号名不区分大小写（"administrator" 与 "Administrator"
// 是同一个账号），内置管理员还可能被改名或本地化显示（中文系统为「管理员」），
// 只有 RID 是稳定标识——内置管理员恒为 RID 500，krbtgt 恒为 RID 502。
func criticalAccountReason(user string) string {
	sid, _, _, err := windows.LookupSID("", user)
	if err != nil || sid == nil {
		return "" // 账号不存在或无法解析：交给后续 net user 报出原始错误
	}
	s := sid.String()
	if name, ok := wellKnownCriticalSIDs[s]; ok {
		return fmt.Sprintf("内置服务账号 %s（%s）", name, s)
	}
	switch {
	case strings.HasSuffix(s, "-500"):
		return fmt.Sprintf("内置管理员账号（RID 500，%s）", s)
	case strings.HasSuffix(s, "-502"):
		return fmt.Sprintf("Kerberos 票据签发账号 krbtgt（RID 502，%s）", s)
	}
	return ""
}
