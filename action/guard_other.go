//go:build !windows

package action

// criticalAccountReason 判断账号是否为不可删除的系统关键账号，返回拒绝原因（空串表示可删）。
//
// 只保护真正的 root。Linux 用户名区分大小写，"Root" 与 "root" 是两个不同账号，按名字精确
// 比较即可。这里特意不按 UID==0 一刀切：攻击者植入的「影子 root」是 UID=0 但用户名不叫 root
// 的克隆账号，清理它正是本工具的核心用途，按 UID 拦截会把这条路堵死。
func criticalAccountReason(user string) string {
	if user == "root" {
		return "root 超级用户"
	}
	return ""
}
