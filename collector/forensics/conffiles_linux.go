//go:build linux

package forensics

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// sensitiveConfigSpecs 列出应急排查重点关注的敏感配置文件（账号/SSH/sudo/持久化/PAM/DNS/环境）。
// 红队提权、留后门、做持久化几乎必然改写其中之一，集中审计改动时间可快速定位篡改时刻。
func sensitiveConfigSpecs() []string {
	paths := []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
		"/etc/sudoers", "/etc/rc.local",
		"/etc/ld.so.preload", "/etc/ld.so.conf",
		"/etc/profile", "/etc/bash.bashrc",
		"/etc/hosts", "/etc/hosts.allow", "/etc/hosts.deny",
		"/etc/resolv.conf", "/etc/environment", "/etc/nsswitch.conf",
		"/etc/ssh/sshd_config", "/etc/crontab",
	}
	dirs := []string{
		"/etc/sudoers.d", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
		"/etc/cron.weekly", "/etc/cron.monthly", "/etc/pam.d",
		"/etc/profile.d", "/etc/ld.so.conf.d", "/etc/ssh/sshd_config.d",
	}
	for _, d := range dirs {
		paths = append(paths, shared.GlobFiles(d)...)
	}
	for _, home := range shared.LinuxHomeDirs() {
		paths = append(paths, filepath.Join(home, ".ssh", "authorized_keys"))
	}
	return paths
}

// sensitiveLabel 把敏感配置路径映射到中文语义标签。
func sensitiveLabel(p string) string {
	switch {
	case strings.Contains(p, "shadow") || strings.HasSuffix(p, "passwd") || strings.HasSuffix(p, "group"):
		return "账号/口令文件"
	case strings.Contains(p, "sudoers"):
		return "sudo 提权配置"
	case strings.Contains(p, "authorized_keys"):
		return "SSH 授权公钥"
	case strings.Contains(p, "/ssh/"):
		return "SSH 配置"
	case strings.Contains(p, "cron"):
		return "计划任务"
	case strings.Contains(p, "/pam.d"):
		return "PAM 认证配置"
	case strings.Contains(p, "ld.so"):
		return "动态链接器配置(LD_PRELOAD 注入面)"
	case strings.Contains(p, "profile") || strings.Contains(p, "bashrc") || strings.Contains(p, "environment"):
		return "登录环境/变量"
	case strings.Contains(p, "hosts") || strings.Contains(p, "resolv") || strings.Contains(p, "nsswitch"):
		return "解析/DNS 配置"
	case strings.Contains(p, "rc.local"):
		return "开机自启脚本"
	default:
		return "敏感配置"
	}
}

// CollectConfigTimeline 把敏感配置文件的改动时间汇成时间线（并入「文件时间线」维度），
// 近 days 天被修改的升高风险——直接对应红队改账号/SSH/sudo/PAM 的取证诉求。
func CollectConfigTimeline(days int) []model.FileTimelineItem {
	days = shared.NormDays(days)
	seen := map[string]bool{}
	var out []model.FileTimelineItem
	for _, p := range sensitiveConfigSpecs() {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		mt := fi.ModTime()
		label := sensitiveLabel(p)

		var r shared.RiskAccumulator
		if shared.WithinDays(mt, days) {
			r.Add(40, label+" 近 "+strconv.Itoa(days)+" 天被修改(mtime "+shared.FmtTime(mt)+")，重点核实改动内容")
		} else {
			r.Add(8, label+"（改动时间基线 mtime "+shared.FmtTime(mt)+"）")
		}

		sha := ""
		if fi.Size() < 2*1024*1024 {
			sha = shared.FileSHA256(p)
		}
		item := model.FileTimelineItem{
			Path:    p,
			Name:    filepath.Base(p),
			Dir:     filepath.Dir(p),
			Ext:     strings.ToLower(filepath.Ext(p)),
			Size:    fi.Size(),
			Owner:   FileOwner(fi),
			ModTime: shared.FmtTime(mt),
			ModUnix: mt.Unix(),
			Age:     HumanAge(time.Since(mt)),
			SHA256:  sha,
		}
		// 时间戳判据走全项目共用的那套。这里原先自己写了一版「ctime 在窗口内且与 mtime
		// 不相等 → 20 分疑似时间被回写」，三处都不对：
		//
		//   1. 只要求 ct != mt，无方向也无容差。chmod / chown / restorecon / SELinux 重打
		//      标签都会刷新 ctime 而不动 mtime，/etc 下的文件被 chmod 过在服务器上是常态，
		//      于是这条判据恒命中——每台机器稳定产出一批 20 分，判据先失去可信度。
		//   2. 要求 ctime 落在回溯窗口内。攻击发生在 40 天前而窗口是 30 天时，mtime 被
		//      回写到几年前也不报；而时间戳矛盾是永久证据，本不该受回溯窗限制。
		//   3. 不置 modUntrusted，也不填 Trust* 字段。于是「认出了时间回写」和「时间轴
		//      按可信时间排」脱节：BuildTimeline 看 Timestomp 仍是 false，照着伪造的
		//      mtime 排事件，分析员据此划的入侵窗口整体偏掉。
		//
		// pkgManaged 传 true。这个参数问的是「该文件是否由解包安装而来」，而不是
		// 「它在不在 /usr/bin」——/etc 下的配置文件绝大多数正是 rpm/dpkg 解包装上去的。
		//
		// 传 false 会造成大面积噪音，这一点是实测出来的：WSL 的 /etc 来自 rootfs
		// tarball，tar 保留发行版打包时的旧 mtime 而 ctime 是解包时刻，于是清单里
		// 90 个文件有 73 个命中「mtime 比 ctime 早 7 天以上」，全部报 48 分并标
		// Timestomp。Docker 容器、云镜像、chroot 部署同理——凡是解包出来的系统都这样。
		// 判据本身没说错（mtime 确实被显式设置过），但它在 /etc 上分不出 tar 解包和
		// 时间戳篡改，那就不该按高分上报。
		//
		// 传 true 后这一条降到 10 分且不置 modUntrusted，其余判据照常生效——而它们
		// 才是这个维度真正要抓的：mtime 位于未来(50)、被清为纪元值(45)、mtime 晚于
		// ctime 的逆序(45)。逆序恰恰是 tar 解包不会产生的形态。
		ApplyTimestompSignals(&item, &r, StatTimes(fi), time.Now(), true)
		item.RiskLevel, item.RiskScore, item.RiskReasons = r.Result()
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].ModUnix > out[j].ModUnix
	})
	return out
}
