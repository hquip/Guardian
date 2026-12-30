//go:build linux

package collector

import (
	"strings"
	"testing"
)

// TestCollectConfigTimelineOnRealMachine 在真机上跑一遍敏感配置时间线。
func TestCollectConfigTimelineOnRealMachine(t *testing.T) {
	got := CollectConfigTimeline(30)
	if len(got) == 0 {
		t.Fatal("采到 0 条——/etc/passwd 必然存在，这是清单或实现失效的症状")
	}

	var hasPasswd bool
	for _, it := range got {
		if it.Path == "/etc/passwd" {
			hasPasswd = true
		}
		if it.Path == "" || it.RiskScore <= 0 || len(it.RiskReasons) == 0 {
			t.Errorf("条目字段不完整: %+v", it)
		}
		if it.ModTime == "" || it.ModUnix <= 0 {
			t.Errorf("条目缺少时间: %+v", it)
		}
	}
	if !hasPasswd {
		t.Error("结果里没有 /etc/passwd")
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].RiskScore < got[i].RiskScore {
			t.Errorf("未按风险分降序: 第 %d 条 %d 分 < 第 %d 条 %d 分",
				i-1, got[i-1].RiskScore, i, got[i].RiskScore)
			break
		}
	}
}

// TestConfigTimelineTimestompRatioIsSane 守的是 pkgManaged 传错时的症状。
//
// 时间戳篡改是罕见事件。一台机器上超过三分之一的敏感配置文件都被判定为「mtime 不可信」，
// 唯一可能的解释是判据出了问题——而具体的出错方式已经发生过一次：applyTimestompSignals
// 的 pkgManaged 传 false 时，解包安装造成的 mtime/ctime 倒挂会被按 40 分计入并置
// Timestomp。WSL 的 /etc 来自 rootfs tarball，实测 90 个文件里 73 个命中（81%）；
// Docker 容器、云镜像、chroot 部署同理。
//
// 这个比例断言在解包出来的系统上能立刻抓住回归，在干净的物理机上不会误伤（正常为 0）。
// 它同时也是一道语义防线：真有一台机器超过 1/3 的配置文件时间戳矛盾，那也该有人来看
// 一眼是不是判据的问题，而不是让报告里凭空多出几十条 medium。
func TestConfigTimelineTimestompRatioIsSane(t *testing.T) {
	got := CollectConfigTimeline(30)
	if len(got) < 10 {
		t.Skipf("清单只采到 %d 条，样本太小，比例断言没有意义", len(got))
	}

	var stomped int
	var samples []string
	for _, it := range got {
		if it.Timestomp {
			stomped++
			if len(samples) < 5 {
				samples = append(samples, it.Path+" ("+strings.Join(it.RiskReasons, "; ")+")")
			}
		}
	}
	if stomped*3 > len(got) {
		t.Errorf("%d/%d 条被判定 mtime 不可信，超过 1/3——判据必然出了问题"+
			"（最可能是 applyTimestompSignals 的 pkgManaged 传成了 false，"+
			"把 tar 解包的时间倒挂当成了篡改）\n  样例:\n    %s",
			stomped, len(got), strings.Join(samples, "\n    "))
	}
}
