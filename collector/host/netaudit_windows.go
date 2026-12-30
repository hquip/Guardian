//go:build windows

package host

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// hostsAVKeywords：hosts 里把这些域名指向本地/黑洞，通常是恶意软件屏蔽杀软/更新。
var hostsAVKeywords = []string{
	"windowsupdate", "update.microsoft", "defender", "kaspersky", "360", "qihoo",
	"avast", "avg", "mcafee", "symantec", "sophos", "bitdefender", "clamav",
	"virustotal", "malwarebytes", "eset", "trendmicro", "huorong",
}

// CollectNetAuditWin Windows 网络面审计：netsh portproxy 端口转发、hosts 篡改、系统代理/PAC、
// 防火墙入站放行可疑规则。并入「自启/持久化」维度（类别标注网络相关）。
func CollectNetAuditWin() []model.PersistenceItem {
	var out []model.PersistenceItem

	// 1. netsh portproxy 端口转发（常用于内网穿透/隐蔽转发 T1090）
	if o, e := exec.Command("netsh", "interface", "portproxy", "show", "all").CombinedOutput(); e == nil {
		for _, ln := range strings.Split(string(o), "\n") {
			f := strings.Fields(strings.TrimSpace(ln))
			if len(f) >= 4 && net.ParseIP(f[0]) != nil && allDigits(f[1]) && allDigits(f[3]) {
				it := shared.NewPersistItem("端口转发(portproxy)", f[0]+":"+f[1]+" -> "+f[2]+":"+f[3], "netsh portproxy 转发规则", "netsh portproxy", "")
				out = append(out, shared.BumpPersistence(it, 60, "端口转发(portproxy)可做隐蔽转发/内网穿透 T1090"))
			}
		}
	}

	// 2. hosts 文件篡改（屏蔽杀软/更新，或把域名指向恶意 IP）
	if d, e := os.ReadFile(`C:\Windows\System32\drivers\etc\hosts`); e == nil {
		for _, ln := range strings.Split(string(d), "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			f := strings.Fields(t)
			if len(f) < 2 || net.ParseIP(f[0]) == nil {
				continue
			}
			ip, host := f[0], strings.ToLower(f[1])
			if host == "localhost" {
				continue
			}
			score, reason := 25, "hosts 自定义域名映射"
			if hit, ok := shared.MatchAny(host, hostsAVKeywords); ok {
				score, reason = 65, "hosts 屏蔽杀软/更新域名: "+hit+"（恶意软件常见手法）"
			} else if pip := net.ParseIP(ip); pip != nil && !pip.IsLoopback() && !pip.IsUnspecified() {
				score, reason = 45, "hosts 将域名指向外部 IP（可能流量劫持/钓鱼）"
			}
			it := shared.NewPersistItem("hosts 篡改", f[1], ip+" -> "+f[1], "hosts", "")
			out = append(out, shared.BumpPersistence(it, score, reason))
		}
	}

	// 3. 系统代理 / PAC（AutoConfigURL 可远程劫持全部流量）
	if k, e := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.READ); e == nil {
		if pac, _, e2 := k.GetStringValue("AutoConfigURL"); e2 == nil && pac != "" {
			it := shared.NewPersistItem("系统代理/PAC", "AutoConfigURL", "PAC: "+pac, "Internet Settings", "")
			out = append(out, shared.BumpPersistence(it, 55, "配置了 PAC 自动代理脚本，可远程劫持/重定向全部 HTTP 流量 T1090"))
		}
		if en, _, e3 := k.GetIntegerValue("ProxyEnable"); e3 == nil && en == 1 {
			ps, _, _ := k.GetStringValue("ProxyServer")
			if ps != "" {
				it := shared.NewPersistItem("系统代理/PAC", "ProxyServer", "代理: "+ps, "Internet Settings", "")
				out = append(out, shared.BumpPersistence(it, 25, "启用了系统代理，留意是否为非预期的中间人代理"))
			}
		}
		k.Close()
	}

	// 4. 防火墙入站放行：程序路径落在可疑目录的 Allow/Inbound 规则
	body := `$ErrorActionPreference='SilentlyContinue'
$out=New-Object System.Collections.ArrayList
foreach($r in Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow){
  $a=$r | Get-NetFirewallApplicationFilter
  $p=[string]$a.Program
  if($p -and $p -ne 'Any'){
    $lp=$p.ToLower()
    if($lp -match '\\temp\\|\\appdata\\|\\programdata\\|\\users\\public\\|\\downloads\\|\\windows\\temp\\'){
      [void]$out.Add(@{name=[string]$r.DisplayName; prog=$p})
    }
  }
}
$json=$out | ConvertTo-Json -Compress -Depth 4`
	if data := shared.PSRunJSON(body, 90*time.Second); len(data) > 0 {
		var rows []struct {
			Name string `json:"name"`
			Prog string `json:"prog"`
		}
		if json.Unmarshal(shared.JSONArrayBytes(data), &rows) == nil {
			for _, r := range rows {
				it := shared.NewPersistItem("防火墙入站放行", r.Name, "放行程序: "+r.Prog, "Windows Firewall", "")
				out = append(out, shared.BumpPersistence(it, 50, "防火墙为可疑目录程序开放了入站放行（可能是后门监听）"))
			}
		}
	}

	return out
}
