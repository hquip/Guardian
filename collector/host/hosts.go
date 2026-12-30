package host

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// secUpdateDomains 安全软件 / 系统更新相关域名关键词；hosts 里出现（常被改 0.0.0.0 屏蔽）=高度可疑。
var secUpdateDomains = []string{
	"windowsupdate", "update.microsoft", "microsoft.com", "msftncsi", "digicert", "verisign",
	"360.cn", "360safe", "360.com", "huorong", "kaspersky", "avast", "avira", "mcafee",
	"symantec", "norton", "bitdefender", "eset", "nod32", "qihoo", "rising", "jiangmin",
	"clamav", "virustotal", "threatbook", "qianxin", "venustech", "trendmicro", "sophos",
	"defender", "securitycenter", "live.com", "windowsdefender",
}

// CollectHostsTamper 检查 hosts 文件：屏蔽安全/更新域名、把域名重定向到公网 IP 等篡改迹象。
func CollectHostsTamper() []model.PersistenceItem {
	src := shared.SourceFor(model.DimPersistence, "hosts 篡改")
	path := "/etc/hosts"
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		path = filepath.Join(root, `System32\drivers\etc\hosts`)
	}

	if f, err := os.Open(path); err != nil {
		if !src.RecordFileErr(path, err, "") {
			src.NotFound(path, err.Error())
		}
		return nil
	} else {
		f.Close()
	}

	lines := shared.ReadTextLines(path)
	out := AnalyzeHostsLines(path, lines)
	src.Read(path, len(lines), "")
	return out
}

// AnalyzeHostsLines checks hosts mappings from a caller-supplied source.
func AnalyzeHostsLines(path string, lines []string) []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, raw := range lines {
		line := raw
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		hosts := fields[1:]
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}

		// 跳过默认的本机回环映射（localhost / 主机名）
		joined := strings.ToLower(strings.Join(hosts, " "))
		isLoopMap := parsed.IsLoopback() || parsed.IsUnspecified()
		if isLoopMap && (joined == "localhost" || strings.Contains(joined, "localhost") && len(hosts) == 1) {
			continue
		}

		item := shared.NewPersistItem("hosts篡改", strings.Join(hosts, ","), line, path, "")
		flagged := false
		if _, ok := shared.MatchAny(joined, secUpdateDomains); ok {
			if isLoopMap {
				item = shared.BumpPersistence(item, 70, "hosts 将安全软件/更新域名指向本机(0.0.0.0/127.0.0.1)，疑似屏蔽杀软/更新")
			} else {
				item = shared.BumpPersistence(item, 60, "hosts 劫持安全软件/更新域名到 "+ip)
			}
			flagged = true
		}
		if !isLoopMap && shared.IsPublicIP(ip) {
			item = shared.BumpPersistence(item, 45, "hosts 将域名重定向到公网 IP "+ip+"（疑似钓鱼/劫持）")
			flagged = true
		}
		if flagged {
			out = append(out, item)
		}
	}
	return out
}
