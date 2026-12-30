package host

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"guardian/collector/shared"
	"guardian/model"
)

type remoteTunnelSignature struct {
	name    string
	tunnel  bool
	aliases []string
}

var remoteTunnelSignatures = []remoteTunnelSignature{
	{"AnyDesk", false, []string{"anydesk"}},
	{"ToDesk", false, []string{"todesk", "todesk_service", "todeskservice", "todesk_host"}},
	{"向日葵 / Sunlogin", false, []string{"向日葵", "sunlogin", "sunloginclient", "sunloginservice", "sunloginsvc", "sunloginremote", "oray", "oraysunloginremote"}},
	{"RustDesk", false, []string{"rustdesk"}},
	{"TeamViewer", false, []string{"teamviewer", "teamviewer_service", "teamviewer_host", "teamviewerqs", "teamviewer_service64"}},
	{"frp", true, []string{"frp", "frpc", "frps"}},
	{"chisel", true, []string{"chisel"}},
	{"ngrok", true, []string{"ngrok"}},
	{"nps", true, []string{"nps", "npc"}},
	{"ligolo", true, []string{"ligolo", "ligolo_ng"}},
}

func remoteToolWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r)
}

func remoteToolMatch(s, alias string) bool {
	for start := 0; start < len(s); {
		i := strings.Index(s[start:], alias)
		if i < 0 {
			break
		}
		i += start
		left, _ := utf8.DecodeLastRuneInString(s[:i])
		tail := s[i+len(alias):]
		right, _ := utf8.DecodeRuneInString(tail)
		versioned := len(tail) > 1 && tail[0] == '_' && tail[1] >= '0' && tail[1] <= '9'
		if !remoteToolWord(left) && (!remoteToolWord(right) || versioned) {
			return true
		}
		start = i + len(alias)
	}
	return false
}

type remoteTunnelRecord struct {
	Kind, Name, Path, Location, User string
}

func winServiceImage(command string) string {
	command = strings.TrimSpace(command)
	if strings.HasPrefix(command, `"`) {
		image, _, _ := strings.Cut(command[1:], `"`)
		return image
	}
	if i := strings.Index(strings.ToLower(command), ".exe"); i >= 0 {
		tail := command[i+4:]
		if tail == "" || strings.HasPrefix(tail, " ") || strings.HasPrefix(tail, "\t") {
			return command[:i+4]
		}
	}
	if parts := strings.Fields(command); len(parts) > 0 {
		return parts[0]
	}
	return ""
}

func scoreRemoteTunnelRecords(rows []remoteTunnelRecord) []model.PersistenceItem {
	var out []model.PersistenceItem
	seen := make(map[[5]string]bool)
	for _, row := range rows {
		var label string
		var score int
		switch row.Kind {
		case "process":
			label, score = "运行进程", 40
		case "service":
			label, score = "Windows 服务", 45
		case "install":
			label, score = "安装目录或配置", 25
		default:
			continue
		}
		p := row.Path
		if row.Kind == "service" {
			p = winServiceImage(p)
		}
		haystack := strings.ToLower(row.Name + " " + p)
		for _, sig := range remoteTunnelSignatures {
			matched := false
			for _, alias := range sig.aliases {
				if remoteToolMatch(haystack, alias) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			key := [5]string{sig.name, row.Kind, strings.ToLower(row.Name), strings.ToLower(p), strings.ToLower(row.Location)}
			if seen[key] {
				continue
			}
			seen[key] = true
			item := model.PersistenceItem{Category: "远程控制工具", Name: sig.name + " / " + row.Name, Command: p, Location: row.Location, User: row.User}
			var risk shared.RiskAccumulator
			risk.Add(score, label+"中发现 "+sig.name+"，需核对授权")
			if sig.tunnel {
				item.Category = "隧道工具"
				risk.Add(20, "工具可用于建立网络隧道")
			}
			item.RiskLevel, item.RiskScore, item.RiskReasons = risk.Result()
			out = append(out, item)
		}
	}
	return out
}
