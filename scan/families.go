package scan

import (
	"regexp"
	"strings"

	"guardian/model"
)

// familyTag 恶意家族命中标记前缀（summarize 统计与前端横幅靠它识别）。
const familyTag = "疑似已知恶意家族"

// malwareFamilies 常见攻击框架 / RAT / 木马家族的稳定特征（小写子串匹配）。
// 完整、轮换的 IOC 仍建议走 -ioc / -feed 导入；这里是「开箱即用」的家族级启发。
var malwareFamilies = map[string][]string{
	"Cobalt Strike": {"beacon.dll", "beacon.x64", "\\artifact", "msagent_", "postex_ssh_", "postex_", "spawnto", "cobaltstrike", "malleable", "\\status_"},
	"Mimikatz":      {"mimikatz", "sekurlsa", "logonpasswords", "gentilkiwi", "mimilib", "lsadump", "privilege::debug", "token::elevate", "sekurlsa::"},
	"PlugX":         {"plugx", "korplug", "plug_x"},
	"Gh0st RAT":     {"gh0st", "gh0strat"},
	"Mirai/Gafgyt":  {"mirai", "gafgyt", "/dev/misc/watchdog", "busybox echo"},
	"挖矿木马":          {"xmrig", "minerd", "cpuminer", "stratum+tcp", "--donate-level", "nicehash", "randomx", "cryptonight", "supportxmr"},
	"勒索软件":          {"lockbit", "wannacry", "wncry", "conti", "ryuk", "revil", "sodinokibi", "blackcat", "alphv", "phobos", "makop", "your files have been encrypted", "readme_for_decrypt", "how_to_decrypt"},
	"远控木马":          {"njrat", "asyncrat", "quasarrat", "remcos", "darkcomet", "nanocore", "venomrat", "xworm", "warzone", "njw0rm"},
	"WebShell 管理工具": {"antsword", "behinder", "冰蝎", "godzilla", "哥斯拉", "中国菜刀", "caidao", "weevely"},
	"FRP/内网穿透":      {"frpc.ini", "frps.ini", "[common]\nserver_addr", "frp_", "ngrok ", "nps_"},
}

var contiToken = regexp.MustCompile(`(^|[^\pL\pN])conti([^\pL\pN]|$)`)
var cobaltStrikeArtifact = regexp.MustCompile(`(?:^|[\\/\s"'=])(artifact(?:32|64)?\.(?:exe|dll))(?:$|[\s"'])`)

// AnnotateFamilies 比对常见恶意家族特征，命中项升高危并标注家族名，返回命中数。
func AnnotateFamilies(res *model.ScanResult) int {
	if res == nil {
		return 0
	}
	hits := 0
	mark := func(level *model.RiskLevel, score *int, reasons *[]string, fam, where, m string) {
		*reasons = append([]string{"⚠ " + familyTag + "「" + fam + "」：" + where + "命中特征 " + m}, *reasons...)
		*score += 90
		*level = model.RiskHigh
		hits++
	}
	scan := func(level *model.RiskLevel, score *int, reasons *[]string, hay, where string) {
		low := strings.ToLower(hay)
		for fam, markers := range malwareFamilies {
			for _, m := range markers {
				switch m {
				case "conti":
					if !contiToken.MatchString(low) {
						continue
					}
				case "\\artifact":
					match := cobaltStrikeArtifact.FindStringSubmatch(low)
					if match == nil {
						continue
					}
					m = match[1]
				default:
					if !strings.Contains(low, m) {
						continue
					}
				}
				mark(level, score, reasons, fam, where, m)
				return
			}
		}
	}

	for i := range res.Processes {
		p := &res.Processes[i]
		scan(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, p.Name+" "+p.Exe+" "+p.Cmdline, "进程")
	}
	for i := range res.Persistence {
		p := &res.Persistence[i]
		scan(&p.RiskLevel, &p.RiskScore, &p.RiskReasons, p.Name+" "+p.Command+" "+p.Location, "持久化")
	}
	for i := range res.FileTimeline {
		f := &res.FileTimeline[i]
		scan(&f.RiskLevel, &f.RiskScore, &f.RiskReasons, f.Path, "落地文件")
	}
	for i := range res.CmdHistory {
		c := &res.CmdHistory[i]
		scan(&c.RiskLevel, &c.RiskScore, &c.RiskReasons, c.Command, "命令历史")
	}
	for i := range res.EventLogs {
		e := &res.EventLogs[i]
		if e.SigmaRule != nil {
			continue
		}
		scan(&e.RiskLevel, &e.RiskScore, &e.RiskReasons, e.Detail, "日志")
	}
	return hits
}
