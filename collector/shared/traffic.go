package shared

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
)

const WebFloodReasonPrefix = "L7 CC/DDoS："
const CloudBulkReadCategory = "对象存储批量 GetObject"
const USBWriteCategory = "USB 可移动存储写入"

const (
	StageCommandPrefix  = "数据归集命令："
	UploadCommandPrefix = "外部传输命令："
	FloodCommandPrefix  = "洪泛工具命令："
)

func WebFloodReason(reasons []string) string {
	for _, reason := range reasons {
		if strings.HasPrefix(reason, WebFloodReasonPrefix) {
			return reason
		}
	}
	return ""
}

func StagedDataFile(name string) (stage, sensitive bool) {
	p := path.Clean(strings.ToLower(strings.ReplaceAll(name, "\\", "/")))
	dir := "/" + strings.Trim(path.Dir(p), "/") + "/"
	if !strings.HasPrefix(p, "/") && !(len(p) > 2 && p[1:3] == ":/") {
		return false, false
	}
	if !strings.HasPrefix(dir, "/tmp/") && !strings.HasPrefix(dir, "/var/tmp/") &&
		!strings.HasPrefix(dir, "/dev/shm/") && !strings.HasPrefix(dir, "/run/shm/") &&
		!strings.Contains(dir, "/appdata/local/temp/") && !strings.Contains(dir, "/windows/temp/") &&
		!strings.Contains(dir, "/wwwroot/") && !strings.Contains(dir, "/var/www/") &&
		!strings.Contains(dir, "/htdocs/") && !strings.Contains(dir, "/webapps/") &&
		!strings.Contains(dir, "/nginx/html/") && !strings.Contains(dir, "/inetpub/") &&
		!strings.Contains(dir, "/phpstudy/www/") && !strings.Contains(dir, "/phpstudy_pro/www/") {
		return false, false
	}
	for _, ext := range []string{".sql", ".dump", ".bak", ".sql.gz"} {
		if strings.HasSuffix(p, ext) {
			return true, true
		}
	}
	for _, ext := range []string{".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.zst", ".zip", ".7z", ".rar"} {
		if strings.HasSuffix(p, ext) {
			return true, false
		}
	}
	return false, false
}

type TrafficCommand struct {
	Stage, Upload, Flood string
	Args                 []string
}

var trafficWords = regexp.MustCompile(`"[^"]*"|'[^']*'|[;&|]+|[^\s;&|"']+`)
var trafficHostname = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z][a-z0-9-]*$`)

func TrafficToolName(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(v, "\\", "/"))), ".exe")
}

func IsFloodTool(tool string) bool {
	switch TrafficToolName(tool) {
	case "hping3", "slowloris", "slowhttptest", "goldeneye", "mhddos", "loic", "hoic",
		"xerxes", "torshammer", "tsunami", "mirai", "gafgyt":
		return true
	}
	return false
}

func trafficHost(arg string) string {
	if strings.Contains(arg, "://") {
		u, err := url.Parse(arg)
		if err == nil {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(arg), ".")
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.Unmap().String()
	}
	if _, after, ok := strings.Cut(host, "@"); ok {
		host = after
	}
	if strings.HasPrefix(host, "[") {
		host, _, _ = strings.Cut(strings.TrimPrefix(host, "["), "]")
	} else {
		host, _, _ = strings.Cut(host, ":")
	}
	return host
}

func trafficExternalHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsGlobalUnicast() && IsPublicIP(ip.Unmap().String())
	}
	if !trafficHostname.MatchString(host) {
		return false
	}
	tld := host[strings.LastIndexByte(host, '.')+1:]
	switch tld {
	case "localhost", "local", "localdomain", "internal", "lan", "corp", "home", "invalid":
		return false
	}
	return true
}

func rcloneRemote(value string) bool {
	if prefix, _, ok := strings.Cut(value, ":"); ok {
		return len(prefix) > 1 && !strings.ContainsAny(prefix, "/\\")
	}
	return false
}

func trafficDropEndpoint(arg string) bool {
	u, err := url.Parse(arg)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "pastebin.com", "paste.ee", "paste.rs", "transfer.sh", "webhook.site", "hooks.slack.com":
		return true
	case "discord.com", "discordapp.com":
		return strings.HasPrefix(u.Path, "/api/webhooks/")
	}
	return false
}

func inspectTrafficArgs(words []string) TrafficCommand {
	for len(words) > 0 {
		switch TrafficToolName(words[0]) {
		case "sudo", "doas", "env", "nohup", "exec", "command":
			words = words[1:]
			continue
		}
		if strings.Contains(words[0], "=") {
			words = words[1:]
			continue
		}
		break
	}
	if len(words) == 0 {
		return TrafficCommand{}
	}
	tool, args := TrafficToolName(words[0]), words[1:]
	if len(args) > 0 && (tool == "python" || tool == "python3") {
		tool, args = strings.TrimSuffix(TrafficToolName(args[0]), ".py"), args[1:]
	}
	out := TrafficCommand{Args: args}
	if IsFloodTool(tool) {
		out.Flood = tool
	}
	if len(args) == 0 {
		return out
	}
	last := args[len(args)-1]
	for _, a := range args {
		if a == "--help" || a == "--version" {
			return TrafficCommand{}
		}
	}
	switch tool {
	case "mysqldump", "pg_dump", "mongodump":
		out.Stage = tool
	case "zip", "7z", "tar":
		for _, a := range args {
			if tool == "zip" && strings.HasSuffix(strings.ToLower(a), ".zip") ||
				tool == "7z" && args[0] == "a" ||
				tool == "tar" && (a == "--create" || strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "c") ||
					a == args[0] && strings.HasPrefix(a, "c") && strings.Contains(a, "f")) {
				out.Stage = tool
			}
		}
	case "scp", "rsync":
		if len(args) >= 2 && (strings.Contains(last, ":") || strings.Contains(last, "@")) && trafficExternalHost(trafficHost(last)) {
			out.Upload = tool
		}
	case "sftp":
		for i, arg := range args {
			if arg == "-b" && i+2 < len(args) && trafficExternalHost(trafficHost(last)) {
				out.Upload = tool
			}
		}
	case "curl", "wget":
		var upload, external, body, dropEndpoint bool
		for i, a := range args {
			switch {
			case strings.HasPrefix(a, "https://") || strings.HasPrefix(a, "http://") ||
				strings.HasPrefix(a, "ftp://") || strings.HasPrefix(a, "sftp://"):
				external = external || trafficExternalHost(trafficHost(a))
				dropEndpoint = dropEndpoint || trafficDropEndpoint(a)
			case tool == "curl":
				switch {
				case strings.HasPrefix(a, "-T"), a == "--upload-file", strings.HasPrefix(a, "--upload-file="),
					a == "-F", a == "--form", strings.HasPrefix(a, "--form="),
					strings.HasPrefix(a, "-F") && strings.Contains(a, "@"):
					upload = true
				case a == "-d", a == "--data", a == "--data-binary", a == "--data-urlencode":
					body = body || i+1 < len(args)
					upload = upload || i+1 < len(args) && strings.HasPrefix(args[i+1], "@")
				case strings.HasPrefix(a, "-d@"), strings.HasPrefix(a, "--data-binary=@"), strings.HasPrefix(a, "--data=@"):
					upload = true
				}
			case tool == "wget":
				upload = upload || a == "--post-file" || strings.HasPrefix(a, "--post-file=")
			}
		}
		if external && (upload || body && dropEndpoint) {
			out.Upload = tool
		}
	case "aws", "rclone", "ossutil", "coscmd", "obsutil", "gsutil", "azcopy":
		action := args[0]
		if tool == "aws" && len(args) > 1 && action == "s3" {
			action = args[1]
		}
		if len(args) >= 2 && (action == "cp" || action == "copy" || action == "copyto" ||
			action == "sync" || action == "move" || action == "upload" || action == "put") &&
			(strings.HasPrefix(last, "s3://") || strings.HasPrefix(last, "oss://") || strings.HasPrefix(last, "cos://") ||
				strings.HasPrefix(last, "obs://") || strings.HasPrefix(last, "gs://") ||
				tool == "azcopy" && strings.HasPrefix(last, "https://") && trafficExternalHost(trafficHost(last)) ||
				tool == "rclone" && rcloneRemote(last)) {
			out.Upload = tool
		} else if action == "upload" && tool == "coscmd" && len(args) >= 3 {
			out.Upload = tool
		}
	case "wrk", "ab", "vegeta", "hey", "siege":
		for _, a := range args {
			if ip, err := netip.ParseAddr(trafficHost(a)); err == nil && ip.IsGlobalUnicast() && IsPublicIP(ip.Unmap().String()) {
				out.Flood = tool
			}
		}
	}
	return out
}

func InspectTrafficCommands(command string) []TrafficCommand {
	if len(command) > 64*1024 {
		return nil
	}
	var out []TrafficCommand
	var words []string
	flush := func() {
		hit := inspectTrafficArgs(words)
		if hit.Stage != "" || hit.Upload != "" || hit.Flood != "" {
			out = append(out, hit)
		}
		words = nil
	}
	for _, token := range trafficWords.FindAllString(command, -1) {
		if strings.ContainsAny(token[:1], ";&|") {
			flush()
		} else {
			words = append(words, strings.Trim(token, `"'`))
		}
	}
	flush()
	return out
}

func TrafficCommandReasons(command string) []string {
	var reasons []string
	for _, hit := range InspectTrafficCommands(command) {
		for _, pair := range [][2]string{{StageCommandPrefix, hit.Stage}, {UploadCommandPrefix, hit.Upload}, {FloodCommandPrefix, hit.Flood}} {
			if pair[1] != "" {
				reasons = append(reasons, pair[0]+pair[1])
			}
		}
	}
	return reasons
}
