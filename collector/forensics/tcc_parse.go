package forensics

import (
	"fmt"
	"path"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const MacTCCCategory = "macOS TCC 权限库"

func parseTCC(db *sqliteDB, location, user string) ([]model.PersistenceItem, int, bool, error) {
	rows, truncated, err := db.readTable("access", 10000)
	if err != nil {
		return nil, 0, truncated, err
	}
	var out []model.PersistenceItem
	var invalid int
	for _, row := range rows {
		if _, modern := row["auth_value"]; modern {
			if _, ok := row.Num("auth_value"); !ok {
				invalid++
				continue
			}
		} else if _, ok := row.Num("allowed"); !ok {
			invalid++
			continue
		}
		if item, ok := tccFinding(row, location, user); ok {
			out = append(out, item)
		}
	}
	if invalid > 0 {
		err = fmt.Errorf("%d 条 TCC access 记录没有可读取的授权字段", invalid)
	}
	return out, len(rows), truncated, err
}

func tccFinding(row sqliteRow, location, user string) (model.PersistenceItem, bool) {
	if _, modern := row["auth_value"]; modern {
		if n, ok := row.Num("auth_value"); !ok || n != 2 {
			return model.PersistenceItem{}, false
		}
	} else if n, ok := row.Num("allowed"); !ok || n != 1 {
		return model.PersistenceItem{}, false
	}
	service, client := row.Str("service"), row.Str("client")
	if client == "" {
		return model.PersistenceItem{}, false
	}
	score := 20
	switch service {
	case "kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility":
		score = 40
	case "kTCCServiceScreenCapture", "kTCCServiceListenEvent", "kTCCServicePostEvent",
		"kTCCServiceAppleEvents", "kTCCServiceMicrophone", "kTCCServiceCamera", "kTCCServiceSystemPolicySysAdminFiles":
	default:
		return model.PersistenceItem{}, false
	}

	clientType, _ := row.Num("client_type")
	absolute := strings.HasPrefix(client, "/")
	if clientType == 0 && !absolute && strings.HasPrefix(client, "com.apple.") {
		return model.PersistenceItem{}, false
	}
	reason := "非系统客户端拥有敏感隐私权限"
	if absolute && (shared.MacRiskyExecutionPath(client) || tccUserWritablePath(client)) {
		score, reason = 75, "敏感隐私权限授予临时、隐藏或通常可由用户写入的位置中的程序"
	}
	if absolute && tccInterpreter(path.Base(client)) {
		score, reason = 80, "敏感隐私权限授予 Shell 或脚本解释器"
	}
	detail := client
	if target := row.Str("indirect_object_identifier"); service == "kTCCServiceAppleEvents" && target != "" && target != "UNUSED" {
		detail += " → " + target
	}
	stamp, _ := row.Num("last_modified")
	return model.PersistenceItem{Category: MacTCCCategory, Name: service, Command: detail, Location: location, User: user,
		ModUnix: stamp, RiskScore: score, RiskLevel: shared.LevelFromScore(score), RiskReasons: []string{reason}}, true
}

func tccUserWritablePath(client string) bool {
	clean := strings.TrimPrefix(path.Clean(client), "/System/Volumes/Data")
	for _, root := range []string{"/Users", "/opt/homebrew", "/usr/local", "/Volumes", "/var/folders", "/private/var/folders"} {
		if strings.HasPrefix(clean, root+"/") {
			return true
		}
	}
	return false
}

func tccInterpreter(name string) bool {
	switch strings.ToLower(name) {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "osascript", "perl", "ruby", "python", "python2", "python3":
		return true
	}
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "python2.") || strings.HasPrefix(name, "python3.")
}
