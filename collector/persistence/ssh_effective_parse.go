package persistence

import "strings"

func sshKV(line string) (key, val string) {
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		return strings.TrimSpace(line[:i]), strings.TrimSpace(strings.TrimLeft(line[i:], " \t="))
	}
	return line, ""
}

type sshEffectiveSetting struct {
	key, value string
}

func parseSSHDEffectiveConfig(text string) []sshEffectiveSetting {
	var out []sshEffectiveSetting
	for _, line := range strings.Split(text, "\n") {
		key, value := sshKV(strings.TrimSpace(line))
		key = strings.ToLower(key)
		if value == "" {
			continue
		}
		switch key {
		case "permitrootlogin", "permitemptypasswords", "passwordauthentication", "authorizedkeysfile",
			"authorizedkeyscommand", "forcecommand", "permittunnel", "allowtcpforwarding", "gatewayports",
			"usepam", "port", "subsystem":
			out = append(out, sshEffectiveSetting{key, value})
		}
	}
	return out
}

func nonstandardSSHKeyFiles(value string) bool {
	for _, path := range strings.Fields(value) {
		switch strings.Trim(path, "\"") {
		case "none", ".ssh/authorized_keys", ".ssh/authorized_keys2", "%h/.ssh/authorized_keys", "%h/.ssh/authorized_keys2":
		default:
			return true
		}
	}
	return false
}

func nonstandardSSHSubsystem(value string) bool {
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return false
	}
	if len(fields) < 2 || fields[0] != "sftp" {
		return true
	}
	switch fields[1] {
	case "internal-sftp", "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server":
		return false
	}
	return true
}
