//go:build linux

package forensics

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/rules"
)

func (e *auditEvent) observeSigma(observe rules.SigmaObserver) {
	fields := make(map[string]string, len(e.metadata)+len(e.user)+10)
	for _, row := range []map[string]string{e.metadata, e.user} {
		for k, v := range row {
			fields[k] = strings.Trim(v, "\"")
		}
	}
	for i, parts := range e.args {
		fields["a"+strconv.Itoa(i)] = strings.Join(auditValues(parts), "")
	}
	for field, val := range map[string]string{
		"image": fields["exe"], "commandline": e.command(), "processid": fields["pid"],
		"parentprocessid": fields["ppid"], "currentdirectory": e.cwd, "cwd": e.cwd, "user": fields["acct"],
	} {
		if val != "" {
			fields[field] = val
		}
	}
	if fields["cmd"] != "" && fields["commandline"] == "" {
		fields["commandline"] = decodeAuditValue(e.user["cmd"])
	}
	event := rules.SigmaEvent{Stream: rules.SigmaAuditd, Channel: "auditd", RecordKey: e.id, Time: e.at.Format(time.RFC3339), Message: e.detail(), Fields: fields}
	if e.userType != "" {
		fields["type"] = e.userType
		observe(event)
	}
	if e.metadata != nil {
		fields["type"] = "SYSCALL"
		observe(event)
	}
	if e.exec {
		fields["type"] = "EXECVE"
		observe(event)
	}
	if e.cwd != "" {
		fields["type"] = "CWD"
		observe(event)
	}
	for _, path := range auditValues(e.paths) {
		fields["type"], fields["name"] = "PATH", path
		observe(event)
	}
}

var sigmaAuthProvider = regexp.MustCompile(`\b([A-Za-z0-9_/-]+)(?:\[[0-9]+\])?:\s`)

func observeSigmaAuth(observe rules.SigmaObserver, line, ts, channel string) {
	if observe == nil || line == "" {
		return
	}
	fields := map[string]string{}
	if p := sigmaAuthProvider.FindStringSubmatch(line); len(p) > 0 {
		fields["provider_name"] = p[1]
	}
	if id := shared.EventLoginIdentity(line); id.User != "" || id.IP.IsValid() {
		if id.User != "" {
			fields["user"] = id.User
		}
		if id.IP.IsValid() {
			fields["src_ip"], fields["sourceip"] = id.IP.String(), id.IP.String()
		}
	}
	if fields["provider_name"] == "sudo" {
		if _, command, ok := strings.Cut(line, "COMMAND="); ok {
			fields["commandline"] = command
		}
	}
	observe(rules.SigmaEvent{Stream: rules.SigmaAuth, Channel: channel, Time: ts, Message: line, Fields: fields})
}

func observeSigmaJournal(observe rules.SigmaObserver, line string) {
	if observe != nil && line != "" {
		ts, _ := parseAuthTime(line)
		observeSigmaAuth(observe, line, ts, "journald")
	}
}
