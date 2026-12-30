package collector

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type ebpfPID struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
}

type ebpfProgram struct {
	ID            int       `json:"id"`
	Type          string    `json:"type"`
	Name          string    `json:"name"`
	Tag           string    `json:"tag"`
	GPLCompatible *bool     `json:"gpl_compatible"`
	UID           *int      `json:"uid"`
	PIDs          []ebpfPID `json:"pids"`
}

func parseEbpfJSON(body string) ([]ebpfProgram, error) {
	var programs []ebpfProgram
	if err := json.Unmarshal([]byte(body), &programs); err != nil {
		return nil, err
	}
	for _, p := range programs {
		if p.ID <= 0 || p.Type == "" {
			return nil, fmt.Errorf("invalid eBPF program ID/type")
		}
	}
	return programs, nil
}

func parseEbpfText(body string) []ebpfProgram {
	var out []ebpfProgram
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if stem, ok := strings.CutSuffix(f[0], ":"); ok {
			if id, err := strconv.Atoi(stem); err == nil && id > 0 && len(f) >= 2 {
				out = append(out, ebpfProgram{ID: id, Type: f[1]})
				p := &out[len(out)-1]
				for i := 2; i < len(f); i++ {
					switch f[i] {
					case "name", "tag":
						if i+1 < len(f) {
							i++
							if f[i-1] == "name" {
								p.Name = f[i]
							} else {
								p.Tag = f[i]
							}
						}
					case "gpl":
						compatible := true
						p.GPLCompatible = &compatible
					}
				}
				continue
			}
		}
		if len(out) == 0 {
			continue
		}
		p := &out[len(out)-1]
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "uid" {
				if uid, err := strconv.Atoi(f[i+1]); err == nil {
					p.UID = &uid
				}
			}
		}
		if rest, ok := strings.CutPrefix(line, "pids"); ok {
			for _, token := range strings.Fields(strings.TrimSpace(rest)) {
				comm, pidText, ok := strings.Cut(strings.TrimSuffix(token, ")"), "(")
				if pid, err := strconv.Atoi(pidText); ok && err == nil && pid > 0 {
					p.PIDs = append(p.PIDs, ebpfPID{PID: pid, Comm: comm})
				}
			}
		}
	}
	return out
}

func baselineEbpfName(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"systemd", "sd_", "cilium", "calico", "falco", "kube", "docker", "containerd", "wireguard", "bpfilter"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func (p ebpfProgram) highRiskHook() bool {
	switch p.Type {
	case "kprobe", "kretprobe", "fentry", "fexit", "tracepoint", "raw_tracepoint", "raw_tracepoint_writable", "lsm", "xdp", "tracing":
		return true
	}
	return false
}

func ebpfFDIdentity(body string) (id int, tag string) {
	for line := range strings.SplitSeq(body, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "prog_id":
			id, _ = strconv.Atoi(strings.TrimSpace(value))
		case "prog_tag":
			tag = strings.TrimSpace(value)
		}
	}
	return id, tag
}

func ebpfOwnerRisk(exe string) string {
	if strings.HasSuffix(exe, " (deleted)") {
		return "可执行文件已删除"
	}
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "/root/", "/run/user/"} {
		if strings.HasPrefix(exe, prefix) {
			return "从临时或用户目录执行"
		}
	}
	return ""
}

func (p ebpfProgram) describe() string {
	info := fmt.Sprintf("id=%d type=%s name=%q tag=%q", p.ID, p.Type, p.Name, p.Tag)
	if p.UID != nil {
		info += fmt.Sprintf(" uid=%d", *p.UID)
	}
	if p.GPLCompatible != nil {
		info += fmt.Sprintf(" gpl=%t", *p.GPLCompatible)
	}
	if len(p.PIDs) > 0 {
		var pids []string
		for _, pid := range p.PIDs {
			pids = append(pids, fmt.Sprintf("%d(%s)", pid.PID, pid.Comm))
		}
		info += " pids=" + strings.Join(pids, ",")
	}
	return info
}
