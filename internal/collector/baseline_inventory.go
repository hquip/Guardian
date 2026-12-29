package collector

import (
	"runtime"
	"strconv"
	"strings"
)

const (
	kernelBaselinePart   = "内核模块基线"
	serverForensicsPart  = "服务端取证补全"
	baselineReadHeader   = "# GUARDIAN_READ|"
	baselineUnreadHeader = "# GUARDIAN_UNREAD|"
	baselineNonLinux     = "# GUARDIAN_LINUX_INVENTORIES_NOT_APPLICABLE"
)

var baselineInventories = [...]struct {
	prefix, sourcePart, timeoutPart string
	sources                         []string
	absenceIsEmpty                  bool
}{
	{"KMOD", kernelBaselinePart, kernelBaselinePart, []string{"/proc/modules"}, false},
	{"EBPF", "eBPF", serverForensicsPart, []string{"bpftool -j prog show", "bpftool prog show"}, true},
	{"EBPF_PIN", "eBPF", serverForensicsPart, []string{"/sys/fs/bpf"}, true},
}

type BaselineInventoryIssue struct {
	State  string
	Detail string
}

type BaselineSnapshot struct {
	Fingerprints []string
	unread       map[string]BaselineInventoryIssue
	nonLinux     bool
}

func CaptureBaseline(r *ScanResult) BaselineSnapshot {
	hostOS := r.Host.OS
	if hostOS == "" {
		hostOS = runtime.GOOS
	}
	if hostOS != "linux" {
		return BaselineSnapshot{Fingerprints: BaselineFingerprints(r), nonLinux: true}
	}
	b := BaselineSnapshot{unread: make(map[string]BaselineInventoryIssue)}
	for _, inv := range baselineInventories {
		issue := BaselineInventoryIssue{"未采集", "未记录此清单的采集状态"}
		for _, src := range r.Sources {
			if src.Dimension != DimPersistence || src.Part != inv.sourcePart {
				continue
			}
			for _, source := range inv.sources {
				if src.Source != source {
					continue
				}
				if src.Status == SourceRead || (src.Status == SourceNotFound && inv.absenceIsEmpty) {
					issue = BaselineInventoryIssue{}
				} else if src.Status != "" {
					issue = BaselineInventoryIssue{string(src.Status), src.Detail}
				}
			}
		}
		for _, timeout := range r.Timeouts {
			if timeout.Dimension == DimPersistence && timeout.Part == inv.timeoutPart {
				issue = BaselineInventoryIssue{"未采集", "采集片段超时，结果未返回"}
				if timeout.Aborted {
					issue.Detail = "采集片段已中断，结果未返回"
				}
				break
			}
		}
		if issue.State != "" {
			b.unread[inv.prefix] = issue
		}
	}
	b.Fingerprints = baselineComparable(BaselineFingerprints(r), b.unread)
	return b
}

func (b BaselineSnapshot) Lines() []string {
	if b.nonLinux {
		return append([]string{baselineNonLinux}, b.Fingerprints...)
	}
	lines := make([]string, 0, len(baselineInventories)+len(b.Fingerprints))
	for _, inv := range baselineInventories {
		if issue, ok := b.unread[inv.prefix]; ok {
			lines = append(lines, baselineUnreadHeader+inv.prefix+"|"+issue.State+"|"+strconv.Quote(issue.Detail))
		} else {
			lines = append(lines, baselineReadHeader+inv.prefix)
		}
	}
	return append(lines, b.Fingerprints...)
}

func ParseBaseline(data string) BaselineSnapshot {
	b := BaselineSnapshot{unread: make(map[string]BaselineInventoryIssue)}
	read := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case line == baselineNonLinux:
			b.nonLinux = true
		case strings.HasPrefix(line, baselineReadHeader):
			read[strings.TrimPrefix(line, baselineReadHeader)] = true
		case strings.HasPrefix(line, baselineUnreadHeader):
			fields := strings.SplitN(strings.TrimPrefix(line, baselineUnreadHeader), "|", 3)
			if len(fields) == 3 && fields[1] != "" {
				detail, err := strconv.Unquote(fields[2])
				if err != nil {
					detail = fields[2]
				}
				b.unread[fields[0]] = BaselineInventoryIssue{fields[1], detail}
			}
		case line != "" && !strings.HasPrefix(line, "#"):
			b.Fingerprints = append(b.Fingerprints, line)
		}
	}
	if b.nonLinux {
		b.unread = nil
		return b
	}
	for _, inv := range baselineInventories {
		if _, ok := b.unread[inv.prefix]; !ok && !read[inv.prefix] {
			b.unread[inv.prefix] = BaselineInventoryIssue{"未知", "基线文件未记录此清单的读取状态，请重新采集可信基线"}
		}
	}
	return b
}

type BaselineInventoryGap struct {
	Prefix            string
	Baseline, Current BaselineInventoryIssue
}

type BaselineComparison struct {
	Added, Removed []string
	Uncompared     []BaselineInventoryGap
}

func (b BaselineSnapshot) UnreadInventories() []BaselineInventoryGap {
	var out []BaselineInventoryGap
	for _, inv := range baselineInventories {
		if issue, ok := b.unread[inv.prefix]; ok {
			out = append(out, BaselineInventoryGap{Prefix: inv.prefix, Baseline: issue})
		}
	}
	return out
}

func CompareBaselines(saved, current BaselineSnapshot) BaselineComparison {
	var result BaselineComparison
	blocked := make(map[string]BaselineInventoryIssue)
	for _, inv := range baselineInventories {
		if saved.nonLinux && current.nonLinux {
			break
		}
		old, now := saved.unread[inv.prefix], current.unread[inv.prefix]
		if saved.nonLinux {
			old = BaselineInventoryIssue{State: "不适用", Detail: "此清单仅适用于 Linux"}
		}
		if current.nonLinux {
			now = BaselineInventoryIssue{State: "不适用", Detail: "此清单仅适用于 Linux"}
		}
		if old.State != "" || now.State != "" {
			result.Uncompared = append(result.Uncompared, BaselineInventoryGap{inv.prefix, old, now})
			blocked[inv.prefix] = BaselineInventoryIssue{}
		}
	}
	result.Added, result.Removed = DiffBaseline(baselineComparable(saved.Fingerprints, blocked), baselineComparable(current.Fingerprints, blocked))
	return result
}

func baselineComparable(fingerprints []string, blocked map[string]BaselineInventoryIssue) []string {
	if len(blocked) == 0 {
		return fingerprints
	}
	out := make([]string, 0, len(fingerprints))
	_, programsBlocked := blocked["EBPF"]
	_, pinsBlocked := blocked["EBPF_PIN"]
	for _, fp := range fingerprints {
		if (programsBlocked || pinsBlocked) && strings.HasPrefix(fp, ebpfPersistencePrefix) {
			continue
		}
		prefix, _, _ := strings.Cut(fp, "|")
		if _, skip := blocked[prefix]; !skip {
			out = append(out, fp)
		}
	}
	return out
}
