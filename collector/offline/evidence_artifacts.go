package offline

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"path"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/memshell"
	ioc "guardian/ioc/indicators"
	"guardian/model"
)

func (a *evidenceAnalysis) linuxArtifacts(names []string, cutoff time.Time) DiskAnalysisResult {
	var result DiskAnalysisResult
	isLinux := false
	for _, full := range names {
		if short, ok := strings.CutPrefix(full, a.prefix); ok {
			if strings.HasPrefix(short, "etc/") || strings.HasPrefix(short, "root/") ||
				strings.HasPrefix(short, "home/") || strings.HasPrefix(short, "var/log/") {
				isLinux = true
				break
			}
		}
	}
	if !isLinux {
		return result
	}
	reader := linuxArtifacts{
		source: a.path, part: evidencePart,
		readFile: func(name string) ([]byte, int64, error) {
			e, ok := a.archive.entries[a.prefix+strings.TrimPrefix(name, "/")]
			if !ok {
				return nil, 0, fs.ErrNotExist
			}
			b, err := e.read(maxLinuxArtifactSize)
			return b, e.mtime.Unix(), err
		},
		listChildren: func(dir string, dirsOnly bool) ([]string, error) {
			prefix := a.prefix + strings.TrimPrefix(dir, "/") + "/"
			seen := make(map[string]bool)
			var children []string
			present := false
			for _, full := range names {
				rel, ok := strings.CutPrefix(full, prefix)
				if !ok {
					continue
				}
				present = true
				child, _, isDir := strings.Cut(rel, "/")
				if isDir == dirsOnly && !seen[child] {
					seen[child] = true
					children = append(children, child)
				}
			}
			if !present {
				return nil, fs.ErrNotExist
			}
			return children, nil
		},
	}
	reader.analyze(cutoff, &result)
	a.statuses = append(a.statuses, reader.sources...)
	return result
}

func (a *evidenceAnalysis) analyzeArtifacts(names []string, days int, db *ioc.DB) {
	cutoff := offlineCutoff(days)
	result := a.linuxArtifacts(names, cutoff)
	linuxSources := make(map[string]bool, len(a.statuses))
	for _, s := range a.statuses {
		if s.Part == evidencePart {
			linuxSources[s.Source] = true
		}
	}
	evtx := newOfflineEVTXEvents(cutoff)
	rules := memshell.AllRules()
	iocs := dumpIOCPatterns(db)
	scanned := 0
	for _, full := range names {
		short, ok := strings.CutPrefix(full, a.prefix)
		if !ok {
			a.unexaminedArtifact(full)
			continue
		}
		lower := strings.ToLower(short)
		base := path.Base(lower)
		if strings.HasSuffix(base, ".evtx") {
			a.analyzeEVTXEntry(full, evtx)
			continue
		}
		if !isCollectedText(lower) {
			if short != "MANIFEST.txt" && short != "SOURCES.json" && !linuxSources[a.path+":/"+short] {
				a.unexaminedArtifact(full)
			}
			continue
		}
		data, err := a.archive.entries[full].read(maxLinuxArtifactSize)
		if err != nil {
			a.status(full, model.DimRules, len(data), diskSourceState(err, len(data)), err)
			last := bytes.LastIndexByte(data, '\n')
			data = data[:last+1]
		}
		data = collectedText(data)
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			a.unexaminedArtifact(full)
			continue
		}
		if err == nil {
			a.status(full, model.DimRules, len(data), model.SourceRead, nil)
		}
		scanned++
		source := a.path + ":" + full
		switch base {
		case "consolehost_history.txt":
			var user string
			parts := strings.Split(short, "/")
			for i := 0; i+1 < len(parts); i++ {
				if strings.EqualFold(parts[i], "Users") {
					user = parts[i+1]
					break
				}
			}
			result.CmdHistory = append(result.CmdHistory,
				forensics.AnalyzeHistoryLines(strings.Split(string(data), "\n"), source, user, "powershell", cutoff)...)
		case "hosts":
			result.Persistence = append(result.Persistence, host.AnalyzeHostsLines(source, strings.Split(string(data), "\n"))...)
		}
		if path.Ext(base) == ".reg" {
			items, commands, supported, parseErr := registryRunValues(data, source)
			if supported {
				result.Persistence = append(result.Persistence, items...)
				parseErr = errors.Join(err, parseErr)
				a.status(full, model.DimPersistence, len(items), diskSourceState(parseErr, len(items)), parseErr)
			}
			if len(commands) > 0 {
				data = append(append(data, '\n'), strings.Join(commands, "\n")...)
			}
		}
		for _, hit := range memshell.MatchCollectedText(source, data, rules) {
			a.out.RuleHits = append(a.out.RuleHits, hit)
			if hit.RiskLevel == model.RiskHigh {
				a.out.Findings = append(a.out.Findings, model.Finding{
					Category: model.DimRules, Title: hit.Rule, Source: source, RiskLevel: hit.RiskLevel,
					RiskScore: hit.RiskScore, RiskReasons: hit.RiskReasons,
				})
			}
		}
		if len(iocs) != 0 {
			lower := []byte(strings.ToLower(string(data)))
			for _, indicator := range iocs {
				if indicator.index(lower, true, err == nil) >= 0 {
					a.finding(model.DimRules, "Evidence IOC match", full, 90, "IOC:"+indicator.label)
				}
			}
		}
	}
	if scanned != 0 {
		a.status("", model.DimRules, scanned, model.SourceRead, nil)
	}
	result.EventLogs = append(result.EventLogs, evtx.items()...)
	a.out.Accounts, a.out.Persistence, a.out.CmdHistory, a.out.EventLogs = result.Accounts, result.Persistence, result.CmdHistory, result.EventLogs
	a.out.Findings = append(a.out.Findings, diskFindings(a.path, result)...)
}

func (a *evidenceAnalysis) unexaminedArtifact(name string) {
	a.status(name, "证据留存", 0, model.SourceFormatUnsupported, errors.New("entry not examined by an offline artifact analyzer"))
}

func (a *evidenceAnalysis) analyzeEVTXEntry(name string, evtx *offlineEVTXEvents) {
	entry := a.archive.entries[name]
	r, err := entry.open()
	if err != nil {
		a.status(name, model.DimLogAudit, 0, model.SourceError, err)
		return
	}
	read := readEVTXStream(r, entry.size, evtx.add)
	err = errors.Join(read.err(), r.Close())
	a.status(name, model.DimLogAudit, read.count, diskSourceState(err, read.count), err)
}

func isCollectedText(name string) bool {
	switch path.Base(name) {
	case "manifest.txt", "sources.json", "shadow", "shadow-", "gshadow", "gshadow-":
		return false
	case "consolehost_history.txt", "hosts", "auth.log", "auth.log.1", "secure", "secure.1",
		"ld.so.preload", "crontab", "rc.local", ".bash_history", ".zsh_history", "authorized_keys":
		return true
	}
	if strings.HasPrefix(name, "etc/cron.") || strings.HasPrefix(name, "var/log/audit/") {
		return true
	}
	switch path.Ext(name) {
	case ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".pl", ".php", ".log", ".reg":
		return true
	}
	return false
}

func collectedText(data []byte) []byte {
	if len(data) < 2 {
		return data
	}
	var order binary.ByteOrder
	switch {
	case data[0] == 0xff && data[1] == 0xfe:
		order = binary.LittleEndian
	case data[0] == 0xfe && data[1] == 0xff:
		order = binary.BigEndian
	default:
		return bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	}
	words := make([]uint16, (len(data)-2)/2)
	for i := range words {
		words[i] = order.Uint16(data[2+2*i:])
	}
	return []byte(string(utf16.Decode(words)))
}
