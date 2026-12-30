package offline

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

// DiskAnalysisResult contains the evidence recovered from readable partitions.
type DiskAnalysisResult struct {
	Partitions   []DiskPartition          `json:"partitions"`
	Accounts     []model.AccountItem      `json:"accounts"`
	Persistence  []model.PersistenceItem  `json:"persistence"`
	CmdHistory   []model.CmdHistoryItem   `json:"cmdHistory"`
	EventLogs    []model.EventLogItem     `json:"eventLogs"`
	FileTimeline []model.FileTimelineItem `json:"fileTimeline"`
	Findings     []model.Finding          `json:"findings"`
}

// AnalyzeDiskImage reads a regular raw disk or volume image without mounting
// it. days scopes dated logs and history; when no window is configured, recent
// NTFS files use Guardian's normal forensic window.
func AnalyzeDiskImage(path string, days int) (out DiskAnalysisResult, sources []model.SourceStatus) {
	record := func(name, dimension string, count int, err error) {
		sources = append(sources, diskStatus(name, dimension, count, diskSourceState(err, count), err))
	}
	info, err := os.Stat(path)
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular disk image")
	}
	if err != nil {
		record(path, model.DimFileTimeline, 0, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		record(path, model.DimFileTimeline, 0, err)
		return
	}
	defer f.Close()
	info, err = f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular disk image")
	}
	if err != nil {
		record(path, model.DimFileTimeline, 0, err)
		return
	}
	out.Partitions, err = diskPartitions(f, info.Size())
	record(path, model.DimFileTimeline, len(out.Partitions), err)

	now := time.Now()
	var cutoff time.Time
	if days = shared.EffectiveDays(days, 0); days > 0 {
		cutoff = now.AddDate(0, 0, -days)
	}
	recent := now.AddDate(0, 0, -shared.NormDays(days))
	for i := range out.Partitions {
		part := &out.Partitions[i]
		name := fmt.Sprintf("%s#partition%d", path, part.Index)
		volume := io.NewSectionReader(f, part.Offset, part.Size)
		if part.Filesystem == "" {
			part.Filesystem, err = diskFilesystem(volume, part.Size)
			if err != nil {
				record(name, model.DimFileTimeline, 0, err)
				continue
			}
		}
		var evidence DiskAnalysisResult
		switch part.Filesystem {
		case "ntfs":
			var count int
			evidence.FileTimeline, count, err = analyzeNTFS(volume, part.Size, recent)
			record(name, model.DimFileTimeline, count, err)
		case "ext":
			ext, err := openExt(volume, part.Size)
			if err != nil {
				record(name, model.DimFileTimeline, 0, err)
				continue
			}
			if ext.incompat&(0x40|0x80) != 0 {
				part.Filesystem = "ext4"
			} else if ext.compat&4 != 0 {
				part.Filesystem = "ext3"
			} else {
				part.Filesystem = "ext2"
			}
			a := linuxArtifacts{volume: ext, source: name, part: "离线磁盘"}
			a.analyze(cutoff, &evidence)
			state := model.SourceRead
			var detail error
			if a.failures+a.unsupported > 0 {
				switch {
				case a.read > 0:
					state = model.SourcePartial
				case a.failures > 0:
					state = model.SourceError
				default:
					state = model.SourceFormatUnsupported
				}
				detail = fmt.Errorf("%d failed or partial artifact sources, %d unsupported", a.failures, a.unsupported)
			}
			if ext.incompat&4 != 0 {
				if state == model.SourceRead {
					state = model.SourcePartial
				}
				detail = errors.Join(detail, errors.New("ext journal recovery needed; analyzed on-disk data without replay"))
			}
			sources = append(sources, diskStatus(name, model.DimFileTimeline, a.read, state, detail))
			sources = append(sources, a.sources...)
		default:
			fs := part.Filesystem
			if fs == "" {
				fs = "unknown"
			}
			record(name, model.DimFileTimeline, 0, fmt.Errorf("%w: %s partition", errDiskUnsupported, fs))
		}
		out.Findings = append(out.Findings, diskFindings(name, evidence)...)
		out.Accounts = append(out.Accounts, evidence.Accounts...)
		out.Persistence = append(out.Persistence, evidence.Persistence...)
		out.CmdHistory = append(out.CmdHistory, evidence.CmdHistory...)
		out.EventLogs = append(out.EventLogs, evidence.EventLogs...)
		out.FileTimeline = append(out.FileTimeline, evidence.FileTimeline...)
	}
	sort.SliceStable(out.Findings, func(i, j int) bool { return out.Findings[i].RiskScore > out.Findings[j].RiskScore })
	return
}

func diskStatus(source, dimension string, count int, state model.SourceState, err error) model.SourceStatus {
	item := model.SourceStatus{Source: source, Dimension: dimension, Part: "离线磁盘", Count: count, Status: state}
	if err != nil {
		item.Detail = err.Error()
	}
	return item
}

func diskFindings(source string, evidence DiskAnalysisResult) []model.Finding {
	var out []model.Finding
	add := func(category, title, source string, level model.RiskLevel, score int, reasons []string) {
		if level == model.RiskHigh {
			out = append(out, model.Finding{Category: category, Title: title, Source: source, RiskLevel: level, RiskScore: score, RiskReasons: reasons})
		}
	}
	for _, row := range evidence.Accounts {
		add(model.DimAccounts, row.Username, source+":/etc/passwd", row.RiskLevel, row.RiskScore, row.RiskReasons)
	}
	for _, row := range evidence.Persistence {
		add(model.DimPersistence, row.Category+": "+row.Name, row.Location, row.RiskLevel, row.RiskScore, row.RiskReasons)
	}
	for _, row := range evidence.CmdHistory {
		add(model.DimCmdHistory, row.User+" ("+row.Shell+")", row.Source, row.RiskLevel, row.RiskScore, row.RiskReasons)
	}
	for _, row := range evidence.EventLogs {
		add(model.DimLogAudit, row.Category, source, row.RiskLevel, row.RiskScore, row.RiskReasons)
	}
	for _, row := range evidence.FileTimeline {
		add(model.DimFileTimeline, row.Name, source+":"+row.Path, row.RiskLevel, row.RiskScore, row.RiskReasons)
	}
	return out
}
