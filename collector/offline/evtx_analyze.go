package offline

import (
	"crypto/sha256"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// AnalyzeEVTX analyzes a file or recursively discovers .evtx files in a
// directory. A nonpositive days value uses Guardian's configured window, if
// any. Source counts include all decoded records, even those outside the window.
func AnalyzeEVTX(path string, days int) ([]model.EventLogItem, []model.SourceStatus) {
	events := newOfflineEVTXEvents(offlineCutoff(days))
	var sources []model.SourceStatus
	record := func(path string, count int, state model.SourceState, detail string) {
		sources = append(sources, model.SourceStatus{
			Dimension: model.DimLogAudit, Part: "离线 EVTX", Source: path, Count: count, Status: state, Detail: detail,
		})
	}
	read := func(path string) {
		result := readEVTX(path, events.add)
		if err := result.err(); err != nil {
			state := model.SourceError
			if result.count > 0 {
				state = model.SourcePartial
			}
			record(path, result.count, state, err.Error())
		} else {
			record(path, result.count, model.SourceRead, "")
		}
	}
	info, err := os.Lstat(path)
	switch {
	case err != nil:
		record(path, 0, model.SourceError, err.Error())
	case !info.IsDir():
		read(path)
	default:
		err := filepath.WalkDir(path, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				record(name, 0, model.SourceError, err.Error())
			} else if !entry.IsDir() && strings.EqualFold(filepath.Ext(name), ".evtx") {
				if entry.Type().IsRegular() {
					read(name)
				} else {
					record(name, 0, model.SourceError, "not a regular EVTX file")
				}
			}
			return nil
		})
		if err != nil {
			record(path, 0, model.SourceError, err.Error())
		} else if len(sources) == 0 {
			record(path, 0, model.SourceError, "no .evtx files found")
		}
	}

	return events.items(), sources
}

func offlineCutoff(days int) time.Time {
	if days = shared.EffectiveDays(days, 0); days > 0 {
		return time.Now().UTC().AddDate(0, 0, -days)
	}
	return time.Time{}
}

type offlineEVTXEvents struct {
	cutoff time.Time
	hosts  map[string][]forensics.WindowsLogEvent
	order  []string
	seen   map[offlineEVTXKey]struct{}
}

type offlineEVTXKey struct {
	channel, host string
	recordID      uint64
	eventID       int
	at            time.Time
	payload       [sha256.Size]byte
}

func newOfflineEVTXEvents(cutoff time.Time) *offlineEVTXEvents {
	return &offlineEVTXEvents{cutoff: cutoff, hosts: make(map[string][]forensics.WindowsLogEvent), seen: make(map[offlineEVTXKey]struct{})}
}

func (e *offlineEVTXEvents) add(event EvtxEvent) {
	if event.TimeCreated.Before(e.cutoff) || !forensics.IsOfflineWindowsEvent(event.Channel, event.EventID) {
		return
	}
	host := strings.ToUpper(strings.TrimSpace(event.Computer))
	if event.RecordID > 0 {
		if payload, err := json.Marshal([2]map[string]string{event.EventData, event.UserData}); err == nil {
			key := offlineEVTXKey{strings.ToLower(event.Channel), host, event.RecordID, event.EventID, event.TimeCreated.UTC(), sha256.Sum256(payload)}
			if _, seen := e.seen[key]; seen {
				return
			}
			e.seen[key] = struct{}{}
		}
	}
	if _, ok := e.hosts[host]; !ok {
		e.order = append(e.order, host)
	}
	e.hosts[host] = append(e.hosts[host], offlineLogEvent(event))
}

func (e *offlineEVTXEvents) items() []model.EventLogItem {
	var items []model.EventLogItem
	for _, host := range e.order {
		events := e.hosts[host]
		sort.SliceStable(events, func(i, j int) bool { return events[i].Time > events[j].Time })
		items = append(items, forensics.ScoreOfflineWindowsEvents(events, host)...)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].RiskScore != items[j].RiskScore {
			return items[i].RiskScore > items[j].RiskScore
		}
		return items[i].Time > items[j].Time
	})
	return items
}

func offlineLogEvent(e EvtxEvent) forensics.WindowsLogEvent {
	data := e.UserData
	for k, v := range e.EventData {
		data[k] = v
	}
	if e.Channel == "Microsoft-Windows-PowerShell/Operational" || e.Channel == "PowerShellCore/Operational" {
		data["_level"] = strconv.Itoa(e.Level)
		data["_len"] = strconv.Itoa(len(data["ScriptBlockText"]))
	}
	var detail []string
	if e.Computer != "" {
		detail = append(detail, "Computer="+e.Computer)
	}
	detail = append(detail, "RecordID="+strconv.FormatUint(e.RecordID, 10))
	for _, key := range []string{"ServiceName", "TaskName", "NewProcessName", "SubjectUserName", "TargetUserName"} {
		if val := data[key]; val != "" {
			detail = append(detail, key+"="+val)
		}
	}
	return forensics.WindowsLogEvent{
		Time: e.TimeCreated.UTC().Format(shared.WinLogonTimeLayout), Channel: e.Channel,
		ID: e.EventID, Provider: e.Provider, Msg: strings.Join(detail, "，"), Data: data,
	}
}
