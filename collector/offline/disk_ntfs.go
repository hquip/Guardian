package offline

import (
	"container/heap"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strings"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

func analyzeNTFS(r io.ReaderAt, size int64, recent time.Time) ([]model.FileTimelineItem, int, error) {
	const maxTimeline = 20000
	var top diskTimeline
	selected := 0
	count, err := forensics.WalkNTFSVolumeMFT(r, size, func(record forensics.MFTVolumeRecord) {
		item, ok := ntfsTimelineItem(record, recent)
		if !ok {
			return
		}
		selected++
		if len(top) < maxTimeline {
			heap.Push(&top, item)
		} else if timelineCmp(item, top[0]) > 0 {
			top[0] = item
			heap.Fix(&top, 0)
		}
	})
	if selected > maxTimeline {
		err = errors.Join(err, fmt.Errorf("timeline limited to %d of %d matching NTFS records", maxTimeline, selected))
	}
	slices.SortFunc(top, func(a, b model.FileTimelineItem) int { return timelineCmp(b, a) })
	return top, count, err
}

func ntfsTimelineItem(info forensics.MFTVolumeRecord, recent time.Time) (model.FileTimelineItem, bool) {
	if info.IsDir || info.Filename == "" || info.Index < 16 {
		return model.FileTimelineItem{}, false
	}
	fullPath := strings.ReplaceAll(info.Path, "\\", "/")
	ext := strings.ToLower(path.Ext(info.Filename))
	mod := info.SIModified
	modSource := "$STANDARD_INFORMATION 修改时间"
	if mod.IsZero() {
		mod = info.FNModified
		modSource = "$FILE_NAME 修改时间"
	}
	trust, trustSource := mod, modSource
	var risk shared.RiskAccumulator
	if tool := forensics.MatchAttackTool(strings.ToLower(info.Filename)); tool != "" {
		risk.Add(75, "文件名命中攻击工具特征："+tool)
	}
	if forensics.ExecScriptExts[ext] && shared.WinEvidenceWritable(info.Path) {
		risk.Add(35, "常见可写目录中的可执行文件或脚本")
	}
	deleted := !info.InUse
	if deleted {
		risk.Add(15, "$MFT 文件记录未在用；无法据此确定删除时间")
	}
	// A creation discrepancy anchors the suspicion. An older modification
	// alone can be an ordinary copy that preserved the source's timestamps.
	createdMismatch := !info.SICreated.IsZero() && info.FNCreated.Sub(info.SICreated) > time.Hour
	modifiedMismatch := !info.SIModified.IsZero() && info.FNModified.Sub(info.SIModified) > time.Hour &&
		!info.SICreated.IsZero() && !info.FNCreated.IsZero() && info.FNCreated.After(info.SICreated)
	timestomp := createdMismatch || modifiedMismatch
	if timestomp {
		trust, trustSource = info.FNCreated, "$FILE_NAME 创建时间"
		risk.Add(60, "$STANDARD_INFORMATION 时间早于 $FILE_NAME，疑似时间戳篡改（T1070.006）；需核实复制或重命名等原因")
	}
	isRecent := !mod.IsZero() && !mod.Before(recent)
	if risk.Score == 0 && !isRecent {
		return model.FileTimelineItem{}, false
	}
	lvl, score, reasons := risk.Result()
	item := model.FileTimelineItem{
		Path: info.Path, Name: info.Filename, Dir: strings.ReplaceAll(path.Dir(fullPath), "/", "\\"),
		Ext: ext, Size: int64(min(info.Size, math.MaxInt64)), Timestomp: timestomp,
		TrustSource: trustSource, RiskLevel: lvl, RiskScore: score, RiskReasons: reasons,
	}
	if !mod.IsZero() {
		item.ModTime, item.ModUnix = mod.UTC().Format(shared.WinLogonTimeLayout), mod.Unix()
	}
	if !trust.IsZero() {
		item.TrustTime, item.TrustUnix = trust.UTC().Format(shared.WinLogonTimeLayout), trust.Unix()
	} else {
		item.TrustSource = ""
	}
	return item, true
}

type diskTimeline []model.FileTimelineItem

func (h diskTimeline) Len() int           { return len(h) }
func (h diskTimeline) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h diskTimeline) Less(i, j int) bool { return timelineCmp(h[i], h[j]) < 0 }
func (h *diskTimeline) Push(item any)     { *h = append(*h, item.(model.FileTimelineItem)) }
func (h *diskTimeline) Pop() any {
	last := len(*h) - 1
	v := (*h)[last]
	(*h)[last] = model.FileTimelineItem{}
	*h = (*h)[:last]
	return v
}

func timelineCmp(a, b model.FileTimelineItem) int {
	switch {
	case a.RiskScore != b.RiskScore:
		return a.RiskScore - b.RiskScore
	case a.TrustUnix < b.TrustUnix:
		return -1
	case a.TrustUnix > b.TrustUnix:
		return 1
	default:
		return strings.Compare(b.Path, a.Path)
	}
}
