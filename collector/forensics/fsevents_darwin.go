package forensics

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/model"
)

func collectFSEvents(days int, src model.SourceScope) []model.EventLogItem {
	const maxFiles, maxEvents, maxFindings = 256, 500000, 5000
	var out []model.EventLogItem
	cutoff := time.Now().AddDate(0, 0, -days)
	seen := []os.FileInfo{}
	files, events := 0, 0
	for _, dir := range []string{"/.fseventsd", "/System/Volumes/Data/.fseventsd"} {
		info, err := os.Stat(dir)
		if err != nil {
			recordFSEventError(src, dir, err)
			continue
		}
		duplicate := false
		for _, other := range seen {
			duplicate = duplicate || os.SameFile(info, other)
		}
		if duplicate {
			continue
		}
		seen = append(seen, info)
		entries, err := os.ReadDir(dir)
		if err != nil {
			recordFSEventError(src, dir, err)
			continue
		}
		type chunk struct {
			path  string
			mtime time.Time
		}
		var chunks []chunk
		for _, e := range entries {
			if e.Name() == "no_log" {
				src.Unavailable(filepath.Join(dir, e.Name()), "该卷已标记为不保留 FSEvents 日志")
			}
			if _, err := strconv.ParseUint(e.Name(), 16, 64); err != nil || len(e.Name()) != 16 {
				continue
			}
			full := filepath.Join(dir, e.Name())
			fi, err := e.Info()
			if err != nil {
				recordFSEventError(src, full, err)
				continue
			}
			if !fi.Mode().IsRegular() || fi.ModTime().Before(cutoff) {
				continue
			}
			chunks = append(chunks, chunk{full, fi.ModTime()})
		}
		sort.SliceStable(chunks, func(i, j int) bool { return chunks[i].mtime.After(chunks[j].mtime) })
		matched := 0
		for _, c := range chunks {
			if files >= maxFiles || events >= maxEvents || len(out) >= maxFindings {
				src.HitLimit(dir, matched, "FSEvents 达到分片、原始记录或命中条数上限")
				break
			}
			files++
			f, err := os.Open(c.path)
			if err != nil {
				recordFSEventError(src, c.path, err)
				continue
			}
			n, err := parseFSEvents(f, maxEvents-events, func(e fsEvent) {
				if len(out) >= maxFindings {
					return
				}
				executable := false
				if e.Flags&fsEventFile != 0 && filepath.Ext(e.Path) == "" && fsEventWritableRoot(e.Path) {
					full := filepath.Clean("/" + strings.TrimPrefix(e.Path, "/"))
					if fi, err := os.Lstat(full); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 {
						executable = true
					}
				}
				if item, ok := fseventFinding(e, c.mtime.Format("2006-01-02 15:04:05"), executable); ok {
					out = append(out, item)
					matched++
				}
			})
			f.Close()
			events += n
			if errors.Is(err, errMacEventLimit) || len(out) >= maxFindings {
				src.HitLimit(dir, matched, "FSEvents 达到原始记录或命中条数上限")
				break
			}
			if err != nil {
				recordFSEventError(src, c.path, err)
				continue
			}
			src.Read(c.path, n, "")
		}
		src.Read(dir, len(chunks), "目录枚举成功；分片读取状态单独记录")
	}
	return out
}

func recordFSEventError(src model.SourceScope, path string, err error) {
	detail := fmt.Sprintf("FSEvents: %v", err)
	if errors.Is(err, os.ErrPermission) {
		detail += "；可能需要以 root 运行并授予终端完全磁盘访问权限"
	}
	if !src.RecordFileErr(path, err, detail) {
		src.Unavailable(path, detail)
	}
}
