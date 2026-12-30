//go:build linux

package memshell

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"guardian/model"
)

func inspectPHPScriptFD(pid int32) (runtimeEvidence, bool) {
	return readPHPScriptFD(fmt.Sprintf("/proc/%d/fd", pid))
}

func readPHPScriptFD(dir string) (e runtimeEvidence, deleted bool) {
	f, err := os.Open(dir)
	if err != nil {
		return runtimeEvidence{state: model.SourceNoPermission, detail: err.Error()}, false
	}
	defer f.Close()
	e.state = model.SourceRead
	seen := map[string]bool{}
	const maxFD = 8192
	for checked := 0; checked < maxFD; {
		entries, err := f.Readdirnames(min(128, maxFD-checked))
		for _, name := range entries {
			target, readErr := os.Readlink(filepath.Join(dir, name))
			if readErr != nil {
				if !errors.Is(readErr, os.ErrNotExist) {
					e.state, e.detail = model.SourceNoPermission, readErr.Error()
				}
				continue
			}
			hit, unlinked := phpScriptFD(target)
			deleted = deleted || unlinked
			if hit != "" && !seen[hit] {
				if len(e.hits) == 64 {
					e.state, e.detail = model.SourceHitLimit, "可疑脚本描述符超过 64 条"
					return
				}
				seen[hit] = true
				e.hits = append(e.hits, hit)
			}
		}
		checked += len(entries)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			e.state, e.detail = model.SourceNoPermission, err.Error()
			return
		}
	}
	e.state, e.detail = model.SourceHitLimit, "已检查 8192 个文件描述符，未确认是否还有更多描述符"
	return
}
