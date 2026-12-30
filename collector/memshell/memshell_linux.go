//go:build linux

package memshell

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"guardian/model"
)

// forProcMemChunks 解析 /proc/<pid>/maps + 读 /proc/<pid>/mem，分块回调 fn(chunk, 是否匿名内存)。
// 供内存马签名扫描与 YARA 内存规则共用。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) memScanDiag {
	pids := strconv.Itoa(int(pid))
	maps, err := os.Open("/proc/" + pids + "/maps")
	if err != nil {
		return memReadOpenError(err)
	}
	defer maps.Close()
	mem, err := os.Open("/proc/" + pids + "/mem")
	if err != nil {
		return memReadOpenError(fmt.Errorf("读取进程内存需满足用户权限或 CAP_SYS_PTRACE 条件: %w", err))
	}
	defer mem.Close()

	buf := make([]byte, 4*1024*1024)
	maxScan := memScanLimitBytes()
	const (
		maxRegion = uint64(128) * 1024 * 1024
		overlap   = uint64(64)
	)
	var scanned int64
	var lastErr error
	cappedRegions := 0
	sc := bufio.NewScanner(maps)
	for sc.Scan() && scanned < maxScan {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || len(fields[1]) < 1 || fields[1][0] != 'r' {
			continue // 只扫可读区
		}
		if len(fields) >= 6 && (strings.HasPrefix(fields[5], "[vvar") || fields[5] == "[vsyscall]") {
			continue
		}
		anon := len(fields) < 6 || !strings.HasPrefix(fields[5], "/")
		rng := strings.SplitN(fields[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(rng[0], 16, 64)
		end, e2 := strconv.ParseUint(rng[1], 16, 64)
		if e1 != nil || e2 != nil || end <= start {
			continue
		}
		size := end - start
		if size > maxRegion {
			size = maxRegion
			cappedRegions++
		}
		for off := uint64(0); off < size && scanned < maxScan; {
			toRead := min(uint64(len(buf)), size-off, uint64(maxScan-scanned))
			n, e := mem.ReadAt(buf[:toRead], int64(start+off))
			if n > 0 {
				scanned += int64(n)
				fn(buf[:n], anon)
			}
			if e != nil {
				lastErr = e
				break
			}
			if toRead < uint64(len(buf)) {
				break
			}
			off += toRead - overlap
		}
	}
	if err := sc.Err(); err != nil {
		lastErr = err
	}
	return memReadResult(scanned, maxScan, cappedRegions, false, lastErr)
}

func memRuntimeEnv(pid int32) []string {
	f, err := os.Open("/proc/" + strconv.FormatInt(int64(pid), 10) + "/environ")
	if err != nil {
		return nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1024*1024))
	if err != nil {
		return nil
	}
	var env []string
	for entry := range strings.SplitSeq(string(data), "\x00") {
		if key, _, _ := strings.Cut(entry, "="); key == "NODE_OPTIONS" || key == "PYTHONSTARTUP" || key == "PYTHONPATH" {
			env = append(env, entry)
		}
	}
	return env
}

func memRuntimeModuleHits(src model.SourceScope, pid int32) []string {
	source := fmt.Sprintf("/proc/%d/maps", pid)
	f, err := os.Open(source)
	if err != nil {
		if !src.RecordFileErr(source, err, err.Error()) {
			src.NoPermission(source, err.Error())
		}
		return nil
	}
	defer f.Close()
	hits, state, detail := runtimeMappedModules(f)
	src.Record(source, state, len(hits), detail)
	return hits
}

func runtimeMappedModules(r io.Reader) ([]string, model.SourceState, string) {
	const maxBytes = 8 * 1024 * 1024
	const maxHits = 64
	limit := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(limit)
	seen := make(map[string]bool)
	var hits []string
	for sc.Scan() {
		if hit := runtimeMappedModuleLine(sc.Text()); hit != "" && !seen[hit] {
			if len(hits) == maxHits {
				return hits, model.SourceHitLimit, "可疑原生模块超过 64 条"
			}
			seen[hit] = true
			hits = append(hits, hit)
		}
	}
	if limit.N == 0 {
		return hits, model.SourceHitLimit, "进程映射超过 8 MiB"
	}
	if err := sc.Err(); err != nil {
		return hits, model.SourceNoPermission, "无法完整读取进程映射：" + err.Error()
	}
	return hits, model.SourceRead, ""
}

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
