//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// forProcMemChunks 解析 /proc/<pid>/maps + 读 /proc/<pid>/mem，分块回调 fn(chunk, 是否匿名内存)。
// 供内存马签名扫描与 YARA 内存规则共用，并返回本次内存读取的真实状态。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) memScanDiag {
	pids := strconv.Itoa(int(pid))
	mapsPath := "/proc/" + pids + "/maps"
	maps, err := os.Open(mapsPath)
	if err != nil {
		if st, ok := ClassifyFileErr(err); ok {
			return memScanDiag{status: st, detail: fmt.Sprintf("打开 %s 失败：%v", mapsPath, err)}
		}
		return memScanDiag{status: SourceNoPermission, detail: fmt.Sprintf("无法读取 %s：%v", mapsPath, err)}
	}
	defer maps.Close()
	memPath := "/proc/" + pids + "/mem"
	mem, err := os.Open(memPath)
	if err != nil {
		if st, ok := ClassifyFileErr(err); ok {
			return memScanDiag{status: st, detail: fmt.Sprintf("打开 %s 失败（需 root 或同用户/CAP_SYS_PTRACE）：%v", memPath, err)}
		}
		return memScanDiag{status: SourceNoPermission, detail: fmt.Sprintf("无法读取 %s：%v", memPath, err)}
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
	regionCapped := 0
	sc := bufio.NewScanner(maps)
	for sc.Scan() && scanned < maxScan {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || len(fields[1]) < 1 || fields[1][0] != 'r' {
			continue // 只扫可读区
		}
		anon := len(fields) < 6 || !strings.HasPrefix(fields[len(fields)-1], "/")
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
			regionCapped++
		}
		for off := uint64(0); off < size && scanned < maxScan; {
			toRead := uint64(len(buf))
			if off+toRead > size {
				toRead = size - off
			}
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
	if scanned >= maxScan {
		return memScanDiag{
			status: SourceHitLimit,
			bytes:  scanned,
			detail: fmt.Sprintf("已扫描 %dMB，达到单进程内存扫描上限（可用 -mem-limit 调大）", maxScan/(1024*1024)),
		}
	}
	if regionCapped > 0 {
		return memScanDiag{
			status: SourceHitLimit,
			bytes:  scanned,
			detail: fmt.Sprintf("有 %d 个内存区超过单区 128MB 上限，尾部未扫描", regionCapped),
		}
	}
	if scanned == 0 && lastErr != nil {
		if st, ok := ClassifyFileErr(lastErr); ok {
			return memScanDiag{status: st, detail: fmt.Sprintf("读取 %s 失败：%v", memPath, lastErr)}
		}
		return memScanDiag{status: SourceNoPermission, detail: fmt.Sprintf("未能从 %s 读出任何可读内存页：%v", memPath, lastErr)}
	}
	return memScanDiag{status: SourceRead, bytes: scanned}
}

func scanMemShell(pid int32) ([]string, int, memScanDiag) {
	hits := map[string]bool{}
	dyn := 0
	diag := forProcMemChunks(pid, func(buf []byte, private bool) {
		for _, lbl := range searchMemShellSigs(buf) {
			hits[lbl] = true
		}
		if private {
			dyn += bytes.Count(buf, cafeMagic)
		}
	})
	out := make([]string, 0, len(hits))
	for k := range hits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, dyn, diag
}

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	_ = forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
