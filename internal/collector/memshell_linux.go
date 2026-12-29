//go:build linux

package collector

import (
	"bufio"
	"bytes"
	"os"
	"sort"
	"strconv"
	"strings"
)

// scanMemShell 解析 /proc/<pid>/maps 并读 /proc/<pid>/mem，匹配内存马家族签名，并统计匿名内存里的
// CAFEBABE(动态定义的 Java 类，信息量参考)。需同用户或 root 读 mem；无权限时静默跳过。
// 返回：命中标签、匿名内存动态类(CAFEBABE)计数。
// forProcMemChunks 解析 /proc/<pid>/maps + 读 /proc/<pid>/mem，分块回调 fn(chunk, 是否匿名内存)。
// 供内存马签名扫描与 YARA 内存规则共用。无权限时静默返回。
func forProcMemChunks(pid int32, fn func(buf []byte, private bool)) {
	pids := strconv.Itoa(int(pid))
	maps, err := os.Open("/proc/" + pids + "/maps")
	if err != nil {
		return
	}
	defer maps.Close()
	mem, err := os.Open("/proc/" + pids + "/mem")
	if err != nil {
		return
	}
	defer mem.Close()

	buf := make([]byte, 4*1024*1024)
	maxScan := memScanLimitBytes()
	const (
		maxRegion = uint64(128) * 1024 * 1024
		overlap   = uint64(64)
	)
	var scanned int64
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
				break
			}
			if toRead < uint64(len(buf)) {
				break
			}
			off += toRead - overlap
		}
	}
}

func scanMemShell(pid int32) ([]string, int) {
	hits := map[string]bool{}
	dyn := 0
	forProcMemChunks(pid, func(buf []byte, private bool) {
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
	return out, dyn
}

// feedProcMem 把进程内存分块喂给 YARA 内存规则累加器（-yara-mem）。
func feedProcMem(pid int32, acc *ruleMemAcc) {
	forProcMemChunks(pid, func(buf []byte, _ bool) { acc.feed(buf) })
}
