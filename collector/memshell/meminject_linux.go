//go:build linux

package memshell

import (
	"os"
	"strconv"
	"strings"
)

// scanMemAnomaly 解析 /proc/<pid>/maps，检测进程注入 / 内存马的内存特征：
//   - 私有可执行的匿名内存（无文件背书）中出现 ELF/PE 镜像头：反射加载 / 手动映射注入（低误报，主信号）；
//   - RWX（同时可写可执行的私有内存）：注入/内存马特征，但部分 JIT 运行时亦可能（次信号）。
//
// 读取 /proc/<pid>/mem 校验镜像头需相应权限（同用户或 root）；无权限时退化为只看 RWX。
func ScanMemoryAnomalies(pid int32) ([]string, int) {
	pids := strconv.Itoa(int(pid))
	data, err := os.ReadFile("/proc/" + pids + "/maps")
	if err != nil || len(data) == 0 {
		return nil, 0
	}
	memf, _ := os.Open("/proc/" + pids + "/mem")
	if memf != nil {
		defer memf.Close()
	}

	rwx, injected := 0, 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		perms := fields[1] // 形如 rwxp / r-xp
		if len(perms) < 4 || perms[2] != 'x' || perms[3] != 'p' {
			continue // 仅看私有可执行段
		}
		pathname := ""
		if len(fields) >= 6 {
			pathname = fields[5]
		}
		if perms[1] == 'w' {
			rwx++
		}
		// 匿名（无文件背书）可执行内存：校验是否被放入了 ELF/PE 镜像
		if pathname == "" && memf != nil {
			if dash := strings.IndexByte(fields[0], '-'); dash > 0 {
				if start, e := strconv.ParseUint(fields[0][:dash], 16, 64); e == nil {
					buf := make([]byte, 4)
					if n, _ := memf.ReadAt(buf, int64(start)); n >= 4 {
						elf := buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F'
						mz := buf[0] == 'M' && buf[1] == 'Z'
						if elf || mz {
							injected++
						}
					}
				}
			}
		}
	}

	var reasons []string
	score := 0
	if injected > 0 {
		score += 65
		reasons = append(reasons, "匿名可执行内存中发现 ELF/PE 镜像头，反射加载注入·内存马特征（"+strconv.Itoa(injected)+" 处）")
	}
	if rwx > 0 {
		score += 35
		reasons = append(reasons, "存在 "+strconv.Itoa(rwx)+" 处 RWX 私有可执行内存（注入/内存马特征；部分 JIT 亦可能）")
	}
	return reasons, score
}
