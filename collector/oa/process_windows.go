//go:build windows

package oa

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"guardian/collector/shared"
)

func processRoots(c *oaCheck) []string {
	const source = "Win32_Process"
	body := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$r = @(Get-CimInstance Win32_Process -Property ProcessId,ExecutablePath,CommandLine |
    Select-Object -First %d -Property ProcessId,ExecutablePath,CommandLine)
$json = ConvertTo-Json -InputObject $r -Compress
`, maxProcesses+1)
	raw := shared.PSRunJSON(body, 8*time.Second)
	var rows []struct {
		ProcessID      uint32
		ExecutablePath string
		CommandLine    string
	}
	if json.Unmarshal(raw, &rows) != nil {
		c.src.NoPermission(source, "无法读取进程路径和命令行")
		return nil
	}
	if len(rows) > maxProcesses {
		c.src.HitLimit(source, maxProcesses, "达到 OA 进程数上限")
		rows = rows[:maxProcesses]
	} else {
		c.src.Read(source, len(rows), "已检查进程安装路径")
	}
	var roots []string
	for _, row := range rows {
		if shared.ScanAborted() {
			break
		}
		if len(roots) >= maxProcessRoots {
			c.src.HitLimit("OA 运行目录", len(roots), "达到候选运行目录上限")
			break
		}
		if row.ExecutablePath == "" && row.CommandLine == "" {
			c.src.NoPermission(fmt.Sprintf("%s PID=%d", source, row.ProcessID), "进程路径及命令行不可读")
			continue
		}
		addProcessPath(&roots, row.ExecutablePath)
		args, err := windows.DecomposeCommandLine(row.CommandLine)
		if err != nil {
			c.src.NoPermission(fmt.Sprintf("%s PID=%d", source, row.ProcessID), "无法解析进程命令行")
		}
		for _, arg := range args {
			for _, value := range strings.Split(arg, ";") {
				addProcessPath(&roots, value)
			}
		}
	}
	return roots
}
