//go:build windows

package shared

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// psRunJSON 运行一段 PowerShell 脚本并取回其 JSON 结果（调用方脚本须把最终 JSON 串放入变量 $json）。
//
// 结果以「无 BOM 的 UTF-8」写入临时文件再读回，而非走 stdout——因为 PowerShell 默认按系统 OEM
// 代码页（中文 Windows 为 GBK）输出 stdout，被 Go 当 UTF-8 读取会把中文（如事件消息、账号描述）
// 变成乱码。写文件用 .NET UTF8Encoding($false) 明确编码，彻底绕开控制台/管道编码问题。
func PSRunJSON(body string, timeout time.Duration, env ...string) []byte {
	return runPSJSON(body, timeout, false, env)
}

// psRunJSONStdin 经标准输入传递脚本，用于超过命令行长度上限 (32767) 的脚本。
func PSRunJSONStdin(body string, timeout time.Duration) []byte {
	return runPSJSON(body, timeout, true, nil)
}

func runPSJSON(body string, timeout time.Duration, stdin bool, env []string) []byte {
	tmp, err := os.CreateTemp("", "guardian-ps-*.json")
	if err != nil {
		return nil
	}
	outPath := tmp.Name()
	tmp.Close()
	defer os.Remove(outPath)

	// 单引号 PowerShell 字符串中反斜杠为字面量，临时路径不含单引号，可安全内插。
	script := body + "\n" +
		"if([string]::IsNullOrWhiteSpace($json) -or $json -eq 'null'){ $json = '[]' }\n" +
		"[System.IO.File]::WriteAllText('" + outPath + "', $json, (New-Object System.Text.UTF8Encoding $false))"

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command := script
	if stdin {
		command = ". ([ScriptBlock]::Create([IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.Encoding]::UTF8).ReadToEnd()))"
	}
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", command)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin {
		cmd.Stdin = strings.NewReader(script)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	_ = cmd.Run()                                                                       // 结果写入临时文件，无需 stdout

	data, err := os.ReadFile(outPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	return []byte(strings.TrimSpace(strings.TrimPrefix(string(data), "\uFEFF")))
}
