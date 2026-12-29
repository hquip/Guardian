package collector

import (
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// jvmAgentJar 内置的 JVM 内存马检测 agent（编译自 jvmagent/GuardianMemShellAgent.java）。
// agent 在目标 JVM 内枚举无磁盘来源的 Filter/Servlet/Listener/Valve = 动态注入的内存马。
//
//go:embed jvmagent/agent.jar
var jvmAgentJar []byte

var jvmAttachOn atomic.Bool

// SetJVMAttach 开关 Option B（JVM-attach 深度内存马检测）。默认关：它会向目标 JVM 注入 agent，
// 属侵入式操作，仅在确需深查 Java 内存马时由 -jvm-attach 显式开启。
func SetJVMAttach(on bool) { jvmAttachOn.Store(on) }

// isJVMProc 仅 JVM 进程可 attach（排除 w3wp/php 等非 JVM 载体）。
func isJVMProc(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"java", "javaw", "jsvc", "tomcat", "catalina", "weblogic", "jboss", "wildfly"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func prepareJVMScanFiles() (jar, output string, err error) {
	dir, err := os.MkdirTemp("", "guardian-jvm-*")
	if err != nil {
		return "", "", err
	}
	jar, err = createMemShellTempFile(dir, "agent-*.jar", jvmAgentJar)
	if err == nil {
		output, err = createMemShellTempFile(dir, "result-*.json", nil)
	}
	if err == nil {
		err = os.Chmod(jar, 0o644)
	}
	if err == nil {
		err = os.Chmod(dir, 0o711)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return "", "", err
	}
	return jar, output, nil
}

func createMemShellTempFile(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return f.Name(), nil
}

// jvmAttachScan 用 Attach API 把 agent 注入目标 JVM，枚举「无磁盘 class 来源」的 Filter/Servlet
// (= 运行时动态注入的内存马，与是否加密无关)。仅在 -jvm-attach 开启且能定位 JDK 时执行；
// 任何失败都静默返回 nil（不影响主扫描）。
func jvmAttachScan(pid int32) []string {
	if !jvmAttachOn.Load() || len(jvmAgentJar) == 0 {
		return nil
	}
	java, tools := locateJavaTools()
	if java == "" {
		return nil
	}
	jarPath, outPath, err := prepareJVMScanFiles()
	if err != nil {
		return nil
	}
	defer os.RemoveAll(filepath.Dir(jarPath))
	if err := setJVMOutputOwner(pid, outPath); err != nil {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cp := jarPath
	if tools != "" {
		cp += string(os.PathListSeparator) + tools
	}
	cmd := exec.CommandContext(ctx, java, "-cp", cp, "GuardianMemShellAgent", strconv.Itoa(int(pid)), outPath)
	_ = cmd.Run() // 结果以 outPath 文件为准

	data, err := os.ReadFile(outPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	var arr []struct {
		Class  string `json:"class"`
		Kind   string `json:"kind"`
		Loader string `json:"loader"`
	}
	if json.Unmarshal(data, &arr) != nil {
		return nil
	}
	var out []string
	for _, e := range arr {
		out = append(out, e.Kind+" 动态注入(无磁盘 class): "+e.Class)
	}
	return out
}

// locateJavaTools 只从 Guardian 的 JAVA_HOME 和 PATH 定位 JDK。
func locateJavaTools() (java, tools string) {
	if home := os.Getenv("JAVA_HOME"); filepath.IsAbs(home) {
		if java, tools := javaToolsAt(filepath.Join(home, "bin", javaName()), home); java != "" {
			return java, tools
		}
	}
	if p, err := exec.LookPath(javaName()); err == nil && filepath.IsAbs(p) {
		if java, tools := javaToolsAt(p, filepath.Dir(filepath.Dir(p))); java != "" {
			return java, tools
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return javaToolsAt(resolved, filepath.Dir(filepath.Dir(resolved)))
		}
	}
	return "", ""
}

func javaToolsAt(java, home string) (string, string) {
	if st, err := os.Stat(java); err != nil || !trustedJavaFile(st) {
		return "", ""
	}
	tools := filepath.Join(home, "lib", "tools.jar")
	if st, err := os.Stat(tools); err == nil {
		if trustedJavaFile(st) {
			return java, tools
		}
		return "", ""
	} else if !os.IsNotExist(err) {
		return "", ""
	}
	jmod := filepath.Join(home, "jmods", "jdk.attach.jmod")
	if st, err := os.Stat(jmod); err == nil && trustedJavaFile(st) {
		return java, ""
	}
	release := filepath.Join(home, "release")
	if st, err := os.Stat(release); err == nil && trustedJavaFile(st) {
		if data, err := os.ReadFile(release); err == nil {
			for line := range strings.SplitSeq(string(data), "\n") {
				modules, ok := strings.CutPrefix(strings.TrimSpace(line), `MODULES="`)
				if !ok {
					continue
				}
				modules, ok = strings.CutSuffix(modules, `"`)
				if ok {
					for _, module := range strings.Fields(modules) {
						if module == "jdk.attach" {
							return java, ""
						}
					}
				}
			}
		}
	}
	return "", ""
}

func javaName() string {
	if runtime.GOOS == "windows" {
		return "java.exe"
	}
	return "java"
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
