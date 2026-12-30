package collector

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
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

var (
	jarOnce       sync.Once
	jarPathCached string
)

func extractAgentJar() string {
	jarOnce.Do(func() {
		p := filepath.Join(os.TempDir(), "guardian-msagent.jar")
		if os.WriteFile(p, jvmAgentJar, 0o644) == nil {
			jarPathCached = p
		}
	})
	return jarPathCached
}

// jvmAttachScan 用 Attach API 把 agent 注入目标 JVM，枚举「无磁盘 class 来源」的 Filter/Servlet
// (= 运行时动态注入的内存马，与是否加密无关)。仅在 -jvm-attach 开启且能定位 java+tools.jar 时执行。
func jvmAttachScan(pid int32, javaExe string) ([]string, SourceState, string) {
	if !jvmAttachOn.Load() {
		return nil, "", ""
	}
	if len(jvmAgentJar) == 0 {
		return nil, SourceMissingDep, "内置 JVM agent.jar 为空"
	}
	java, tools := locateJavaTools(javaExe)
	if java == "" || tools == "" {
		return nil, SourceMissingDep, "未找到 JDK java 或 lib/tools.jar，无法执行 -jvm-attach"
	}
	jarPath := extractAgentJar()
	if jarPath == "" {
		return nil, SourceNoPermission, "无法在临时目录释放内置 JVM agent.jar"
	}
	outPath := filepath.Join(os.TempDir(), fmt.Sprintf("guardian-ms-%d.json", pid))
	_ = os.Remove(outPath)
	defer os.Remove(outPath)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cp := jarPath + string(os.PathListSeparator) + tools
	cmd := exec.CommandContext(ctx, java, "-cp", cp, "GuardianMemShellAgent", strconv.Itoa(int(pid)), outPath)
	runErr := cmd.Run() // 结果以 outPath 文件为准

	data, err := os.ReadFile(outPath)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return nil, SourceNoPermission, fmt.Sprintf("JVM attach 执行失败（可能权限不足或目标开启 DisableAttachMechanism）：%v", runErr)
		}
		return nil, SourceNotFound, "JVM attach 未产出结果文件"
	}
	var arr []struct {
		Class  string `json:"class"`
		Kind   string `json:"kind"`
		Loader string `json:"loader"`
	}
	if json.Unmarshal(data, &arr) != nil {
		return nil, SourceNotFound, "JVM attach 输出 JSON 解析失败"
	}
	var out []string
	for _, e := range arr {
		out = append(out, e.Kind+" 动态注入(无磁盘 class): "+e.Class)
	}
	return out, SourceRead, ""
}

// locateJavaTools 定位可用的 java 与 tools.jar（JDK 才有 tools.jar）。优先用目标进程自带的 java
// (版本兼容性最好)，再退到 JAVA_HOME、PATH。
func locateJavaTools(javaExe string) (java, tools string) {
	var bins []string
	if javaExe != "" {
		bins = append(bins, filepath.Dir(javaExe))
	}
	if jh := os.Getenv("JAVA_HOME"); jh != "" {
		bins = append(bins, filepath.Join(jh, "bin"))
	}
	if p, err := exec.LookPath(javaName()); err == nil {
		bins = append(bins, filepath.Dir(p))
	}
	for _, bin := range bins {
		j := filepath.Join(bin, javaName())
		t := filepath.Join(filepath.Dir(bin), "lib", "tools.jar")
		if fileExists(j) && fileExists(t) {
			return j, t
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
