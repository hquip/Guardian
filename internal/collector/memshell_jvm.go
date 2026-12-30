package collector

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// jvmAgentJar 内置的 JVM 内存马检测 agent（编译自 jvmagent/）。
// agent 在目标 JVM 内检查框架组件的来源与关键类的字节码。
//
//go:embed jvmagent/agent.jar
var jvmAgentJar []byte

var jvmAttachOn atomic.Bool
var jvmRetransformOn atomic.Bool

const JVMRetransformWarning = "JVM 字节码重转换可能撤销一次性 ClassFileTransformer 在类加载时的修改，改变服务行为并破坏现场证据"

// SetJVMAttach 开关 Option B（JVM-attach 深度内存马检测）。默认关：它会向目标 JVM 注入 agent，
// 属侵入式操作，仅在确需深查 Java 内存马时由 -jvm-attach 显式开启。
func SetJVMAttach(on bool) { jvmAttachOn.Store(on) }

// SetJVMRetransform 控制 Attach 时是否重转换类；默认关闭。
func SetJVMRetransform(on bool) { jvmRetransformOn.Store(on) }

// IsJVMProc 判断进程名是否符合 JVM 或 Java 中间件载体。
func IsJVMProc(name string) bool {
	n := strings.ToLower(name)
	for _, w := range []string{"java", "javaw", "jsvc", "tomcat", "catalina", "weblogic", "jboss", "wildfly"} {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func jvmStartupHits(args []string) []string {
	var hits []string
	for _, arg := range args {
		arg = strings.Trim(arg, "\"'")
		switch {
		case arg == "-XX:+DisableAttachMechanism":
			hits = append(hits, "JVM 启动参数禁用 Attach（影响应急取证）")
		case strings.HasPrefix(arg, "-javaagent:"):
			hits = append(hits, jvmAgentHit(arg, "JVM 启动时加载 Java agent"))
		case strings.HasPrefix(arg, "-agentlib:"):
			hits = append(hits, jvmAgentHit(arg, "JVM 启动时加载原生 agent 库"))
		case strings.HasPrefix(arg, "-agentpath:"):
			hits = append(hits, jvmAgentHit(arg, "JVM 启动时从指定路径加载原生 agent"))
		}
	}
	return hits
}

func jvmAgentHit(arg, label string) string {
	_, spec, _ := strings.Cut(arg, ":")
	artifact, _, _ := strings.Cut(spec, "=")
	if artifact == "" {
		return label + "（核验来源）"
	}
	return fmt.Sprintf("%s %q（核验来源）", label, artifact)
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

// jvmAttachScan 仅在 -jvm-attach 开启时执行，失败不影响主扫描。
func jvmAttachScan(src SourceScope, pid int32) (hits []string, note string) {
	if !jvmAttachOn.Load() {
		return nil, "未检查字节码篡改（-jvm-attach 未开启）"
	}
	retransform := jvmRetransformOn.Load()
	note = "未检查字节码篡改（需显式开启 -jvm-retransform）"
	if retransform {
		note = "已开启字节码重转换；空结果不能排除字节码篡改：一次性 ClassFileTransformer 可能不会重新应用其修改"
	}
	detail := func(reason string) string { return reason + "；" + note }
	source := fmt.Sprintf("JVM PID %d", pid)
	if len(jvmAgentJar) == 0 {
		src.MissingDep(source, detail("内置检测 agent 缺失"))
		return nil, note
	}
	java, tools := locateJavaTools()
	if java == "" {
		src.MissingDep(source, detail("找不到 JDK java（JDK 8 需要 tools.jar，JDK 9+ 需要 jdk.attach）"))
		return nil, note
	}
	jarPath, outPath, err := prepareJVMScanFiles()
	if err != nil {
		src.NoPermission(source, detail("无法创建 Attach 临时文件: "+err.Error()))
		return nil, note
	}
	defer os.RemoveAll(filepath.Dir(jarPath))
	if err := setJVMOutputOwner(pid, outPath); err != nil {
		src.NoPermission(source, detail("无法设置 Attach 结果文件所有者: "+err.Error()))
		return nil, note
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"--add-modules", "jdk.attach", "-cp", jarPath}
	if tools != "" {
		args = []string{"-cp", jarPath + string(os.PathListSeparator) + tools}
	}
	args = append(args, "GuardianMemShellAgent", strconv.Itoa(int(pid)), outPath)
	if retransform {
		dumpDir, err := os.MkdirTemp("", "guardian-jvm-dump-*")
		if err != nil {
			src.NoPermission(source, detail("无法创建字节码副本目录: "+err.Error()))
			return nil, note
		}
		defer os.Remove(dumpDir) // Remove only an empty directory; retain captured evidence.
		if err := setJVMOutputOwner(pid, dumpDir); err != nil {
			src.NoPermission(source, detail("无法设置字节码副本目录所有者: "+err.Error()))
			return nil, note
		}
		args = append(args, "--retransform", "--dump-dir", dumpDir)
	}
	cmd := exec.CommandContext(ctx, java, args...)
	var stderr memHelperStderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			src.HitLimit(source, 0, detail("Attach 超过 30 秒"))
		} else {
			state, reason := jvmAttachFailure(err, string(stderr.text))
			src.Record(source, state, 0, detail(reason))
		}
		return nil, note
	}

	f, err := os.Open(outPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			src.NoPermission(source, detail("JVM Attach 未产出结果文件"))
		} else {
			src.NoPermission(source, detail("无法打开 Attach 结果: "+err.Error()))
		}
		return nil, note
	}
	defer f.Close()
	const maxResult = 4 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxResult+1))
	if err != nil {
		src.NoPermission(source, detail("无法读取 Attach 结果: "+err.Error()))
		return nil, note
	}
	if len(data) > maxResult {
		src.HitLimit(source, 0, detail("Attach 结果超过 4 MiB"))
		return nil, note
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		src.NoPermission(source, detail("JVM Attach 结果文件为空"))
		return nil, note
	}
	var arr []struct {
		Class  string `json:"class"`
		Kind   string `json:"kind"`
		Loader string `json:"loader"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(data, &arr); err != nil {
		src.NoPermission(source, detail("Attach 结果 JSON 解析失败: "+err.Error()))
		return nil, note
	}
	if arr == nil {
		src.NoPermission(source, detail("Attach 结果 JSON 不是结果数组"))
		return nil, note
	}
	for _, e := range arr {
		if e.Class == "" || e.Kind == "" {
			src.NoPermission(source, detail("Attach 结果条目缺少类名或类型"))
			return nil, note
		}
		detail := e.Detail
		if detail == "" {
			detail = "无磁盘 class 来源"
		}
		hits = append(hits, e.Kind+": "+e.Class+"（"+detail+"）")
	}
	src.Read(source, len(arr), note)
	return hits, note
}

func jvmAttachFailure(err error, diagnostic string) (SourceState, string) {
	diagnostic = strings.ToLower(diagnostic)
	for _, reason := range []string{"permission denied", "operation not permitted", "access is denied", "disableattachmechanism", "attachnotsupportedexception", "agentloadexception", "agentinitializationexception"} {
		if strings.Contains(diagnostic, reason) {
			return SourceNoPermission, fmt.Sprintf("JVM Attach 未完成（%s）: %v", reason, err)
		}
	}
	for _, reason := range []string{"module jdk.attach not found", "noclassdeffounderror: com/sun/tools/attach", "unsupportedclassversionerror"} {
		if strings.Contains(diagnostic, reason) {
			return SourceMissingDep, fmt.Sprintf("JVM Attach JDK 依赖不可用（%s）: %v", reason, err)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return SourceMissingDep, "JVM Attach Java 工具不存在: " + err.Error()
	}
	return SourceNoPermission, "JVM Attach 未完成（检查进程身份、DisableAttachMechanism 及 JVM 兼容性）: " + err.Error()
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

func javaToolDirs(javaExe string) []string {
	var bins []string
	if home := os.Getenv("JAVA_HOME"); filepath.IsAbs(home) {
		bins = append(bins, filepath.Join(home, "bin"))
	}
	if p, err := exec.LookPath(javaName()); err == nil {
		if path, err := filepath.EvalSymlinks(p); err == nil && filepath.IsAbs(path) {
			bins = append(bins, filepath.Dir(path))
		}
	}
	if p, err := filepath.EvalSymlinks(javaExe); javaExe != "" && err == nil {
		target := filepath.Dir(p)
		for i, bin := range bins {
			if resolved, err := filepath.EvalSymlinks(bin); err == nil && resolved == target {
				bins[0], bins[i] = bins[i], bins[0]
				break
			}
		}
	}
	return bins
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
