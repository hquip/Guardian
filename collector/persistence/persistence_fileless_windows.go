//go:build windows

package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

// dotnetInjectVars 通过环境变量实现的 .NET/CLR 注入与启动钩子（设置即可疑，T1574.012 COR_PROFILER 等）。
var dotnetInjectVars = map[string]string{
	"cor_enable_profiling":     "COR_PROFILER .NET Framework 分析器注入开关",
	"cor_profiler":             "COR_PROFILER .NET Framework 分析器注入(CLSID)",
	"cor_profiler_path":        "COR_PROFILER 分析器 DLL 路径",
	"cor_profiler_path_32":     "COR_PROFILER 32位分析器 DLL 路径",
	"cor_profiler_path_64":     "COR_PROFILER 64位分析器 DLL 路径",
	"coreclr_enable_profiling": "CORECLR .NET Core 分析器注入开关",
	"coreclr_profiler":         "CORECLR .NET Core 分析器注入(CLSID)",
	"coreclr_profiler_path":    "CORECLR 分析器 DLL 路径",
	"dotnet_startup_hooks":     ".NET 启动钩子(DOTNET_STARTUP_HOOKS)",
	"dotnet_additional_deps":   ".NET AdditionalDeps 注入",
	"appdomain_manager_asm":    "AppDomainManager 程序集劫持",
	"appdomain_manager_type":   "AppDomainManager 类型劫持",
}

// collectFilelessInjection 检测无文件/环境型注入持久化：.NET 分析器注入(COR_PROFILER)、.NET 启动钩子、
// AppDomainManager 劫持、PowerShell Profile 自启脚本。
func collectFilelessInjection() []model.PersistenceItem {
	var out []model.PersistenceItem
	out = append(out, collectEnvInjection()...)
	out = append(out, collectPSProfiles()...)
	return out
}

func collectEnvInjection() []model.PersistenceItem {
	type envLoc struct {
		root  registry.Key
		path  string
		label string
	}
	locs := []envLoc{
		{registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, `HKLM 系统环境变量`},
		{registry.CURRENT_USER, `Environment`, `HKCU 用户环境变量`},
	}
	var out []model.PersistenceItem
	for _, loc := range locs {
		k, err := registry.OpenKey(loc.root, loc.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			desc, ok := dotnetInjectVars[strings.ToLower(n)]
			if !ok {
				continue
			}
			val, _, _ := k.GetStringValue(n)
			it := shared.NewPersistItem("无文件注入", n, val, loc.label, "")
			it = shared.BumpPersistence(it, 70, "⚠ "+desc+"（无文件 .NET/CLR 注入，目标进程加载 CLR 即被劫持执行）")
			out = append(out, it)
		}
		k.Close()
	}
	return out
}

func collectPSProfiles() []model.PersistenceItem {
	var paths []string
	if w := os.Getenv("SystemRoot"); w != "" {
		paths = append(paths,
			filepath.Join(w, `System32\WindowsPowerShell\v1.0\profile.ps1`),
			filepath.Join(w, `System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1`),
			filepath.Join(w, `SysWOW64\WindowsPowerShell\v1.0\profile.ps1`),
		)
	}
	if up := os.Getenv("USERPROFILE"); up != "" {
		for _, rel := range []string{
			`Documents\WindowsPowerShell\profile.ps1`,
			`Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`,
			`Documents\PowerShell\profile.ps1`,
			`Documents\PowerShell\Microsoft.PowerShell_profile.ps1`,
		} {
			paths = append(paths, filepath.Join(up, rel))
		}
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		paths = append(paths, filepath.Join(pf, `PowerShell\7\profile.ps1`))
	}

	var out []model.PersistenceItem
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() == 0 {
			continue
		}
		content := strings.ToLower(string(shared.ReadHead(p, 8192)))
		it := shared.NewPersistItem("无文件注入", "PowerShell Profile", p, "PowerShell 启动脚本", "")
		score, reason := 20, "PowerShell 配置文件存在，每次启动 PowerShell 会自动执行其中代码（可被植入后门，建议核查内容）"
		for _, sig := range []string{"downloadstring", "downloadfile", "iex", "invoke-expression", "frombase64string", "-enc", "-encodedcommand", "start-process", "webclient"} {
			if strings.Contains(content, sig) {
				score, reason = 75, "PowerShell 配置文件含下载/编码执行特征（疑似后门自启）: "+sig
				break
			}
		}
		out = append(out, shared.BumpPersistence(it, score, reason))
	}
	return out
}
