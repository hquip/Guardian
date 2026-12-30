//go:build linux

package host

import (
	"os"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

// CollectRuntimeEnv 采集本次扫描的运行环境自证，并把「这个容器能不能碰到宿主」
// 作为风险条目一并返回。
//
// 两个返回值分开，是因为它们的性质完全不同：RuntimeEnv 是每次扫描都必须产出的
// 声明（哪怕这台机器干干净净），而逃逸面是命中才有的风险发现。把声明混进
// 风险列表会让它沉到几百条持久化项里，而它必须出现在报告最顶上。
//
// 本函数只负责读，判定全在 runtimeenv_parse.go——我们手上没有容器、没有 WSL、
// 没有各家云的虚拟机，判据写进这个带 //go:build linux 的文件就只能靠上真环境碰运气。
func readContainerInputs() containerInputs {
	return containerInputs{
		DockerEnv:     shared.FileExists("/.dockerenv"),
		PodmanEnv:     shared.FileExists("/run/.containerenv"),
		K8sSecretDir:  shared.FileExists("/var/run/secrets/kubernetes.io/serviceaccount"),
		K8sEnvHost:    os.Getenv("KUBERNETES_SERVICE_HOST"),
		Proc1Cgroup:   shared.ReadFileLimit("/proc/1/cgroup", 64*1024),
		Proc1Environ:  readProcEnviron("/proc/1/environ"),
		Proc1Comm:     strings.TrimSpace(shared.ReadFileLimit("/proc/1/comm", 256)),
		SelfMountinfo: shared.ReadFileLimit("/proc/self/mountinfo", 512*1024),
	}
}

func inContainerEnv() bool {
	in, _, _ := detectContainer(readContainerInputs())
	return in
}

func CollectRuntimeEnv() (model.RuntimeEnv, []model.PersistenceItem) {
	in := runtimeEnvInputs{
		Container:   readContainerInputs(),
		ProcVersion: shared.ReadFileLimit("/proc/version", 4*1024),
		OSRelease:   shared.ReadFileLimit("/proc/sys/kernel/osrelease", 256),
		RunWSLDir:   shared.FileExists("/run/WSL"),
		SysVendor:   readDMI("sys_vendor"),
		ProductName: readDMI("product_name"),
		BoardVendor: readDMI("board_vendor"),
		// cpuinfo 在多路机器上能到几百 KB（每个逻辑核一段），而 hypervisor 位在
		// 第一个核的 flags 里就有，读 64KB 足够覆盖前几个核。
		CPUInfo: shared.ReadFileLimit("/proc/cpuinfo", 64*1024),
	}

	env := buildRuntimeEnv(in)
	if !env.Isolated || env.Kind != model.EnvContainer {
		return env, nil
	}

	// 只在确认身处容器时才查逃逸面。在宿主机上，docker.sock 存在是完全正常的，
	// 它的权限问题由 CollectContainers 从宿主视角单独判；在容器里则相反，
	// 这个文件出现在这里本身就没有正常解释。
	sock := shared.FileExists("/var/run/docker.sock") || shared.FileExists("/run/docker.sock")
	score, reasons := escapeSurface(in.Container.SelfMountinfo, shared.ReadFileLimit("/proc/self/status", 32*1024), sock)
	if score == 0 {
		return env, nil
	}

	// 逃逸面同时改写适用范围：一份「只覆盖了容器」的报告，如果这个容器随时能变成
	// 宿主 root，那读的人对宿主机的判断就更不能建立在本次结果上了。
	env.Scope = append(env.Scope,
		"注意：本容器存在通往宿主机的逃逸面（详见「自启/持久化」维度的容器逃逸面条目），"+
			"这意味着容器内的任何驻留都可能已经影响到宿主机，宿主机必须单独排查")

	var r shared.RiskAccumulator
	r.Merge(score, reasons)
	return env, []model.PersistenceItem{shared.ScoredPersistence("容器", "容器逃逸面（本工具正运行在容器内）",
		env.Headline(), "/proc/self/mountinfo", r)}
}

// readProcEnviron 读取 /proc/<pid>/environ 并把 NUL 分隔换成换行。
//
// 单独一个函数是因为直接把 NUL 串交给上层解析很容易踩坑：strings.Split 按 "\n"
// 切会得到一整条巨串，然后「找不到 container=」——不报错，只是安静地漏掉一类容器。
func readProcEnviron(path string) string {
	raw := shared.ReadFileLimit(path, 64*1024)
	if raw == "" {
		return ""
	}
	return strings.ReplaceAll(raw, "\x00", "\n")
}

// readDMI 读取一项 DMI/SMBIOS 标识。
//
// 走 /sys/class/dmi/id/ 而不是 dmidecode：前者是内核导出的，不需要 root 也不依赖
// 外部命令；dmidecode 在最小化镜像里往往根本没装。
func readDMI(name string) string {
	return strings.TrimSpace(shared.ReadFileLimit("/sys/class/dmi/id/"+name, 1024))
}
