package collector

import (
	"strconv"
	"strings"
)

// 运行环境自证：本次扫描究竟是在哪一个视野里执行的。
//
// 这与「采集维度自证清单」（coverage.go）是同一条原则的两个层级。那份清单回答
// 「哪些维度没查」，这里回答更根本的一问：「查的是哪台机器」。
//
// 两者的差别在一台跑在容器里的 Guardian 上会变得刺眼：覆盖清单会诚实地写着
// 「进程：已执行，47 条」——这句话完全正确，但那 47 个进程是容器 PID 命名空间里的，
// 宿主机上另外几百个进程一个都没看到。每个维度都报「已执行」，每条声明都是真的，
// 合起来却让人得出一个彻底错误的结论：这台机器查过了，是干净的。
//
// 现有的自证机制防不住这种误读，因为它防的是「空维度被读成阴性结论」，而这里
// 每个维度都非空。唯一的解法是在报告最顶上先说清楚：本次结果描述的是哪个视野。
//
// 判定全部放在这一层、不带平台标签，理由和 cnsec_parse.go 相同：我们手上没有
// 容器、没有 WSL、没有各家云的虚拟机，把判据写进带 //go:build 的采集文件，
// 等于让它永远只能靠上真环境碰运气。

// 运行环境大类。
const (
	envPhysical  = "物理机"
	envVirtual   = "虚拟机"
	envContainer = "容器内"
	envWSL       = "WSL 内"
	envUnknown   = "未能判定"
)

// RuntimeEnv 本次扫描所处的运行环境，以及由此决定的结果适用范围。
type RuntimeEnv struct {
	// Kind 运行环境大类（物理机 / 虚拟机 / 容器内 / WSL 内 / 未能判定）。
	Kind string `json:"kind"`
	// Platform 具体平台：容器是 Docker/Kubernetes/LXC 等，虚拟机是 VMware/KVM/Hyper-V 等。
	Platform string `json:"platform"`
	// Isolated 视野是否受限于某个隔离环境。
	//
	// 只有容器与 WSL 为真。虚拟机**不算**：虚拟机对客户机而言就是一台完整主机，
	// 采集到的就是它的全部。把虚拟机标成受限，会让人以为报告有缺口而去做无谓的复查。
	Isolated bool `json:"isolated"`
	// Evidence 判定依据，每条都带上文件路径与读到的内容，好让人自己复核。
	Evidence []string `json:"evidence"`
	// Scope 本次结果覆盖到哪里、没覆盖到哪里、以及怎么把没覆盖的部分补齐。
	Scope []string `json:"scope"`
	// Blindspots 同一台宿主上存在、但本次采集进不去的环境（如 Windows 主机上的 WSL 发行版）。
	Blindspots []string `json:"blindspots"`
}

// Headline 一行式环境描述，供报告顶部展示。
func (e RuntimeEnv) Headline() string {
	if e.Kind == "" {
		return envUnknown
	}
	if e.Platform == "" {
		return e.Kind
	}
	return e.Kind + "（" + e.Platform + "）"
}

// containerInputs 容器判定所需的原始素材，全部由采集层读好后传进来。
type containerInputs struct {
	DockerEnv     bool   // /.dockerenv 是否存在
	PodmanEnv     bool   // /run/.containerenv 是否存在
	K8sSecretDir  bool   // /var/run/secrets/kubernetes.io/serviceaccount 是否存在
	K8sEnvHost    string // 环境变量 KUBERNETES_SERVICE_HOST
	Proc1Cgroup   string // /proc/1/cgroup
	Proc1Environ  string // /proc/1/environ（NUL 分隔，采集层已换成换行）
	Proc1Comm     string // /proc/1/comm
	SelfMountinfo string // /proc/self/mountinfo
}

// hostInitNames 宿主机上 PID 1 的常见名字。
//
// 这张表只用来「增强」容器判断，永远不单独定案，两个方向都不可靠：一些精简发行版
// 的 PID 1 本来就不在表里，而 systemd 也完全可以作为容器的 PID 1 跑起来
// （systemd-nspawn、以及不少把 systemd 塞进 Docker 的镜像）。
var hostInitNames = map[string]bool{
	"systemd": true, "init": true, "upstart": true,
	"openrc-init": true, "runit": true, "sysvinit": true, "launchd": true,
}

// cgroupContainerKind 从 /proc/1/cgroup 判断容器类型。
//
// 返回的第二个值是命中的那一行原文，要放进 Evidence——「凭什么这么判」必须
// 能被人自己拿去复核，只给结论的取证结果是不可复核的。
func cgroupContainerKind(content string) (kind, line string) {
	// 顺序即优先级：kubepods 必须排在 docker/containerd 之前。K8s 节点上的
	// cgroup 路径同时含 kubepods 与底层运行时名（.../kubepods/.../cri-containerd-xxx），
	// 先匹配到 containerd 会把一个 K8s Pod 报成裸 containerd 容器——排查路径
	// 完全不同（一个要去看 Pod 与 ServiceAccount，一个只看本机 docker）。
	probes := []struct{ needle, kind string }{
		{"/kubepods", "Kubernetes"},
		{"kubepods", "Kubernetes"},
		{"/docker/", "Docker"},
		{"/docker-", "Docker"},
		{"cri-containerd", "containerd"},
		{"containerd", "containerd"},
		{"/lxc/", "LXC"},
		{"lxc.payload", "LXC"},
		{"/machine.slice/", "systemd-nspawn"},
		{"garden", "Garden"},
	}
	for _, ln := range strings.Split(content, "\n") {
		l := strings.ToLower(strings.TrimSpace(ln))
		if l == "" {
			continue
		}
		for _, p := range probes {
			if strings.Contains(l, p.needle) {
				return p.kind, strings.TrimSpace(ln)
			}
		}
	}
	return "", ""
}

// cgroupLooksLikeHost 判断 cgroup 内容是否「看起来像宿主机」，以及这个结论可不可信。
//
// 这是本文件最需要小心的一处。cgroup v1 时代，「/proc/1/cgroup 里没有 docker 字样」
// 基本等于不在容器里。到了 cgroup v2 + cgroup 命名空间，容器内部读到的就是一行
// 干干净净的 "0::/"——和宿主机上 PID 1 读到的一模一样。
//
// 也就是说这条判据的失效方式是：**把容器判成宿主机**。不报错、不崩溃，只是安静地
// 给出一个让整份报告失去意义的结论。所以这里必须把「判不出来」和「判定为宿主」
// 区分开，交给调用方去找别的证据（rootfs 类型、PID 1 名字），而不是默认成宿主。
func cgroupLooksLikeHost(content string) (isHost, conclusive bool) {
	lines := 0
	onlyV2Root := true
	for _, ln := range strings.Split(content, "\n") {
		l := strings.TrimSpace(ln)
		if l == "" {
			continue
		}
		lines++
		if l != "0::/" {
			onlyV2Root = false
		}
	}
	if lines == 0 {
		return false, false // 根本没读到，什么都不能说
	}
	if onlyV2Root {
		// 纯 cgroup v2 且处于 cgroup 命名空间的根——宿主和容器长得一样。
		return false, false
	}
	// v1 风格的多行输出里没有任何容器标记，这时「不在容器里」是可信的。
	return true, true
}

// rootFSType 从 /proc/self/mountinfo 取根挂载点 "/" 的文件系统类型。
//
// cgroup 判据在 cgroup v2 下失效之后，这是最可靠的替补：容器的 rootfs 几乎总是
// overlay（Docker/containerd/K8s 默认的 overlay2 存储驱动），而宿主机的根是
// ext4/xfs/btrfs 这类真实文件系统。
//
// mountinfo 的行格式是「... - fstype source superOptions」，可选字段的个数不固定，
// 所以必须以那个独立的 "-" 为界来切，按固定下标取字段会在带 shared/master 标记的
// 行上错位。
func rootFSType(mountinfo string) string {
	for _, ln := range strings.Split(mountinfo, "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		// 分隔符之前至少要有 id/parent/major:minor/root/mountpoint 五个字段，
		// 之后至少要有 fstype。
		if sep < 5 || sep+1 >= len(fields) {
			continue
		}
		if fields[4] != "/" {
			continue
		}
		return fields[sep+1]
	}
	return ""
}

// containerRootFSTypes rootfs 是这些类型时基本可以断定在容器里。
//
// 不含 tmpfs/ramfs：initramfs 阶段的宿主机、以及不少嵌入式系统的根就是 tmpfs，
// 把它算进来会在一类正常机器上全面误判。
var containerRootFSTypes = map[string]bool{
	"overlay": true, "overlayfs": true, "aufs": true, "fuse-overlayfs": true,
}

// parseProc1Environ 从 PID 1 的环境变量里取 container= 的值。
//
// LXC、Podman、systemd-nspawn 都会设这个变量（container=lxc / podman / systemd-nspawn），
// 而这几种容器恰恰不创建 /.dockerenv，cgroup 路径也未必带自己的名字。
func parseProc1Environ(environ string) string {
	// 采集层把 NUL 换成了换行，这里两种分隔符都容忍，免得换个读法就悄悄失灵。
	f := strings.FieldsFunc(environ, func(r rune) bool { return r == '\n' || r == 0 })
	for _, kv := range f {
		if v, ok := strings.CutPrefix(strings.TrimSpace(kv), "container="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// detectContainer 汇总所有素材，判断是否在容器内、是什么容器、依据是什么。
//
// 多路取证而不是认准一条：每一条单独判据都有已知的失效场景（/.dockerenv 只有
// Docker 有；cgroup 在 v2 下退化；container= 只有部分运行时设；rootfs 在
// devicemapper/zfs 存储驱动下不是 overlay）。任何一条命中就足以定案「在容器里」，
// 因为这些痕迹在正常宿主机上都不会出现；而全都不命中时，是否敢说「不在容器里」
// 则取决于 cgroup 判据这次可不可信——见 cgroupLooksLikeHost。
func detectContainer(in containerInputs) (inContainer bool, platform string, evidence []string) {
	add := func(s string) { evidence = append(evidence, s) }

	if in.DockerEnv {
		inContainer, platform = true, "Docker"
		add("存在 /.dockerenv（Docker 在容器 rootfs 里放的标记文件）")
	}
	if in.PodmanEnv {
		inContainer = true
		if platform == "" {
			platform = "Podman"
		}
		add("存在 /run/.containerenv（Podman/CRI-O 的容器标记文件）")
	}
	if k, line := cgroupContainerKind(in.Proc1Cgroup); k != "" {
		inContainer = true
		platform = k // cgroup 给出的类型比标记文件更具体，覆盖掉前面的粗判
		add("/proc/1/cgroup 含容器路径：" + line)
	}
	// container= 里唯一必须排除的取值是 wsl，这是在真机上抓到的：WSL2 的 PID 1
	// 环境变量里带着 container=wsl，于是整台 WSL 被判成「容器运行时 wsl」，
	// 连带触发了容器逃逸面误报（WSL 里默认就是 root，CapEff 全开）。
	//
	// WSL 不是容器，是轻量虚拟机加兼容层。判成容器的代价不只是名字难看：读报告
	// 的人会去找 docker/K8s、去查 docker.sock，而适用范围声明会写着「容器里没有
	// systemd 与 cron」「没有 wtmp 记录是正常现象」——对 WSL 逐条都不成立。
	// 这个取值交给 detectWSL 去认，那里能进一步分出 WSL1/WSL2。
	if c := parseProc1Environ(in.Proc1Environ); c != "" && !strings.EqualFold(c, "wsl") {
		inContainer = true
		if platform == "" || platform == "Docker" && c != "docker" {
			platform = containerEnvLabel(c)
		}
		add("PID 1 的环境变量含 container=" + c + "（/proc/1/environ）")
	}
	// K8s 判据放在最后覆盖 platform：一个 Pod 里同时能看到 containerd 的 cgroup
	// 路径和 ServiceAccount 目录，报成 Kubernetes 才对得上排查路径。
	if in.K8sSecretDir {
		inContainer = true
		platform = "Kubernetes"
		add("存在 /var/run/secrets/kubernetes.io/serviceaccount（Kubernetes 注入的 ServiceAccount 令牌目录）")
	}
	if in.K8sEnvHost != "" {
		inContainer = true
		platform = "Kubernetes"
		add("环境变量 KUBERNETES_SERVICE_HOST=" + in.K8sEnvHost + "（由 kubelet 注入）")
	}

	fs := rootFSType(in.SelfMountinfo)
	if containerRootFSTypes[fs] {
		inContainer = true
		if platform == "" {
			platform = "未识别的容器运行时"
		}
		add("根文件系统类型是 " + fs + "（/proc/self/mountinfo），这是容器镜像的分层 rootfs；宿主机的根通常是 ext4/xfs/btrfs")
	}

	// PID 1 只做佐证，不单独定案：精简发行版的 PID 1 本就不在表里，而 systemd
	// 也能作为容器的 PID 1 跑（systemd-nspawn 与不少带 systemd 的镜像）。
	if comm := strings.TrimSpace(in.Proc1Comm); comm != "" && !hostInitNames[comm] {
		if inContainer {
			add("PID 1 是 " + comm + "（/proc/1/comm），不是宿主机常见的 init/systemd，与容器判定一致")
		} else {
			add("PID 1 是 " + comm + "（/proc/1/comm），不是常见的 init/systemd——本条不足以判定容器（精简系统同样如此），仅供参考")
		}
	}
	return inContainer, platform, evidence
}

// containerEnvLabel 把 container= 的取值翻成运行时名字。
func containerEnvLabel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "lxc", "lxc-libvirt":
		return "LXC"
	case "podman":
		return "Podman"
	case "systemd-nspawn":
		return "systemd-nspawn"
	case "docker":
		return "Docker"
	case "oci", "crio":
		return "CRI-O"
	default:
		return "容器运行时 " + v
	}
}

// detectWSL 判断当前 Linux 是否跑在 Windows Subsystem for Linux 里。
//
// 这在双平台工具里是必须区分的一档：WSL 内的 Guardian 是一个货真价实的 Linux
// 进程，进程、账号、日志全都采得到，看上去毫无异常——而 Windows 主机侧的注册表
// 自启、服务、事件日志、Prefetch 执行痕迹一条都不在结果里。若排查目标本是那台
// Windows 主机，这份报告等于什么都没查。
func detectWSL(procVersion, osRelease string, runWSLDir bool) (isWSL bool, ver string, evidence []string) {
	pv, or := strings.ToLower(procVersion), strings.ToLower(osRelease)
	hit := func(s string) bool {
		return strings.Contains(s, "microsoft") || strings.Contains(s, "wsl")
	}
	switch {
	case hit(or):
		isWSL = true
		evidence = append(evidence, "内核版本号含 Microsoft/WSL 标记：/proc/sys/kernel/osrelease = "+strings.TrimSpace(osRelease))
	case hit(pv):
		isWSL = true
		evidence = append(evidence, "内核版本串含 Microsoft/WSL 标记：/proc/version = "+strings.TrimSpace(firstLine(procVersion)))
	case runWSLDir:
		isWSL = true
		evidence = append(evidence, "存在 /run/WSL 目录（WSL 运行时的进程间通信目录）")
	}
	if !isWSL {
		return false, "", nil
	}
	// WSL2 跑的是真内核（版本串里带 WSL2），WSL1 是系统调用翻译层。两者的取证
	// 含义不同：WSL2 有独立的 /proc、独立网络栈；WSL1 的进程在 Windows 侧能看见。
	if strings.Contains(or, "wsl2") || strings.Contains(pv, "wsl2") {
		ver = "WSL2"
	} else {
		ver = "WSL1"
	}
	return true, ver, evidence
}

// dmiVirtVendors DMI 字符串到虚拟化平台的映射。
//
// 顺序是判定的一部分：needProduct 为真的项必须靠 product_name 二次确认，
// 因为它们的厂商名在物理机上同样出现。最典型的是 "Microsoft Corporation"——
// 那既是 Hyper-V 虚拟机的 sys_vendor，也是每一台 Surface 物理机的 sys_vendor。
// 只看厂商名就把 Surface 判成虚拟机，是与 t.cn ⊂ moonshot.cn 同一类的错误：
// 短标识符在更长的正常字符串里出现，而结论静静地错掉。
var dmiVirtVendors = []struct {
	needle       string
	name         string
	needProduct  string // 非空时要求 product/board 里同时含这个词才算命中
	fromProduct  bool   // 该特征词本就出现在 product_name 而非 sys_vendor
	extraExplain string
}{
	{needle: "vmware", name: "VMware"},
	{needle: "innotek gmbh", name: "VirtualBox"},
	{needle: "virtualbox", name: "VirtualBox", fromProduct: true},
	{needle: "qemu", name: "QEMU/KVM"},
	{needle: "bochs", name: "QEMU/Bochs"},
	{needle: "parallels", name: "Parallels"},
	{needle: "xen", name: "Xen"},
	{needle: "amazon ec2", name: "AWS EC2"},
	{needle: "alibaba cloud", name: "阿里云"},
	{needle: "tencent cloud", name: "腾讯云"},
	{needle: "huawei cloud", name: "华为云"},
	{needle: "openstack", name: "OpenStack", fromProduct: true},
	{needle: "google compute engine", name: "GCE"},
	{needle: "nutanix", name: "Nutanix"},
	{needle: "红帽", name: "KVM"},
	{needle: "red hat", name: "KVM", needProduct: "kvm"},
	{needle: "microsoft corporation", name: "Hyper-V", needProduct: "virtual machine",
		extraExplain: "（厂商名同样出现在 Surface 等物理机上，因此要求 product_name 为 Virtual Machine 才判定）"},
}

// virtFromDMI 由 DMI/SMBIOS 字符串判断虚拟化平台，判不出返回空串。
//
// 判不出来就返回空，绝不回落成「物理机」：DMI 可以被 hypervisor 改写（不少沙箱与
// 云厂商刻意抹掉特征，反虚拟化检测的对抗也走这条路），把「没看出来」写成
// 「这是物理机」，是把一次未知伪装成了一个确定结论。
func virtFromDMI(sysVendor, productName, boardVendor string) (name, evidence string) {
	vendor := strings.ToLower(sysVendor + " " + boardVendor)
	product := strings.ToLower(productName)
	both := vendor + " " + product
	for _, v := range dmiVirtVendors {
		hay := vendor
		if v.fromProduct {
			hay = both
		}
		if !strings.Contains(hay, v.needle) {
			continue
		}
		if v.needProduct != "" && !strings.Contains(both, v.needProduct) {
			continue
		}
		ev := "DMI 标识：sys_vendor=" + strings.TrimSpace(sysVendor) +
			" product_name=" + strings.TrimSpace(productName)
		if strings.TrimSpace(boardVendor) != "" {
			ev += " board_vendor=" + strings.TrimSpace(boardVendor)
		}
		return v.name, ev + v.extraExplain
	}
	return "", ""
}

// cpuHasHypervisorFlag 判断 /proc/cpuinfo 的 flags 里有没有 hypervisor 位。
//
// 这一位由 hypervisor 置起，是「跑在虚拟化之上」最直接的证据，但它说不出是哪一家；
// 而 DMI 说得出是哪一家却可以被改写。两者互为补充：DMI 认不出而这一位为真，
// 就是「确实在虚拟机里，但平台特征被抹掉了」——这件事本身值得写进报告。
func cpuHasHypervisorFlag(cpuinfo string) bool {
	for _, ln := range strings.Split(cpuinfo, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok || strings.TrimSpace(strings.ToLower(k)) != "flags" {
			continue
		}
		for _, f := range strings.Fields(strings.ToLower(v)) {
			if f == "hypervisor" {
				return true
			}
		}
	}
	return false
}

const capSysAdmin = 21 // CAP_SYS_ADMIN 在 capability 位图里的位号

// parseCapEff 取 /proc/self/status 里的 CapEff 位图。
func parseCapEff(status string) (uint64, bool) {
	for _, ln := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(ln, ":")
		if !ok || strings.TrimSpace(k) != "CapEff" {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// hostPathMountPoints 宿主目录被挂进容器时的常见落点。
var hostPathMountPoints = []string{"/host", "/hostfs", "/rootfs", "/host-rootfs", "/mnt/host"}

// escapeSurface 在确认身处容器后，检查这个容器能不能碰到宿主机。
//
// 这是本维度里唯一敢报高分的部分，而且理由和别处不同：它不依赖任何「默认应该是
// 什么」的假设——docker.sock 出现在容器里、宿主根目录被挂进来、CapEff 全开，
// 这三件事都是可观测的事实，且都没有正常用途能解释成常态。
//
// 它同时也是对适用范围声明的重要补充：一个能逃逸的容器意味着「本次只查了容器」
// 这句话背后还藏着「而这个容器随时能变成宿主 root」。
func escapeSurface(mountinfo, selfStatus string, dockerSockPresent bool) (score int, reasons []string) {
	add := func(pts int, why string) {
		score += pts
		reasons = append(reasons, why)
	}
	if dockerSockPresent {
		add(60, "容器内可见 /var/run/docker.sock——容器运行时的控制面被挂了进来，"+
			"能读写它就能创建特权容器并挂载宿主根目录，等同于宿主 root")
	}
	if mask, ok := parseCapEff(selfStatus); ok && mask&(1<<capSysAdmin) != 0 {
		add(45, "当前进程的有效 capability 含 CAP_SYS_ADMIN（/proc/self/status CapEff="+
			strconv.FormatUint(mask, 16)+"），可挂载文件系统、操作命名空间，是容器逃逸的核心前提")
	}
	for _, ln := range strings.Split(mountinfo, "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) < 5 {
			continue
		}
		mp := fields[4]
		for _, hp := range hostPathMountPoints {
			if mp == hp || strings.HasPrefix(mp, hp+"/") {
				add(45, "宿主机目录被挂载到容器内 "+mp+"（/proc/self/mountinfo），"+
					"容器进程可直接读写宿主文件系统")
				return score, reasons // 命中一次即可，同一台机器上这类挂载往往有好几条
			}
		}
	}
	return score, reasons
}

// padLatin 让西文片段嵌进中文句子时不粘连：两侧各补一个空格。
//
// 起因是真机上渲染出来的「这个容器运行时 wsl内部的视野」——运行时名字自己带
// 空格时断裂尤其刺眼。这类毛病不影响判定，但一份读起来像字符串拼出来的报告，
// 会让人顺带怀疑里面的结论也是拼的。
func padLatin(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	r := []rune(s)
	if r[0] < 0x80 {
		s = " " + s
	}
	if r[len(r)-1] < 0x80 {
		s += " "
	}
	return s
}

// containerScope 容器内运行时的结果适用范围声明。
//
// 逐条列出每个维度实际覆盖到什么，而不是笼统写一句「结果仅限容器」：读报告的人
// 是带着具体问题来的（「这台机器上有没有异常进程」），只有把问题和维度对上，
// 声明才拦得住误读。
func containerScope(platform string) []string {
	p := platform
	if p == "" {
		p = "容器"
	}
	p = padLatin(p)
	return []string{
		"本次结果描述的是这个" + p + "内部的视野，不是宿主机。以下限制逐条成立：",
		"进程与内存马：只含本容器 PID 命名空间内的进程，宿主机及同宿主上其他容器的进程一个都不在其中",
		"网络连接：来自本容器的网络命名空间；宿主机的监听端口与外联在本次结果里看不到（--net=host 的容器除外）",
		"文件时间线 / Webshell / 规则引擎：只遍历了容器镜像的 rootfs 分层，宿主机文件系统未被触及",
		"账号与登录日志：读的是镜像里的 /etc/passwd 与容器内日志，与宿主机的账号体系无关；容器里没有 wtmp 记录是正常现象，不代表无人登录过宿主",
		"自启/持久化：容器通常没有 systemd 与 cron，本维度条目少是环境使然，不构成「无持久化」的结论",
		"若排查目标是宿主机，请在宿主机上直接运行本工具——只查了容器，得不出宿主机干净的结论",
	}
}

// wslScope WSL 内运行时的结果适用范围声明。
func wslScope(ver string) []string {
	v := ver
	if v == "" {
		v = "WSL"
	}
	return []string{
		"本次结果描述的是 " + v + " 发行版内部的 Linux 环境，不是承载它的那台 Windows 主机。以下限制逐条成立：",
		"Windows 侧的进程、服务、注册表自启项、计划任务、事件日志、Prefetch/UserAssist 执行痕迹，本次一条都没有采集",
		"Windows 侧的账号、登录日志、浏览器记录同样不在结果内——WSL 里的 /etc/passwd 是这个发行版自己的",
		"/mnt/c 等挂载点下的 Windows 文件系统本工具默认不遍历，Windows 盘上的 Webshell 与可疑文件不会被扫到",
		"若排查目标是那台 Windows 主机，请在 Windows 上运行本工具的 Windows 版；两侧的结果需要合起来看",
	}
}

// virtScope 虚拟机内运行时的说明。
//
// 单独写一条，是为了把「在虚拟机里」和「视野受限」明确切开。虚拟机对客户机而言
// 就是一台完整主机，本次采集覆盖它的全部；把它和容器归成一类，会让人以为报告
// 有缺口而去做无谓的复查，也会稀释掉容器那条声明真正的分量。
func virtScope(platform string) []string {
	p := platform
	if p == "" {
		p = "虚拟化平台"
	}
	p = padLatin(p)
	return []string{
		"运行在" + p + "的虚拟机内，但视野是完整的：虚拟机对客户机操作系统而言就是一台完整主机，本次采集覆盖这台虚拟机的全部，不存在容器那样的命名空间遮挡",
		"承载它的宿主机（hypervisor 所在的物理机）不在本次排查范围内；若怀疑虚拟机逃逸或宿主被控，需要在宿主上单独排查",
	}
}

// physicalScope 未发现隔离环境时的说明。
func physicalScope() []string {
	return []string{
		"未发现容器、WSL 等隔离环境的迹象，本次采集面向的是这台机器本身，各维度的结论直接适用于它",
	}
}

// unknownScope 判据不足以定案时的说明。
//
// 存在的理由和 kysecNotFoundFinding 一样：「没判出来」与「判出来是宿主机」的处置
// 完全不同，前者需要人去确认一下，后者可以直接采信。让判不出来的情况静静地落到
// 「物理机」那一档，是把一次未知伪装成了确定结论——而这个方向的错，恰好会让人
// 把一份只覆盖了容器的报告当成整台宿主机的体检单。
func unknownScope() []string {
	return []string{
		"未能确定本次扫描处于什么环境：容器判据在 cgroup v2 + cgroup 命名空间下会退化成与宿主机完全一致的输出（/proc/1/cgroup 只有一行 0::/），而根文件系统类型、PID 1 名字等替补判据这次也没有读到",
		"这不等于「不在容器里」。下结论前请人工确认一次：宿主机上执行 `cat /proc/1/cgroup`、`findmnt -no FSTYPE /`、`systemd-detect-virt -c`（返回 none 才是宿主）",
		"若本次实际跑在容器内，则各维度的结论只适用于该容器，不适用于宿主机",
	}
}

// windowsContainerScope Windows 容器（Server Container / Hyper-V 隔离容器）内的适用范围。
//
// 与 Linux 容器分开写而不是复用 containerScope：那边的措辞挂着 /etc/passwd、
// systemd、cron，在 Windows 容器里逐条都不成立，照搬过来就是一段看着专业、
// 实际对不上现场的话。
func windowsContainerScope() []string {
	return []string{
		"本次结果描述的是这个 Windows 容器内部的视野，不是承载它的宿主机。以下限制逐条成立：",
		"进程只含本容器内的进程；宿主机与同宿主上其他容器的进程不在其中",
		"注册表读到的是容器自己的配置单元，自启项、服务、安装痕迹都与宿主机无关",
		"事件日志、Prefetch/UserAssist 执行痕迹来自容器内部，宿主机上的对应记录本次未采集",
		"文件时间线与规则引擎只覆盖容器的可写层与镜像层，宿主机文件系统未被遍历",
		"若排查目标是宿主机，请在宿主机上直接运行本工具——只查了容器，得不出宿主机干净的结论",
	}
}

// windowsRuntimeInputs Windows 侧组装 RuntimeEnv 所需的素材。
type windowsRuntimeInputs struct {
	SysVendor     string // HKLM\HARDWARE\DESCRIPTION\System\BIOS 的 SystemManufacturer
	ProductName   string // 同上的 SystemProductName
	BoardVendor   string // 同上的 BaseBoardManufacturer
	InContainer   bool
	ContainerWhy  string // 容器判定依据，进 Evidence
	WSLDistros    []wslDistro
	WSLEnumerator string // 本次以谁的身份枚举了注册表
}

// buildWindowsRuntimeEnv 组装 Windows 侧的运行环境自证。
//
// 与 Linux 侧分开是必须的：那边的判据（/proc/1/cgroup、rootfs 类型、PID 1 名字）
// 在 Windows 上一个都不存在，硬套只会得到一份处处「未读到」的空壳声明。
// 两侧共用的只有 DMI 那一段——虚拟机厂商标识在两个系统上是同一份 SMBIOS 数据。
func buildWindowsRuntimeEnv(in windowsRuntimeInputs) RuntimeEnv {
	var env RuntimeEnv
	virtName, virtEvidence := virtFromDMI(in.SysVendor, in.ProductName, in.BoardVendor)
	if virtEvidence != "" {
		env.Evidence = append(env.Evidence, virtEvidence)
	}

	switch {
	case in.InContainer:
		env.Kind, env.Platform, env.Isolated = envContainer, "Windows 容器", true
		env.Scope = windowsContainerScope()
		if in.ContainerWhy != "" {
			env.Evidence = append(env.Evidence, in.ContainerWhy)
		}
	case virtName != "":
		env.Kind, env.Platform = envVirtual, virtName
		env.Scope = virtScope(virtName)
	default:
		// Windows 侧没有 cgroup 那样会退化成宿主形态的判据，读不到 DMI 通常就是
		// 真读不到（权限或精简系统），据此写死「物理机」同样是把未知说成结论。
		if strings.TrimSpace(in.SysVendor)+strings.TrimSpace(in.ProductName) == "" {
			env.Kind = envUnknown
			env.Scope = []string{
				"未能读取 DMI/SMBIOS 标识（注册表 HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS 读不到），无法判断本机是物理机还是虚拟机",
				"这不影响各采集维度的结论：Windows 侧没有容器那样的命名空间遮挡，本次采集覆盖的就是这台机器本身",
				"如需确认，可执行 `Get-CimInstance Win32_ComputerSystem | Select Manufacturer,Model` 人工复核",
			}
		} else {
			env.Kind = envPhysical
			env.Scope = physicalScope()
			env.Evidence = append(env.Evidence, "DMI 标识未匹配任何已知虚拟化平台：sys_vendor="+
				strings.TrimSpace(in.SysVendor)+" product_name="+strings.TrimSpace(in.ProductName))
		}
	}

	// WSL 盲区与上面判定的是哪一档无关：物理机、虚拟机、乃至容器里都可能装着 WSL，
	// 而它造成的缺口一样存在。
	env.Blindspots = wslBlindspot(in.WSLDistros, in.WSLEnumerator)
	return env
}

// wslDistro Windows 主机上注册的一个 WSL 发行版。
type wslDistro struct {
	Name     string // DistributionName，如 Ubuntu-22.04
	BasePath string // 发行版数据目录（WSL2 的 ext4.vhdx 在其中）
	Version  int    // 1 或 2，0 表示未读到
	Owner    string // 注册它的 Windows 账号（SID 或用户名）
}

// wslBlindspot Windows 主机上因 WSL 造成的取证盲区声明。
//
// 这是双平台工具特有的一处缺口，而且它的方向很坏：WSL2 把整个 Linux 文件系统
// 封在一个 ext4.vhdx 里，Windows 侧的文件遍历、Webshell 扫描、规则引擎全都进不去，
// 落在里面的东西在 Windows 视角下就是一个几 GB 的普通文件。攻击者用它藏工具是
// 真实手法，而报告里若对此只字不提，读的人无从知道这块地方根本没被看过。
//
// 这不是告警：开发机上装 WSL 极其常见，把它报成风险只会制造噪声。它是声明。
func wslBlindspot(distros []wslDistro, enumeratedBy string) []string {
	if len(distros) == 0 {
		return nil
	}
	names := make([]string, 0, len(distros))
	for _, d := range distros {
		s := d.Name
		if d.Version > 0 {
			s += "（WSL" + itoa(d.Version) + "）"
		}
		if d.Owner != "" {
			s += "，注册账号 " + d.Owner
		}
		names = append(names, s)
	}
	out := []string{
		"本机注册了 " + itoa(len(distros)) + " 个 WSL 发行版：" + strings.Join(names, "；"),
		"这些发行版内部的 Linux 文件系统本次未被检查。WSL2 把整个根文件系统封装在 ext4.vhdx 单个文件里，" +
			"Windows 侧的文件时间线、Webshell 扫描、规则引擎、命令历史都进不去——落在里面的文件在 Windows 视角下只是一个大文件",
		"WSL 里的进程同样不在本次进程列表内（WSL2 跑在独立的轻量虚拟机中，有自己的 PID 命名空间与网络栈）",
	}
	for _, d := range distros {
		if d.BasePath != "" {
			out = append(out, "发行版 "+d.Name+" 的数据目录："+d.BasePath)
		}
	}
	out = append(out,
		"补齐办法：`wsl -d <发行版名>` 进入后，在其中运行本工具的 Linux 版（同一份 Guardian，GOOS=linux 构建），两侧结果合起来看")
	if enumeratedBy != "" {
		// 又一处「未采集 vs 无记录」：WSL 发行版按 Windows 账号注册在各自的
		// 用户配置单元下，以另一个账号的身份跑，别人的发行版根本枚举不到。
		out = append(out, "本次以 "+enumeratedBy+" 的身份枚举注册表；WSL 发行版按 Windows 账号分别注册，"+
			"其他账号注册的发行版不在上表内，需以对应账号或管理员身份重跑本工具才能看全")
	}
	return out
}

// runtimeEnvInputs 组装一份 RuntimeEnv 所需的全部原始素材。
//
// 全部由采集层读好后传进来，这一层不碰文件系统——这样「WSL 里的 Docker 容器」
// 「DMI 被抹掉的 KVM」「cgroup v2 下的 containerd」这些手上没有的环境，都能在
// 开发机上用几行字符串复现出来验证。
type runtimeEnvInputs struct {
	Container   containerInputs
	ProcVersion string // /proc/version
	OSRelease   string // /proc/sys/kernel/osrelease
	RunWSLDir   bool   // /run/WSL 是否存在
	SysVendor   string // /sys/class/dmi/id/sys_vendor
	ProductName string // /sys/class/dmi/id/product_name
	BoardVendor string // /sys/class/dmi/id/board_vendor
	CPUInfo     string // /proc/cpuinfo
}

// buildRuntimeEnv 把各路判定汇成一份运行环境自证。
//
// 这些环境不是互斥的——WSL 里跑 Docker、虚拟机里跑 Kubernetes 都是日常配置。
// 所以判据各自独立跑完，Kind 取其中「视野最受限」的一档（容器 > WSL > 虚拟机 >
// 物理机），而 Scope 把受限的那几层依次累加：一个跑在 WSL 里的容器，既看不到
// 宿主 Windows，也看不到 WSL 发行版本身，两条限制都得说。
func buildRuntimeEnv(in runtimeEnvInputs) RuntimeEnv {
	var env RuntimeEnv

	inContainer, cPlatform, cEvidence := detectContainer(in.Container)
	isWSL, wslVer, wEvidence := detectWSL(in.ProcVersion, in.OSRelease, in.RunWSLDir)
	virtName, virtEvidence := virtFromDMI(in.SysVendor, in.ProductName, in.BoardVendor)
	hypFlag := cpuHasHypervisorFlag(in.CPUInfo)

	// container=wsl 被 detectContainer 有意排除（它标记的不是容器运行时），但它
	// 本身确实是一条 WSL 证据——排除不等于丢弃，判据归错了档不代表事实不成立。
	if isWSL && strings.EqualFold(parseProc1Environ(in.Container.Proc1Environ), "wsl") {
		wEvidence = append(wEvidence, "PID 1 的环境变量含 container=wsl（/proc/1/environ）——这是 WSL 自己打的标记，不代表处在容器里")
	}

	env.Evidence = append(env.Evidence, cEvidence...)
	env.Evidence = append(env.Evidence, wEvidence...)
	if virtEvidence != "" {
		env.Evidence = append(env.Evidence, virtEvidence)
	}
	if hypFlag {
		env.Evidence = append(env.Evidence, "CPU flags 含 hypervisor 位（/proc/cpuinfo），说明本机跑在虚拟化之上")
	}

	switch {
	case inContainer:
		env.Kind, env.Platform, env.Isolated = envContainer, cPlatform, true
		env.Scope = containerScope(cPlatform)
		if isWSL {
			env.Scope = append(env.Scope, wslScope(wslVer)...)
		}
	case isWSL:
		env.Kind, env.Platform, env.Isolated = envWSL, wslVer, true
		env.Scope = wslScope(wslVer)
	case virtName != "":
		env.Kind, env.Platform = envVirtual, virtName
		env.Scope = virtScope(virtName)
	case hypFlag:
		// 跑在虚拟化之上是确定的，是哪一家却认不出来。这件事本身值得单独说：
		// 云厂商定制镜像会这样，刻意抹掉 DMI 特征来对抗虚拟机检测的沙箱也会这样。
		env.Kind, env.Platform = envVirtual, "未识别的虚拟化平台"
		env.Scope = append(virtScope(""),
			"CPU 报告了 hypervisor 位，但 DMI/SMBIOS 里没有可识别的厂商特征——"+
				"可能是云厂商的定制镜像，也可能是刻意抹去了虚拟化标识，两者在此无法区分")
	default:
		// 走到这里说明既没有容器痕迹也没有虚拟化痕迹。敢不敢写「物理机」，
		// 取决于容器判据这一次到底可不可信——见 cgroupLooksLikeHost 的注释。
		if isHost, conclusive := cgroupLooksLikeHost(in.Container.Proc1Cgroup); isHost && conclusive {
			env.Kind = envPhysical
			env.Scope = physicalScope()
			env.Evidence = append(env.Evidence, "/proc/1/cgroup 为宿主机形态（多行 cgroup v1 路径且不含任何容器标记）")
		} else {
			env.Kind = envUnknown
			env.Scope = unknownScope()
		}
	}
	return env
}

// firstLine 返回文本首个非空行（已 TrimSpace）。
//
// 用于把 /proc/version、systemd 单元内容这类多行文本压成一句摘要。原先它待在
// schedmod_linux.go 里，是个纯字符串函数却锁在 //go:build linux 后面——按本项目的
// 规矩这类函数一律下沉到不带标签的文件，否则它在开发机上永远无法被测到。
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}
