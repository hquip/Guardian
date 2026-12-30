package host

import (
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

// 这一组测试的价值全在「手上没有的环境」上：容器、K8s Pod、WSL、各家云的虚拟机，
// 开发机上一个都没有。判据放在不带平台标签的解析层，才能像下面这样用几行字符串
// 复现出来——否则它们只能靠上真环境碰运气，而运气不好的方向是安静判错。

func TestCgroupContainerKind(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{"Docker cgroup v1", "11:memory:/docker/9f4a2b1c3d4e5f60718293a4b5c6d7e8\n10:cpu,cpuacct:/docker/9f4a2b1c", "Docker"},
		{"Kubernetes Pod", "11:memory:/kubepods/burstable/pod3f4e-11d2/a1b2c3d4\n10:cpu:/kubepods/burstable/pod3f4e-11d2/a1b2c3d4", "Kubernetes"},
		{"LXC", "9:devices:/lxc/mycontainer", "LXC"},
		{"systemd-nspawn", "1:name=systemd:/machine.slice/machine-ubuntu.scope", "systemd-nspawn"},
		{"宿主机 cgroup v1", "11:memory:/\n10:cpu,cpuacct:/\n1:name=systemd:/init.scope", ""},
		{"宿主机 cgroup v2", "0::/init.scope", ""},
		{"空内容", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, line := cgroupContainerKind(c.content)
			if got != c.want {
				t.Errorf("判成 %q，应为 %q", got, c.want)
			}
			// 命中时必须把原文交出来，只给结论的取证结果是不可复核的。
			if got != "" && line == "" {
				t.Error("命中了却没给出依据原文，人无法自己复核")
			}
		})
	}
}

// TestCgroupKubernetesBeatsContainerd K8s 节点上两种标记同时出现，必须报 Kubernetes。
//
// 排查路径完全不同：报 Kubernetes 会去看 Pod、ServiceAccount、集群侧；报 containerd
// 只会让人在本机翻 ctr 的容器列表。cgroupContainerKind 里那张表的顺序就是这条判定，
// 本用例把这个隐式依赖钉死。
func TestCgroupKubernetesBeatsContainerd(t *testing.T) {
	const c = "0::/kubepods/besteffort/pod9c1e/cri-containerd-4f2a8b.scope"
	if got, _ := cgroupContainerKind(c); got != "Kubernetes" {
		t.Errorf("K8s Pod 的 cgroup 被判成 %q——探针表的顺序被改动了，Kubernetes 必须排在 containerd 之前", got)
	}
}

// TestCgroupV2CannotConcludeHost 这是本文件最要紧的一条。
//
// cgroup v1 时代「/proc/1/cgroup 里没有 docker 字样」几乎等于不在容器里。到了
// cgroup v2 + cgroup 命名空间，容器内部读到的就是干干净净一行 0::/，和宿主机
// PID 1 读到的一模一样。这条判据的失效方向是「把容器判成宿主机」——不报错、
// 不崩溃，只是安静地给出一个让整份报告失去意义的结论。
func TestCgroupV2CannotConcludeHost(t *testing.T) {
	isHost, conclusive := cgroupLooksLikeHost("0::/\n")
	if conclusive {
		t.Error("把 cgroup v2 的 0::/ 当成了可信判据——容器内部读到的与宿主机完全一致，据此断言宿主机会让整份报告失去意义")
	}
	if isHost {
		t.Error("判不出来时却回答了「是宿主机」")
	}

	if _, conclusive := cgroupLooksLikeHost(""); conclusive {
		t.Error("什么都没读到，却给出了可信结论")
	}

	// v1 风格的多行输出里没有容器标记，这时「不在容器里」是可信的。
	isHost, conclusive = cgroupLooksLikeHost("11:memory:/\n10:cpu,cpuacct:/\n1:name=systemd:/init.scope")
	if !isHost || !conclusive {
		t.Errorf("宿主机的 cgroup v1 形态没被认出来：isHost=%v conclusive=%v", isHost, conclusive)
	}
}

func TestRootFSType(t *testing.T) {
	cases := []struct {
		name      string
		mountinfo string
		want      string
	}{
		{
			"容器 overlay rootfs",
			"1341 1340 0:127 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/AB,upperdir=/var/lib/docker/overlay2/xy/diff",
			"overlay",
		},
		{
			// 可选字段（shared:1）个数不固定，按固定下标取 fstype 会在这行上错位——
			// 而错位的结果是把宿主机的 ext4 读成别的字符串，判定跟着一起错。
			"宿主机带 shared 可选字段",
			"25 0 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro",
			"ext4",
		},
		{
			"多个可选字段",
			"25 0 259:2 / / rw shared:1 master:2 propagate_from:3 - xfs /dev/sda1 rw",
			"xfs",
		},
		{
			// 根挂载不一定是第一行，别的挂载点不能被误当成根。
			"根挂载排在后面",
			"30 25 0:5 / /proc rw - proc proc rw\n25 0 259:2 / / rw shared:1 - btrfs /dev/sda2 rw",
			"btrfs",
		},
		{"没有根挂载", "30 25 0:5 / /proc rw - proc proc rw", ""},
		{"空内容", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, _ := rootFSType(c.mountinfo); got != c.want {
				t.Errorf("读出 %q，应为 %q", got, c.want)
			}
		})
	}
}

func TestParseProc1Environ(t *testing.T) {
	// 采集层把 NUL 换成了换行，但两种都要认——换个读法就悄悄漏掉一整类容器
	// （LXC / Podman / systemd-nspawn 靠的正是这个变量）。
	if got := parseProc1Environ("PATH=/usr/bin\ncontainer=lxc\nHOME=/root"); got != "lxc" {
		t.Errorf("换行分隔读出 %q，应为 lxc", got)
	}
	if got := parseProc1Environ("PATH=/usr/bin\x00container=podman\x00HOME=/root"); got != "podman" {
		t.Errorf("NUL 分隔读出 %q，应为 podman", got)
	}
	if got := parseProc1Environ("PATH=/usr/bin\nHOME=/root"); got != "" {
		t.Errorf("没有 container= 却读出了 %q", got)
	}
}

func TestDetectContainer(t *testing.T) {
	t.Run("live media overlay in QEMU", func(t *testing.T) {
		in := runtimeEnvInputs{
			SysVendor: "QEMU",
			Container: containerInputs{
				Proc1Comm:     "systemd",
				SelfMountinfo: "27 1 0:23 / / rw,noatime shared:1 - overlay overlay rw,seclabel,lowerdir=/run/live/rootfs/filesystem.squashfs/,upperdir=/run/live/overlay/rw,workdir=/run/live/overlay/work",
			},
		}
		env := buildRuntimeEnv(in)
		if env.Kind != model.EnvVirtual || env.Platform != "QEMU/KVM" || env.Isolated {
			t.Fatalf("live media: %+v", env)
		}
		in.Container.DockerEnv = true
		env = buildRuntimeEnv(in)
		if env.Kind != model.EnvContainer || env.Platform != "Docker" {
			t.Fatalf("live overlay hid explicit container marker: %+v", env)
		}
	})

	t.Run("Docker 标记文件", func(t *testing.T) {
		in, plat, ev := detectContainer(containerInputs{DockerEnv: true})
		if !in || plat != "Docker" {
			t.Errorf("in=%v platform=%q", in, plat)
		}
		if len(ev) == 0 {
			t.Error("没有给出依据")
		}
	})

	t.Run("Kubernetes Pod 覆盖底层运行时", func(t *testing.T) {
		in, plat, _ := detectContainer(containerInputs{
			Proc1Cgroup:  "0::/kubepods/besteffort/pod9c1e/cri-containerd-4f2a.scope",
			K8sSecretDir: true,
		})
		if !in || plat != "Kubernetes" {
			t.Errorf("K8s Pod 判成了 in=%v platform=%q", in, plat)
		}
	})

	t.Run("cgroup v2 容器只靠 overlay 判出", func(t *testing.T) {
		// 现代容器最常见的形态：没有 /.dockerenv（非 Docker 运行时），cgroup 退化成
		// 一行 0::/，container= 也没设。rootfs 类型是唯一还站得住的证据。
		in, plat, ev := detectContainer(containerInputs{
			Proc1Cgroup:   "0::/\n",
			Proc1Comm:     "java",
			SelfMountinfo: "1341 1340 0:127 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/containers/l/AB",
		})
		if !in {
			t.Fatal("cgroup 判据退化后就判不出容器了——这正是最危险的失效方向")
		}
		if plat == "" {
			t.Error("判出了容器却没给平台名")
		}
		if !reasonContains(ev, "overlay") {
			t.Errorf("依据里没提 rootfs 类型：%v", ev)
		}
	})

	t.Run("宿主机不误判", func(t *testing.T) {
		in, _, ev := detectContainer(containerInputs{
			Proc1Cgroup:   "11:memory:/\n1:name=systemd:/init.scope",
			Proc1Comm:     "systemd",
			SelfMountinfo: "25 0 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw",
		})
		if in {
			t.Errorf("干净的宿主机被判成了容器：%v", ev)
		}
	})

	t.Run("PID 1 不是 init 时不单独定案", func(t *testing.T) {
		// 精简发行版的 PID 1 本来就可能不在表里。让这一条独立触发，会把一批
		// 正常的最小化系统整片报成容器。
		in, _, ev := detectContainer(containerInputs{
			Proc1Cgroup:   "11:memory:/\n1:name=systemd:/init.scope",
			Proc1Comm:     "runsvdir",
			SelfMountinfo: "25 0 259:2 / / rw shared:1 - ext4 /dev/sda1 rw",
		})
		if in {
			t.Error("仅凭 PID 1 的名字就判成了容器")
		}
		if !reasonContains(ev, "不足以判定") {
			t.Errorf("提到了 PID 1 却没说明这一条不足以定案：%v", ev)
		}
	})
}

func TestDetectWSL(t *testing.T) {
	t.Run("WSL2", func(t *testing.T) {
		is, ver, ev := detectWSL(
			"Linux version 5.15.90.1-microsoft-standard-WSL2 (root@build) #1 SMP",
			"5.15.90.1-microsoft-standard-WSL2\n", false)
		if !is || ver != "WSL2" {
			t.Errorf("is=%v ver=%q", is, ver)
		}
		if len(ev) == 0 {
			t.Error("没有给出依据")
		}
	})
	t.Run("WSL1", func(t *testing.T) {
		is, ver, _ := detectWSL("Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com)",
			"4.4.0-19041-Microsoft\n", false)
		if !is || ver != "WSL1" {
			t.Errorf("is=%v ver=%q", is, ver)
		}
	})
	t.Run("普通 Linux", func(t *testing.T) {
		if is, _, _ := detectWSL("Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)",
			"6.1.0-18-amd64\n", false); is {
			t.Error("普通 Linux 被判成了 WSL")
		}
	})
}

// TestVirtFromDMISurfaceNotHyperV Surface 是物理机，不能因为厂商名叫 Microsoft
// 就被判成 Hyper-V 虚拟机。
//
// 这与 t.cn ⊂ moonshot.cn、kylin ⊂ kylinsec 是同一类错误：短标识符出现在更长的
// 正常字符串里，判定静静地错掉。这里的代价是把一台物理机的报告写上「虚拟机，
// 宿主机需另行排查」，让人去查一台根本不存在的宿主。
func TestVirtFromDMISurfaceNotHyperV(t *testing.T) {
	if name, _ := virtFromDMI("Microsoft Corporation", "Surface Laptop 4", "Microsoft Corporation"); name != "" {
		t.Errorf("Surface 物理机被判成了 %q——只匹配厂商名不看 product_name 的老毛病", name)
	}
	if name, _ := virtFromDMI("Microsoft Corporation", "Virtual Machine", "Microsoft Corporation"); name != "Hyper-V" {
		t.Errorf("真正的 Hyper-V 虚拟机判成了 %q", name)
	}
}

func TestVirtFromDMI(t *testing.T) {
	cases := []struct {
		vendor, product, board, want string
	}{
		{"VMware, Inc.", "VMware Virtual Platform", "Intel Corporation", "VMware"},
		{"innotek GmbH", "VirtualBox", "Oracle Corporation", "VirtualBox"},
		{"QEMU", "Standard PC (i440FX + PIIX, 1996)", "", "QEMU/KVM"},
		{"Alibaba Cloud", "Alibaba Cloud ECS", "", "阿里云"},
		{"Tencent Cloud", "CVM", "", "腾讯云"},
		{"Amazon EC2", "t3.medium", "", "AWS EC2"},
		{"Xen", "HVM domU", "", "Xen"},
		{"Parallels International GmbH", "Parallels ARM Virtual Machine", "", "Parallels"},
		// 真实物理机：三条都不该命中。
		{"LENOVO", "20XW004UCD", "LENOVO", ""},
		{"Dell Inc.", "PowerEdge R740", "Dell Inc.", ""},
		{"", "", "", ""},
	}
	for _, c := range cases {
		t.Run(c.vendor+"/"+c.product, func(t *testing.T) {
			got, ev := virtFromDMI(c.vendor, c.product, c.board)
			if got != c.want {
				t.Errorf("判成 %q，应为 %q", got, c.want)
			}
			if got != "" && !strings.Contains(ev, c.vendor) {
				t.Errorf("依据里没有原始 DMI 串：%q", ev)
			}
		})
	}
}

func TestCPUHasHypervisorFlag(t *testing.T) {
	const virt = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae hypervisor lahf_lm\n"
	const bare = "processor\t: 0\nvendor_id\t: GenuineIntel\nflags\t\t: fpu vme de pse tsc msr pae lahf_lm abm\n"
	if !cpuHasHypervisorFlag(virt) {
		t.Error("有 hypervisor 位却没认出来")
	}
	if cpuHasHypervisorFlag(bare) {
		t.Error("物理机被判成了虚拟机")
	}
	// model name 里恰好带 "hypervisor" 字样不能算数——只认 flags 那一行。
	if cpuHasHypervisorFlag("model name\t: Some hypervisor-ready CPU\nflags\t\t: fpu vme\n") {
		t.Error("把非 flags 行里的字样当成了 hypervisor 位")
	}
}

func TestParseCapEff(t *testing.T) {
	full, ok := parseCapEff("Name:\tbash\nCapEff:\t0000003fffffffff\nSeccomp:\t0\n")
	if !ok || full&(1<<capSysAdmin) == 0 {
		t.Errorf("特权容器的全开 capability 没认出来：ok=%v mask=%x", ok, full)
	}
	// Docker 默认的 capability 集合不含 CAP_SYS_ADMIN，不能报。
	def, ok := parseCapEff("CapEff:\t00000000a80425fb\n")
	if !ok {
		t.Fatal("常规 CapEff 读不出来")
	}
	if def&(1<<capSysAdmin) != 0 {
		t.Error("Docker 默认 capability 被判成了含 CAP_SYS_ADMIN——会把每个普通容器都报成可逃逸")
	}
	if _, ok := parseCapEff("Name:\tbash\n"); ok {
		t.Error("没有 CapEff 行却报了成功")
	}
}

func TestEscapeSurface(t *testing.T) {
	t.Run("docker.sock 挂进容器", func(t *testing.T) {
		score, reasons := escapeSurface("", "", true)
		if score < shared.RiskHighMin {
			t.Errorf("容器内可见 docker.sock 应判 high，实际 %d 分", score)
		}
		if !reasonContains(reasons, "docker.sock") {
			t.Errorf("理由没点名 docker.sock：%v", reasons)
		}
	})

	t.Run("宿主根目录挂进容器", func(t *testing.T) {
		const mi = "1400 1341 259:2 / /host rw,relatime - ext4 /dev/nvme0n1p2 rw"
		score, reasons := escapeSurface(mi, "", false)
		if score == 0 {
			t.Fatal("宿主目录 bind mount 没被发现")
		}
		if !reasonContains(reasons, "/host") {
			t.Errorf("理由没给出挂载点：%v", reasons)
		}
	})

	t.Run("普通容器不报", func(t *testing.T) {
		const mi = "1341 1340 0:127 / / rw,relatime - overlay overlay rw\n1350 1341 0:5 / /proc rw - proc proc rw"
		score, reasons := escapeSurface(mi, "CapEff:\t00000000a80425fb\n", false)
		if score != 0 {
			t.Errorf("一个没有逃逸面的普通容器被报了 %d 分：%v", score, reasons)
		}
	})

	t.Run("挂载点前缀不能误伤", func(t *testing.T) {
		// /hostname-cache 不是 /host。同一类的短串匹配陷阱。
		score, _ := escapeSurface("1400 1341 259:2 / /hostname-cache rw - ext4 /dev/sda1 rw", "", false)
		if score != 0 {
			t.Error("/hostname-cache 被当成了宿主根挂载 /host")
		}
	})
}

func TestBuildRuntimeEnv(t *testing.T) {
	t.Run("容器优先于虚拟机", func(t *testing.T) {
		// 云上的容器：DMI 读到的是承载它的虚拟机。Kind 必须取更受限的那一档，
		// 但虚拟化信息仍要留在 Evidence 里。
		env := buildRuntimeEnv(runtimeEnvInputs{
			Container:   containerInputs{DockerEnv: true, Proc1Cgroup: "0::/"},
			SysVendor:   "Alibaba Cloud",
			ProductName: "Alibaba Cloud ECS",
		})
		if env.Kind != model.EnvContainer || !env.Isolated {
			t.Errorf("Kind=%q Isolated=%v", env.Kind, env.Isolated)
		}
		if !reasonContains(env.Evidence, "Alibaba Cloud") {
			t.Errorf("虚拟化信息被丢掉了：%v", env.Evidence)
		}
		if !reasonContains(env.Scope, "不是宿主机") {
			t.Errorf("适用范围没说清视野边界：%v", env.Scope)
		}
	})

	t.Run("WSL 里的容器两层限制都要说", func(t *testing.T) {
		env := buildRuntimeEnv(runtimeEnvInputs{
			Container:   containerInputs{DockerEnv: true},
			ProcVersion: "Linux version 5.15.90.1-microsoft-standard-WSL2",
			OSRelease:   "5.15.90.1-microsoft-standard-WSL2",
		})
		if env.Kind != model.EnvContainer {
			t.Errorf("Kind=%q", env.Kind)
		}
		if !reasonContains(env.Scope, "宿主机") || !reasonContains(env.Scope, "Windows") {
			t.Errorf("容器与 WSL 两层限制没有都说明：%v", env.Scope)
		}
	})

	t.Run("虚拟机视野完整", func(t *testing.T) {
		env := buildRuntimeEnv(runtimeEnvInputs{
			Container:   containerInputs{Proc1Cgroup: "11:memory:/\n1:name=systemd:/init.scope", Proc1Comm: "systemd"},
			SysVendor:   "VMware, Inc.",
			ProductName: "VMware Virtual Platform",
			CPUInfo:     "flags\t: fpu hypervisor\n",
		})
		if env.Kind != model.EnvVirtual || env.Platform != "VMware" {
			t.Errorf("Kind=%q Platform=%q", env.Kind, env.Platform)
		}
		// 虚拟机不是受限视野。标成受限会让人去做无谓的复查，也会稀释掉
		// 容器那条声明真正的分量。
		if env.Isolated {
			t.Error("虚拟机被标成了受限视野——它对客户机而言就是一台完整主机")
		}
		if !reasonContains(env.Scope, "视野是完整的") {
			t.Errorf("没有说明虚拟机的视野是完整的：%v", env.Scope)
		}
	})

	t.Run("虚拟化特征被抹掉", func(t *testing.T) {
		env := buildRuntimeEnv(runtimeEnvInputs{
			Container: containerInputs{Proc1Cgroup: "11:memory:/\n1:name=systemd:/init.scope", Proc1Comm: "systemd"},
			CPUInfo:   "flags\t: fpu vme hypervisor lahf_lm\n",
		})
		if env.Kind != model.EnvVirtual {
			t.Errorf("CPU 报了 hypervisor 位却没判成虚拟机：Kind=%q", env.Kind)
		}
		if !reasonContains(env.Scope, "抹去") {
			t.Errorf("没有说明「跑在虚拟化上但认不出是哪家」：%v", env.Scope)
		}
	})

	t.Run("物理机", func(t *testing.T) {
		env := buildRuntimeEnv(runtimeEnvInputs{
			Container: containerInputs{
				Proc1Cgroup:   "11:memory:/\n10:cpu,cpuacct:/\n1:name=systemd:/init.scope",
				Proc1Comm:     "systemd",
				SelfMountinfo: "25 0 259:2 / / rw shared:1 - ext4 /dev/nvme0n1p2 rw",
			},
			SysVendor:   "LENOVO",
			ProductName: "20XW004UCD",
			CPUInfo:     "flags\t: fpu vme de pse\n",
		})
		if env.Kind != model.EnvPhysical || env.Isolated {
			t.Errorf("Kind=%q Isolated=%v", env.Kind, env.Isolated)
		}
	})
}

// TestBuildRuntimeEnvUnknownNotHost 判不出来时绝不能悄悄落到「物理机」。
//
// 场景是真实存在的：cgroup v2 + 非 overlay 存储驱动（devicemapper/zfs/btrfs）
// 的容器，三路判据同时失效。这时写「物理机」，等于把一份只覆盖了容器的报告
// 盖上「整台宿主机体检合格」的章——本维度存在的全部意义就是拦住这一下。
func TestBuildRuntimeEnvUnknownNotHost(t *testing.T) {
	env := buildRuntimeEnv(runtimeEnvInputs{
		Container: containerInputs{Proc1Cgroup: "0::/\n"},
	})
	if env.Kind == model.EnvPhysical {
		t.Fatal("判据全部失效时却断言了「物理机」——容器内读到的 0::/ 与宿主机完全一致，这个方向的错会让人把容器的报告当成宿主机的体检单")
	}
	if env.Kind != model.EnvUnknown {
		t.Errorf("Kind=%q，应为 %q", env.Kind, model.EnvUnknown)
	}
	if !reasonContains(env.Scope, "这不等于「不在容器里」") {
		t.Errorf("没有点明「判不出来 ≠ 不在容器里」：%v", env.Scope)
	}
	// 必须给出人工复核的具体跑法，这是本项目取证自证的固定要求。
	if !reasonContains(env.Scope, "systemd-detect-virt") {
		t.Errorf("没有给出复核办法：%v", env.Scope)
	}
}

// TestBuildRuntimeEnvWSLNotContainer WSL 不能被判成容器。
//
// 这组输入是在本机 WSL 里跑出来的真实字符串，不是构造的：WSL2 的 PID 1 环境变量
// 里带着 container=wsl，于是整台 WSL 被判成「容器运行时 wsl」，适用范围声明写着
// 「容器里没有 wtmp 记录是正常现象」「容器通常没有 systemd 与 cron」——对 WSL 逐条
// 都不成立，而报告最后还追加了一句「本容器存在通往宿主机的逃逸面」（WSL 里默认
// 就是 root，CapEff 全开，命中了 CAP_SYS_ADMIN 那条判据）。
//
// 三处错误没有一处会报错或崩溃，它们只是安静地把一台开发机描述成了一个可逃逸的
// 容器。判错的方向还特别坏：读报告的人会去找 docker、去查 docker.sock，而真正该
// 说的那句「Windows 侧一条都没采集」被容器话术盖掉了。
func TestBuildRuntimeEnvWSLNotContainer(t *testing.T) {
	env := buildRuntimeEnv(runtimeEnvInputs{
		Container: containerInputs{
			Proc1Environ:  "container=wsl\nWSL_INTEROP=/run/WSL/8_interop\nPATH=/usr/bin:/bin",
			Proc1Comm:     "init",
			Proc1Cgroup:   "0::/init.scope",
			SelfMountinfo: "23 1 8:32 / / rw,relatime - ext4 /dev/sdc rw,discard,errors=remount-ro",
		},
		ProcVersion: "Linux version 5.15.167.4-microsoft-standard-WSL2 (root@f9c826d3017f) #1 SMP",
		OSRelease:   "5.15.167.4-microsoft-standard-WSL2",
		CPUInfo:     "flags\t: fpu vme de pse tsc hypervisor lahf_lm\n",
	})

	if env.Kind == model.EnvContainer {
		t.Fatalf("WSL 被判成了容器（Platform=%q）——container=wsl 是 WSL 自己打的标记，"+
			"顺着这个结论排查的人会去找 docker 和 docker.sock，而 Windows 侧什么都没采集这件事没人提", env.Platform)
	}
	if env.Kind != model.EnvWSL || env.Platform != "WSL2" {
		t.Errorf("Kind=%q Platform=%q，应为 %q / WSL2", env.Kind, env.Platform, model.EnvWSL)
	}
	if !env.Isolated {
		t.Error("WSL 没有标成受限视野——Windows 侧的注册表自启、服务、事件日志一条都不在结果里")
	}
	// 排除不等于丢弃：这条证据本身是真的，只是归错了档。
	if !reasonContains(env.Evidence, "container=wsl") {
		t.Errorf("container=wsl 这条证据被整个丢掉了：%v", env.Evidence)
	}
	// 容器专属话术一句都不能出现，它们对 WSL 全是假的。
	for _, bad := range []string{"容器通常没有 systemd", "PID 命名空间", "镜像"} {
		if reasonContains(env.Scope, bad) {
			t.Errorf("适用范围里混进了容器话术 %q，对 WSL 不成立：%v", bad, env.Scope)
		}
	}
	if !reasonContains(env.Scope, "Windows") {
		t.Errorf("没有说明 Windows 主机侧一概未采集：%v", env.Scope)
	}
}

// TestPadLatin 同样来自真机：渲染出来的是「这个容器运行时 wsl内部的视野」。
func TestPadLatin(t *testing.T) {
	cases := map[string]string{
		"Docker":     " Docker ",
		"容器":         "容器",
		"容器运行时 wsl":  "容器运行时 wsl ",
		"VMware":     " VMware ",
		"":           "",
		"  Podman  ": " Podman ",
		"腾讯云 CVM":    "腾讯云 CVM ",
	}
	for in, want := range cases {
		if got := padLatin(in); got != want {
			t.Errorf("padLatin(%q) = %q，应为 %q", in, got, want)
		}
	}
	// 端到端确认拼出来的句子不粘连。
	if s := containerScope("Docker")[0]; !strings.Contains(s, "这个 Docker 内部") {
		t.Errorf("容器声明首句粘连：%q", s)
	}
	if s := containerScope("容器")[0]; !strings.Contains(s, "这个容器内部") {
		t.Errorf("纯中文名不该被塞进空格：%q", s)
	}
}

func TestWSLBlindspot(t *testing.T) {
	t.Run("没装 WSL 就不说话", func(t *testing.T) {
		if got := wslBlindspot(nil, `CORP\zhangsan`); got != nil {
			t.Errorf("本机没有 WSL 却产出了声明：%v", got)
		}
	})

	t.Run("有 WSL 时说清盲区与补齐办法", func(t *testing.T) {
		got := wslBlindspot([]wslDistro{
			{Name: "Ubuntu-22.04", BasePath: `C:\Users\zs\AppData\Local\Packages\Canonical...\LocalState`, Version: 2, Owner: "zs"},
			{Name: "kali-linux", Version: 2, Owner: "zs"},
		}, `CORP\zs`)
		for _, want := range []string{"Ubuntu-22.04", "kali-linux", "ext4.vhdx", "补齐办法"} {
			if !reasonContains(got, want) {
				t.Errorf("声明里缺少 %q：%v", want, got)
			}
		}
		// 又一处「未采集 vs 无记录」：WSL 按 Windows 账号注册，以别的账号跑就看不到。
		if !reasonContains(got, "其他账号注册的发行版不在上表内") {
			t.Errorf("没有说明这份清单可能不全：%v", got)
		}
	})
}

func TestBuildWindowsRuntimeEnv(t *testing.T) {
	t.Run("Hyper-V 虚拟机", func(t *testing.T) {
		env := buildWindowsRuntimeEnv(windowsRuntimeInputs{
			SysVendor: "Microsoft Corporation", ProductName: "Virtual Machine",
		})
		if env.Kind != model.EnvVirtual || env.Platform != "Hyper-V" {
			t.Errorf("Kind=%q Platform=%q", env.Kind, env.Platform)
		}
		if env.Isolated {
			t.Error("虚拟机被标成了受限视野")
		}
	})

	t.Run("Windows 容器", func(t *testing.T) {
		env := buildWindowsRuntimeEnv(windowsRuntimeInputs{
			InContainer: true, ContainerWhy: "注册表存在服务 cexecsvc",
		})
		if env.Kind != model.EnvContainer || !env.Isolated {
			t.Errorf("Kind=%q Isolated=%v", env.Kind, env.Isolated)
		}
		// 措辞必须贴 Windows：照搬 Linux 那套 /etc/passwd、systemd、cron
		// 会得到一段看着专业、实际对不上现场的话。
		if reasonContains(env.Scope, "systemd") || reasonContains(env.Scope, "/etc/passwd") {
			t.Errorf("Windows 容器的声明里混进了 Linux 措辞：%v", env.Scope)
		}
		if !reasonContains(env.Scope, "注册表") {
			t.Errorf("没有提到 Windows 侧真正受影响的东西：%v", env.Scope)
		}
	})

	t.Run("物理机", func(t *testing.T) {
		env := buildWindowsRuntimeEnv(windowsRuntimeInputs{
			SysVendor: "LENOVO", ProductName: "20XW004UCD", BoardVendor: "LENOVO",
		})
		if env.Kind != model.EnvPhysical {
			t.Errorf("Kind=%q", env.Kind)
		}
	})

	t.Run("读不到 DMI 时不硬判", func(t *testing.T) {
		env := buildWindowsRuntimeEnv(windowsRuntimeInputs{})
		if env.Kind != model.EnvUnknown {
			t.Errorf("读不到 DMI 却判成了 %q", env.Kind)
		}
		// 但要说清这不影响采集完整性——Windows 侧没有容器那样的命名空间遮挡。
		if !reasonContains(env.Scope, "不影响各采集维度的结论") {
			t.Errorf("没有区分「判不出环境」与「采集有缺口」：%v", env.Scope)
		}
	})

	t.Run("WSL 盲区与环境判定无关", func(t *testing.T) {
		// 物理机、虚拟机、容器里都可能装着 WSL，缺口一样存在。
		env := buildWindowsRuntimeEnv(windowsRuntimeInputs{
			SysVendor: "LENOVO", ProductName: "20XW004UCD",
			WSLDistros:    []wslDistro{{Name: "Ubuntu-22.04", Version: 2}},
			WSLEnumerator: "zs",
		})
		if len(env.Blindspots) == 0 {
			t.Error("物理机上的 WSL 盲区被漏掉了")
		}
	})
}

func TestFirstLine(t *testing.T) {
	if got := shared.FirstLine("\n\n  Linux version 6.1.0  \nmore"); got != "Linux version 6.1.0" {
		t.Errorf("firstLine=%q", got)
	}
	if got := shared.FirstLine("   \n\t\n"); got != "" {
		t.Errorf("全空白应返回空串，实际 %q", got)
	}
}
