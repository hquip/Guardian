# Guardian · 应急响应排查工具（纯 Go）

Windows / Linux / macOS 主机应急响应（DFIR）排查工具，**100% Go 实现**：无 CGO、单文件、零外部运行时依赖。一条 `go build` 即可产出多平台单文件，适合带到现场或上服务器排查。

## 功能维度

| 维度 | 说明 |
|---|---|
| 进程 | 全量枚举 + 瞬时 CPU 采样；挖矿家族、反弹 shell/编码执行、伪装系统进程、临时目录落地等启发式评分；**进程树异常**（Web/DB 服务派生 shell/解释器 = Webshell/RCE 命令执行信号） |
| 内存马 / 进程注入 | 并发扫描进程内存区：私有可执行内存中的 PE/ELF 镜像头（反射 DLL/手动映射注入，低误报）+ Linux RWX 私有内存；对 java/php/w3wp 等 Web 运行时加权提示「疑似 Web 内存马」（Windows VirtualQueryEx / Linux /proc/pid/maps，纯 Go） |
| 网络 | 全量连接；矿池端口、公网外联、可疑高位端口监听 |
| 自启 / 持久化 | Linux：ld.so.preload / cron / systemd / rc.local / profile；Windows：Run 键 / Winlogon / 启动目录 / 计划任务 / 自启服务；**高级持久化**：IFEO 映像劫持（含 sethc/utilman 等辅助功能「粘滞键后门」）、SilentProcessExit 监视拉起、AppInit_DLLs / AppCertDlls 全局 DLL 注入、用户级 COM 劫持（HKCU CLSID InprocServer32 指向用户可写/脚本化加载器）、Winlogon 扩展项（Taskman / GinaDLL / AppSetup / Notify）、LSA 安全/认证/通知包劫持（凭据窃取 SSP、密码过滤器） |
| 账号安全 | Linux：/etc/passwd·shadow·group·sudoers·authorized_keys（影子账号 UID=0、克隆账号、空口令、隐藏字符用户名、sudo 提权、SSH 免密后门、近期新建）；Windows：本地账号枚举（Guest 启用、隐藏账号 `$`、非内置管理员、无需密码） |
| Webshell / 文件落地 | 扫描 Web 根目录的 PHP/JSP/ASP 等脚本以及 WAR/JAR 内的脚本、Java 类。归档扫描限制文件大小、条目数和解压量；命中可隔离脚本或整个归档 |
| 文件时间线 / 最近落地 | 全盘排查临时目录(/tmp·/dev/shm·%TEMP%) / Web 根 / 用户目录 / 系统 bin / 计划任务目录中近 7 天创建·修改的可疑文件：脚本(php/jsp/sh…)·可执行(exe/so/elf/dll…)·临时目录落地·ELF/PE 伪装头·系统二进制被替换植入·恶意命名(shell/backdoor/frpc…)·隐藏可执行，按风险+时间排序并标注属主/大小/SHA256，命中可一键隔离（对应应急 SOP `find -mtime` 最近文件取证） |
| Web 访问日志 | 解析 apache/nginx/IIS access.log，按来源 IP 聚合：扫描器/攻击工具 UA(sqlmap/nikto/gobuster…)、目录爆破(大量 4xx)、SQL 注入·路径穿越特征、对 Webshell/敏感路径(.env/.git/phpmyadmin)的访问；命中可一键封禁 IP（对应 SOP 查 web 日志、统计高频请求 IP） |
| 命令历史 | 全用户 bash/zsh/PowerShell 历史，识别下载执行(wget\|bash)、反弹 shell(/dev/tcp·nc -e)、提权后门(useradd·authorized_keys)、清除痕迹(history -c)、内网横向(frpc·proxychains)、编码混淆(base64 -d) 等可疑模式 |
| 系统命令完整性 | Linux：rpm -V / dpkg -V 校验 ps/ls/netstat/ss/find/sshd 等关键命令是否被替换植入（内容/大小与软件包记录不符），揪二进制级 Rootkit |
| Rootkit / 隐藏进程 | Linux：/proc 目录枚举 vs 逐 PID stat 比对发现对 readdir 隐藏的进程；**增强**：已知内核级 Rootkit 模块(diamorphine/reptile…)、隐藏监听端口(/proc/net vs ss 比对)、进程 LD_PRELOAD 注入后门 |
| hosts 篡改 | 检测 hosts 屏蔽安全软件/系统更新域名、把域名重定向到公网 IP |
| 勒索病毒 | 各盘根/用户目录扫描勒索信（文件名+正文勒索关键词）；删卷影副本(vssadmin/wmic shadowcopy)、禁用恢复(bcdedit)、清备份(wbadmin) 命令特征 |
| 防御绕过 / 杀软被禁用 | Windows：Defender 整体关闭/实时保护关闭、排除项被添加、WinDefend 服务被禁；清日志(wevtutil cl)等命令特征 |
| 横向移动 | PsExec(PSEXESVC)、WMI 远程执行(wmic /node:)、远程计划任务(schtasks /s)、evil-winrm/wmiexec 命令特征 |
| 日志审计 | Windows：Get-WinEvent 关键事件（1102 清日志 / 4720·4726 账户增删 / 4732 提权组 / 4625 登录爆破（**按来源 IP/账号聚合 TopN** 定位爆破源）/ 4698 计划任务 / 7045 服务安装 / 4688 可疑进程）；**攻击链中后段高级检测**（基于 EventData 结构化字段，**语言无关**、命中标注 MITRE ATT&CK）：4624(类型10) RDP 远程登录、4648 跨主机显式凭据(横向)、4672 敏感权限(SeDebug)、4662 DCSync 凭据复制(T1003.006)、4663/4656 LSASS 内存访问(转储 T1003.001)、5145/5140 管理共享访问(T1021.002)、4765/4766 SID History 注入(T1134.005)、5136 AD 对象篡改(RBCD/影子凭据/SPN/GPO/ACL DCSync)、4738/4742 账户属性高危变更(AS-REP Roast/委派/无密码)、4732 特权组用 well-known SID 判定、4688 命令行 Mimikatz/Kerberoast/Defender 关闭/AMSI 绕过/tscon 会话劫持等签名；Linux：auth.log 登录·爆破·sudo + .bash_history 可疑命令 |
| 加固基线审计 (Windows) | Defender 实时/篡改保护、防火墙各 Profile、RDP 网络级认证(NLA)、LSA Protection(RunAsPPL，防 LSASS 转储)、SMBv1、PowerShell ScriptBlock 日志、Guest 账号等基线项评分并产出整改清单（并入「自启/持久化」维度） |
| 服务提权面 (Windows) | 未引用服务路径(Unquoted Service Path，T1574.009 可被同级可写目录恶意 exe 劫持提权)、AlwaysInstallElevated(双键=1 时任意 MSI 以 SYSTEM 安装，本地提权) |
| 执行痕迹深化 (Windows) | 解析 Prefetch 运行次数和时间、LNK / JumpList 目标和参数、ShimCache 文件记录及可读取的 SRUM 应用和网络用量；检查下载来源标记和 USN 删除/重命名记录，对系统卷 NTFS `$MFT` 默认限量（64 MiB / 15 秒，`-mft-full` 读取全部）扫描已删除的可执行文件/脚本记录及异常时间差，辅以指定目录抽查。权限和采集上限见来源状态，原始件仍随证据包留存 |
| 证据固定 / 内存取证 | `-evidence` 打包关键注册表(Run/Services/Winlogon/IFEO)+事件日志(.evtx)+Prefetch+原始 hive → zip + SHA256 清单；`-dump-pid` comsvcs MiniDump 进程完整内存；`-procgraph` 进程取证画像(路径/模块/连接)；Linux 同名能力对等 |
| 持久化盲区 (Windows) | BITS Jobs(T1197) / Netsh Helper DLL(T1546.007) / Print Monitor(T1547.010) / Active Setup(T1547.014) / Time Provider(T1547.003) / 屏保劫持(T1546.002) / AppCompat Shim·.sdb(T1546.011) / Office Test 加载项(T1137.002)，仅报指向非系统目录·非默认值的可疑项 |
| 凭据明文残留 (Windows) | GPP cpassword(T1552.006) / unattend·sysprep 应答文件口令(T1552.001) / 凭据管理器(cmdkey) / 浏览器密码库存在性(T1555.003) |
| 网络面审计 (Windows) | netsh portproxy 端口转发(T1090) / hosts 篡改(屏蔽杀软·更新或指向恶意 IP) / 系统代理·PAC(AutoConfigURL 流量劫持) / 防火墙对可疑目录程序的入站放行 |
| 系统完整性 (Windows) | 关键系统文件 Authenticode 签名校验 / 未签名驱动 + BYOVD(loldrivers)匹配 / VSS 卷影副本枚举 / 可疑 ADS 备用数据流(T1564.004) |
| 执行痕迹再补 (Windows) | BAM·DAM 程序最后运行时间 / MUICache / 出站 RDP 连接历史(T1021.001) / 最近访问 LNK |
| 加固审计扩展 (Windows) | UAC(EnableLUA) / 进程创建审计(4688)+命令行记录 / AppLocker·应用白名单 是否配置 |
| 时间戳篡改检测 (T1070.006) | 攻击者一条 `touch -r` / `SetFileTime` 就能把落地文件的 mtime 抹成一年前，让它同时从文件时间线、攻击时间线和 `find -mtime` 排查里消失——**不检测等于默认时间线说的都是真话**。判据是时间戳之间的逻辑矛盾：Linux 的 inode ctime 用户态改不动（改 mtime 反而会刷新它），mtime 早于/晚于 ctime 都是硬证据；Windows 看 mtime 与 NTFS 创建时间的倒挂；再叠加篡改工具的形态指纹（亚秒位全为 0、多个时间戳同一整秒）。命中的文件即便 mtime 已被推到回溯窗口之外，也会靠可信时间戳被捞回时间线，并**改按 ctime / 创建时间排序**（否则事件落在错误位置，分析员划定的入侵窗口会整体偏掉——这正是篡改想要的效果）。包管理器目录下的解包倒挂、复制搬入等常见误报源已降权处理 |
| 攻击时间线 (Super Timeline) | 聚合文件落地 / Web 攻击 / 日志事件 / 账号活动 / 可疑进程等带时间戳的高危·可疑痕迹到统一时间轴，按时间排序还原「弱口令→传 shell→提权→建后门」攻击链；被判定时间戳篡改的文件按可信时间入线 |
| 银狐木马识别 | 专项识别银狐(ValleyRAT/Winos)家族：落地文件/模块、计划任务·服务·注册表键（HKCU\Console\1、IpDates_info、mscfile 劫持）、cloudflared 本地隧道、已知 C2 域名/IP/端口；命中升高危并打横幅 |
| 威胁情报(IOC) | 导入哈希 / IP / 域名 / 关键词，命中即升为高危并标注原因；**IOC 自动提取**：把本次发现的高危哈希/IP/路径导出成清单，供其它主机 `-ioc` 复用 |
| 白名单基线 | 导入路径/哈希/IP/域名/关键词白名单，命中项扫描后降级为正常，压制已知良性的误报 |
| 处置动作 | 结束进程 / 隔离文件 / 封禁·解封 IP（Windows `netsh` / Linux `iptables`+`ip6tables` / macOS `pfctl` anchor）/ 禁用·启用·删除账号（Windows `net user` / Linux `usermod`·`userdel` / macOS `pwpolicy`·`dscl`）/ 删除服务与计划任务（Windows `sc`·`schtasks` / Linux `systemctl`·受限 cron 文件 / macOS `launchctl bootout`·受限 Launch plist）/ 主机网络隔离·解除隔离（Web 端二次确认）。危险动作有硬护栏：拒绝结束系统核心进程、按 SID/UID 拒绝删除内置管理员与 root、拒绝隔离软链与系统核心文件、工业主机开启 `-ot-guard` 时拒绝断网与杀进程；隔离与封禁均幂等可逆，Windows 隔离前导出原防火墙策略供还原。**每个动作（含被护栏拦下的失败尝试）逐条写入审计日志** `~/.guardian/action-audit.log`，Web 端「处置记录」页可查 |
| 数据库与中间件专项 | 数据库入侵排查：MySQL/MariaDB、PostgreSQL、Redis、SQL Server、MongoDB、Oracle，以及国产信创数据库 **达梦 DM8**、**人大金仓 KingbaseES**；中间件审计与自定义 WebRoot 自动发现：Nginx、Apache、IIS、Tomcat、WildFly/JBoss、WebLogic、WebSphere，以及国产中间件 **东方通 TongWeb**、**宝兰德 BES** |
| 企业服务与供应链专项 | 邮件服务器（Exchange / Coremail / Zimbra / Postfix）、OA 与财务系统（泛微 / 致远 / 用友 / 通达）、CI/CD 与运维平台（Jenkins / GitLab / Nacos / XXL-JOB / Zabbix / Grafana）、消息队列·大数据·AI 服务、npm/pip/Maven 依赖与安装脚本投毒、网页篡改/暗链/恶意脚本注入与静态资源基线比对 |
| 虚拟化、云与云办公 | AWS / 阿里云 / 腾讯云 / 华为云 / GCP / Azure 离线审计与安全组·桶暴露面检查（AWS / 阿里云支持 `-cloud-live` 实时只读盘点）；ESXi / vCenter 离线支持包与只读 API 检查（`-vmware-*`）；云办公账号入侵审计（M365 / 飞书 / 钉钉 / 企业微信）；边界安全设备（VPN / 防火墙 / 堡垒机 / WAF）离线日志关联 |
| 离线取证与钓鱼分析 | 独立离线取证分析（EVTX、NTFS/ext4 磁盘镜像、内存转储、证据包）；离线邮件钓鱼、附件与 Office 宏文档分析（`-phish-scan` / `-email-phish`）；多主机扫描结果案件级关联与跨主机横向移动路径还原（`-correlate`） |
| 深度专项检测与国产化 | 单机入侵路径还原（SVG 拓扑 + 断链缺口标注）、数据外泄与 DDoS（受害端/攻击源）检测、GPU 挖矿与 DNS 隧道检测、自定义非默认路径日志发现（`-log-dir`）、标准 Sigma / YARA 规则导入；国产操作系统（银河麒麟 KYSEC / 统信 UOS / openEuler secDetector / ARM64·LoongArch 登录记录）与 macOS 原生取证（LaunchAgents/Daemons、Unified Log、FSEvents、TCC、Open Directory 账号与 SSH 公钥、SIP/Gatekeeper/ALF/FileVault 防护状态、DNS/ARP/监听端口快照、`-evidence` 证据打包） |
| AI 快速恢复 / 溯源 | 基于扫描结果自动生成恢复优先级、根因候选、关键证据、隔离/清除/恢复/验证步骤；明确区分可自动执行、需人工确认、依赖备份系统的动作 |
| AI 专家增强 | 可选接入 OpenAI 兼容 Responses API，把脱敏后的扫描摘要和恢复计划交给模型生成专家级中文溯源、恢复、验证报告；未配置 Key 时自动降级为本地规则报告 |
| 恢复编排 | Windows/Linux 统一生成恢复计划 JSON、PowerShell/Shell 恢复脚本、备份/快照探测、批量多主机恢复运行表；支持 wbadmin/VSS/restic/borg/rsync/timeshift/snapper/Veeam/VMware/Hyper-V/Proxmox/云快照的 runbook 接入 |
| 报告 | 导出自包含暗色 HTML（含**攻击链研判叙事 + 处置建议**）/ 完整 JSON / IOC 清单 / AI 快速恢复与溯源报告 |

风险分级：高危 / 可疑 / 关注 / 正常，按启发式分数着色。

### 工业主机只读检查（OT/ICS）

Guardian 根据本机进程、连接表及已知安装路径识别 SCADA/HMI 和 PLC 工程站，不向工业设备发送探测请求。检查工业协议暴露、PLC 项目 SHA-256 基线及本地日志中的可疑事件；端口和日志规则是线索，不代表已确认攻击。日志和项目读取有上限，权限不足或截断会在采集源明细中显示。

```sh
guardian -cli -ot-guard -ot-dir /path/to/projects,/path/to/logs
guardian -ot-dir /path/to/projects -ot-save-baseline /evidence/ot-baseline.json
guardian -json -ot-dir /path/to/projects -ot-baseline /evidence/ot-baseline.json
```

请仅指定本机磁盘上的目录，并在已知可信的状态下将基线导出到 OT 项目目录以外的新文件。自动识别工业主机后，或设置 `-ot-guard` / `GUARDIAN_OT_HOST=1` 后，Guardian 拒绝网络隔离和结束进程。自动识别不是安全保证；在已知工业场景中应始终显式开启保护，遏制操作交由 OT 运维按现场安全流程处理。

## 构建

需要内置可选的 .NET 内存检查（`-clr-scan`）时，先按下文运行 `make build-clr-agent`，再编译 Go 二进制。仅用 Go 可构建不带 CLR 辅助程序的版本。

```bash
# 本机
go build -o bin/guardian ./cmd/guardian

# 交叉编译到 Linux（纯 Go，无需 C 工具链）
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build -o bin/guardian-linux ./cmd/guardian
# 交叉编译到 Windows
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/guardian.exe ./cmd/guardian
```

`make build` 生成本机二进制；`make build-all GOARCH=amd64` 交叉编译 Linux、Windows 和 Darwin 到 `bin/`。
可单独运行 `make build-linux GOARCH=arm64`、`make build-windows` 或 `make build-darwin`。
`make test` 使用与 CI 一致的 UTC 时区，`make vet` 检查三个平台，`make fmt` 格式化 Go 文件，
`make fmt-check` 只检查格式，`make clean` 移除以上构建产物。

### 容器

```bash
docker build -t guardian .
docker run --rm -p 127.0.0.1:8088:8088 guardian
docker run --rm guardian -version
```

默认以非 root 用户启动 Web 界面。镜像内的扫描只看到容器可见且可读的资源，不能代替在宿主机运行 Guardian。
容器不自带 JDK、.NET 运行时或各类可选采集命令。

### 仓库中的二进制资源

- `agents/clr/publish/` 不再跟踪预编译 DLL 和 JSON。使用 `agents/clr/global.json` 指定的 .NET 8 SDK，
  从仓库源码构建 `clrscan.dll`；第三方 DLL 从官方 NuGet 源还原，并由 `packages.lock.json` 锁定版本及 SHA-512 内容哈希。
  CI 和 Docker 构建会先生成辅助程序，再将其嵌入 Go 二进制。本地构建和验证：

  ```bash
  # Linux / macOS / WSL
  make build-clr-agent
  make verify-clr-agent
  ```

  ```powershell
  # Windows 原生 PowerShell
  .\scripts\build-clr-agent.ps1 -Action build
  .\scripts\build-clr-agent.ps1 -Action verify
  ```

  `verify-clr-agent` 在独立的临时目录构建两次，逐文件比较 SHA-256；如本地已生成待嵌入的文件，也一并比较。
  开启 `-clr-scan` 后，Guardian 通过宿主的 .NET 8 运行时启动辅助程序；未内置辅助程序时会报告缺少依赖，不会报告为检查正常。

- `agents/jvm/agent.jar` 是 JVM 现场扫描用的嵌入式 Java agent，源代码和入口清单与 JAR 同目录。
  例如用 JDK 17 重建 Java 8 字节码的 JAR（Attach API 不在 `--release 8` 的 API 列表中）：

  ```bash
  classes="$(mktemp -d)"
  javac -source 8 -target 8 -Xlint:-options -d "$classes" agents/jvm/Guardian{MemShellAgent,ClassFile,FrameworkRegistry}.java
  jar cfm agents/jvm/agent.jar agents/jvm/MANIFEST.MF -C "$classes" .
  rm -rf "$classes"
  ```

- `collector/forensics/testdata/` 的两个 SQLite 数据库是浏览器历史解析测试夹具，不嵌入发布二进制。
  可用 `python3 collector/forensics/testdata/gen_browser_fixtures.py` 重建。

### 打版本号

发布用的二进制建议注入版本信息。取证产出（HTML 报告、扫描 JSON、证据包清单 `MANIFEST.txt`、
处置审计日志）都会带上这个版本串：同一台主机两次扫描结论不同时，靠它才能分清是主机变了
还是工具的判据变了；对外交付的报告也需要它才自证得了来源。

```bash
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
  -X guardian/buildinfo.Version=$(git describe --tags --always) \
  -X guardian/buildinfo.Commit=$(git rev-parse --short HEAD) \
  -X guardian/buildinfo.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o bin/guardian ./cmd/guardian

./bin/guardian -version
```

不传 `-ldflags` 也不会打印空白：会退到 Go 工具链自动嵌入的 VCS 信息（提交号 + 提交时间），
工作区有未提交改动时提交号带 `-dirty` 后缀——**该后缀意味着这份二进制对应的代码不在任何提交里，
它产出的报告无法被第三方复现**，正式取证不要用 dirty 构建。

> `-X` 的目标路径写错时链接器不报错，注入只会静默失效。改动 `buildinfo` 的包路径或
> 变量名后，务必跑一次 `guardian -version` 确认版本号仍然出得来。

## 用法

```bash
guardian                      # 默认：启动 Web 端并自动打开浏览器（127.0.0.1:8088）
guardian -serve -addr 0.0.0.0:8088 -tls-selfsigned   # 远程监听并自动生成内存自签 HTTPS 证书（终端打印 SHA-256 指纹）
guardian -serve -addr 0.0.0.0:8443 -tls-cert server.crt -tls-key server.key  # 使用外部 PEM 证书启用 HTTPS
guardian -serve -no-open      # 服务器上不弹浏览器
guardian -cli                 # 终端打印一次扫描摘要（适合 SSH 快速排查）
guardian -cli -days 30 -timeout 300 -memscan-mb 2048  # 指定回溯天数、单片超时（秒）与内存马扫描上限
guardian -json                # 完整 JSON 到 stdout
guardian -out result.json     # 完整 JSON 写入文件
guardian -timeline-csv timeline.csv        # 导出攻击时间线为 CSV
guardian -cli -log-dir /data/logs,/opt/app/logs  # 额外审计非默认路径日志目录
guardian -json -cloud-audit ./cloud-logs  # 离线导入云审计日志和配置快照（.json/.jsonl/.json.gz 文件或目录）
guardian -out report.json -perimeter-log ./perimeter-logs  # 离线分析 VPN / 防火墙 / 堡垒机 / WAF 日志
guardian -json -cloud-office-audit ./office-logs -days 7  # 离线审计云办公账号
guardian -cli -cloud-live -cloud-provider aws -cloud-region us-east-1 -cloud-endpoint https://...  # 实时只读检查 EC2 / S3
guardian -cli -cloud-imds     # 同时检查云元数据端点的请求保护（默认关闭）
guardian -cli -k8s-api        # 同时用 kubectl 查询 Kubernetes API（默认关闭，仅 Linux）
guardian -cli -vmware-audit ./esxi-bundle  # 离线检查 ESXi/vCenter 日志、配置或支持包
guardian -cli -vmware-live -vmware-url https://vcenter.local -vmware-user readonly -vmware-pass ... [-vmware-insecure]  # vCenter 只读检查
guardian -phish-scan ./suspicious-mails    # 独立离线分析邮件钓鱼、附件与宏文档（.eml/.msg/.mbox/Office/PDF/LNK）
guardian -cli -email-phish ./mails         # 将离线邮件钓鱼分析结果并入主机扫描
guardian -correlate host1.json,host2.json -correlate-html case.html -correlate-csv case.csv -correlate-window 24  # 多主机案件关联与横向移动路径
guardian -baseline-save clean.json         # 保存干净基线指纹（账号/持久化/监听端口/内核与驱动）
guardian -baseline-diff clean.json         # 与干净基线对比，输出漂移项
guardian -recover recovery.html # 生成 AI 快速恢复与溯源报告（恢复优先级、根因候选、验证清单）
guardian -recover-dir ./recovery-kit -recover-baseline clean.json  # 生成恢复编排包（含 Windows/Linux -Verify 干净基线复核脚本）
guardian -recover-provider restic -backup-source sftp:repo -restore-target /mnt/recovery -recover-dir ./kit
guardian -recover-exec contain         # dry-run 展示将执行的遏制动作
guardian -recover-exec contain -recover-confirm I_UNDERSTAND_RECOVERY_RISK   # 确认后执行网络隔离/封禁/禁用可疑账号
guardian -harden harden.sh             # 生成一键安全加固脚本（Linux）
guardian -ai-report ai-report.html     # 调用 AI 生成专家级溯源与恢复报告；默认脱敏，需 OPENAI_API_KEY/GUARDIAN_AI_KEY
guardian -ai-report ai-report.json -ai-format json -ai-model gpt-5.4-mini
guardian -ai-report ai.html -ai-base-url https://api.example.com -ai-key sk-... -ai-model gpt-5.5
guardian -ai-report full.html -ai-include-sensitive  # 允许发送未脱敏路径/命令/主机名，生产慎用
guardian -ioc ioc.txt         # 在 Web 或一次性完整扫描中导入本地威胁情报
guardian -feed <url>          # 从远程情报源 URL 拉取最新 IOC/银狐特征并载入
guardian -threatfox-key <key> -threatfox-malware ValleyRAT  # 从 ThreatFox 拉取最新家族 IOC 并合并
guardian -allow allow.txt     # 导入白名单基线（路径/哈希/IP…），命中即降级为正常以压制误报
guardian -skip weblog,filetimeline   # 跳过指定扫描维度（加速/聚焦），逗号分隔
guardian -serve -ioc assets/silverfox-ioc-seed.txt   # 从文件载入银狐 IOC 种子
guardian -version             # 打印版本号、构建信息与运行平台
```

`-ioc` 适用于默认 Web 模式（`-serve`）和执行完整扫描的一次性模式，如 `-cli`、`-json`、`-table`、基线对比以及恢复或 AI 报告。`-watch`、`-yara-scan`、`-evidence`、`-dump-pid`、`-procgraph` 和 `-version` 不读取 `-ioc` 文件。

`-evidence auto` 在 Linux 生成 `.tar.gz`，在 Windows 生成 `.zip`。

`-skip` 同样适用于 Web 端的首次扫描和重扫。可跳过的维度名：`process,network,persistence,accounts,eventlog,filetimeline,weblog,cmdhistory,integrity,rules`。

### 导入 Sigma / YARA 规则

```sh
guardian -cli -sigma ./sigma-rules -yara ./yara-rules
guardian -cli -rules ./mixed-rules
guardian -yara ./signatures.yar -yara-scan /path/to/evidence
guardian -rules ./guardian-rules.txt
```

- `-sigma` 接受 YAML 文件（包括多文档）或目录。支持字段选择、通配符、常用修饰符（`contains`、`startswith`、`endswith`、`re`、`all`、`base64`、`base64offset` 等）和布尔/数量条件。规则针对 Guardian 实际收集的 Windows Security/System 等事件、Sysmon、Task Scheduler、Windows PowerShell（经典及 Operational）和 PowerShellCore、Linux auditd/认证日志及常见格式的 Web 访问日志运行。Windows 仅涵盖当前收集的事件 ID 和保留条数；无法匹配任何已配置采集事件的规则、Sigma 关联规则及未映射的日志源会跳过。报告保留规则标题、ID、原始级别和标签；导入的 High 按中危提示，Critical 按高危提示。
- `-yara` 接受 `.yar`/`.yara` 文件或目录。纯 Go 支持文本及常见修饰符、带通配符/跳跃/分支的十六进制模式、RE2 正则，以及布尔条件、字符串集合、文本计数/固定偏移、文件大小和定偏移整数读取。不加载模块、include 或执行全局/私有规则。常规扫描沿用已有落地文件范围，`-yara-scan` 对指定路径的普通文件不限扩展名。启用 `-yara-mem` 后，仅运行能在分块读取的内存上求值的规则；依赖文件偏移、计数或取反的规则不在内存中运行。
- `-rules` 接受 Sigma/YARA 文件或目录（可混放 `.yml`/`.yaml` 和 `.yar`/`.yara`），也保留项目简化规则文件格式（`[规则名|家族|阈值]` 和 `str:`、`hex:`、`re:`）。Web 的规则导入表单可上传文件或选择格式后粘贴；每次上传替换同格式的自定义规则。CLI 在 stderr 列出跳过原因，Web 和完整扫描报告在来源状态中列出。跳过、不可读或采集受限不等于未发现威胁。

`$MFT` 导出：`-mft-export MFT.bin` 写出原始 `$MFT`（保留磁盘上的 update sequence 修复值，供外部取证工具解析），`-mft-csv records.csv` 写出全部记录清单，可单独或同时使用；`-mft-source` 指定卷（默认系统盘）、卷影副本设备路径、NTFS 卷镜像，清单还接受已导出的 `$MFT` 文件。读取卷需要管理员权限，清单中以 `=` `+` `-` `@` 开头的名称前加单引号，避免被电子表格当公式执行；输出文件不能已存在，失败时保留为 `.partial`。输出应放在被调查卷之外，避免覆盖已删除数据。

域控检查（在域控上运行）默认只读取本机与本地目录服务（含林根域查询）。`-ad-remote` 额外读取跨域 GPO 链接目标及其 SYSVOL、远程 CA 的 `EditFlags`（经远程注册表，需 Remote Registry 服务）、远程注册主机经管理共享的 `applicationHost.config` / `web.config`，并对注册端点发送匿名 GET；`-ad-auth-probe` 再用当前账户做 NTLM 握手实测 EPA。**后者会把当前账户的认证凭证发给目录中登记的主机（HTTP 端点上可被中继），仅在确认这些主机可信时使用；** 握手只能发现扩展保护未启用，对 Windows 客户端 IIS 的 `Allow` 与 `Require` 表现相同，需看 IIS 配置项；HTTPS 证书未通过验证时不发送凭证，本机端点不做回环实测。未开启或读取失败的项目在来源状态中列出，不代表无风险。GPO 有效访问按目录 DACL 与 SYSVOL 目录 ACL 计算，不含 SMB 共享权限、GPT 内单个文件的独立 ACL 和条件 ACE。

JVM 内存马排查：`-jvm-attach` 向目标 JVM 加载 agent 以枚举可疑框架组件及其来源，默认不检查字节码篡改。**警告：重转换可能撤销一次性 `ClassFileTransformer` 在类加载时的修改，改变服务行为并破坏现场证据。** 仅在接受风险后才将 `-jvm-retransform` 与 `-jvm-attach` 同用。空结果不能排除字节码篡改，因为一次性转换器可能不会重新应用其修改。

PHP / Node.js / Python 内存马排查：Linux 默认被动检查进程内存、原生映射以及 PHP 打开的脚本描述符。授权并接受影响后，可显式开启 `-runtime-attach`；空结果不等于排除内存马。不可读或不支持的来源会列在采集源状态和进程备注中。

| 运行时 | 检查范围与限制 |
| --- | --- |
| PHP | 检查已删除或位于临时目录的打开脚本，并在可读进程内存中匹配输入流、执行和回调等组合。已经关闭的文件不会出现在描述符中；如果只有 Zend/OPcache 操作码、脚本已释放、关键词被混淆，或内存不可读，文本扫描可能漏检。PHP 没有安全的远程对象枚举接口，不附加调试器，不尝试转储 Zend 对象或 OPcache 操作码。 |
| Node.js | 只连接目标进程已经拥有、同一网络命名空间中的回环 V8 Inspector 监听，不发送信号开启调试端口。通过固定表达式检查 HTTP(S) 监听器、可直接读取的 Express 路由栈、CommonJS 缓存和核心钩子。不会调用 Express 5 的惰性路由 getter，也看不到其他 V8 isolate、完整 ESM 缓存、绑定函数目标或不可见的闭包；普通函数源码不能可靠区分是否由 `eval` 创建。合法的模块插桩或热更新也可能命中。 |
| Python | 使用 gdb 在有可解析 CPython 符号且允许 ptrace 的同一挂载命名空间内枚举模块、导入钩子、内置函数与部分 HTTP/Flask/ASGI/Django 路由。依赖对象及函数来源仍在内存并可遍历；不覆盖独立子解释器、原生扩展内部代码、任意框架或所有被包装的回调。**附着可能暂停服务，执行检查代码可能加载标准库，线程锁或 ABI 不兼容可能导致失败；生产环境慎用。** |

Attach 会尝试读取可达的框架运行时注册表，报告可疑注册名和映射；若容器未公开运行时引用或模块限制反射，则仍检查已加载的类。空结果不能证明所有注册表均已读取。启用字节码检查时，Guardian 在磁盘基线可用时比较关键方法指令，并检查实际调用危险 API 的字节码；差异是核验线索，不代表已识别修改者。

「拉取最新特征」：银狐等家族的 IOC 持续轮换，可把最新清单（纯文本，每行一个：哈希/IP/域名/关键词）挂到任意 URL，用 `-feed <url>` 或 Web 端「概览 → 拉取最新特征」动态载入，无需改代码重编译。仓库内置 `assets/silverfox-ioc-seed.txt` 可直接作起点。

批量多主机恢复清单示例（`-hosts hosts.json`，会生成 `guardian-batch-runbook.md`）：

```json
[
  {"name":"db-01","address":"10.0.0.11","os":"linux","role":"database","priority":10,"provider":"veeam","backupId":"2026-06-24T01:00"},
  {"name":"web-01","address":"10.0.0.21","os":"windows","role":"web","priority":20,"provider":"vmware","backupId":"clean-snapshot"}
]
```

AI 接入配置：

```bash
set OPENAI_API_KEY=sk-...                 # Windows PowerShell 可用 $env:OPENAI_API_KEY="sk-..."
export OPENAI_API_KEY=sk-...              # Linux/macOS
export GUARDIAN_AI_MODEL=gpt-5.4-mini
export GUARDIAN_AI_BASE_URL=https://api.example.com
export GUARDIAN_AI_ENDPOINT=https://api.openai.com/v1/responses
```

如果使用 NewAPI / One API / OpenRouter / 自定义 OpenAI-Compatible，只需要配置 Base URL，例如 `https://api.example.com`；Guardian 会自动拼接为 `https://api.example.com/v1/responses`。如果你的网关已经给出完整协议地址，也可以直接用 `-ai-endpoint https://.../v1/responses`。

默认只发送压缩后的证据摘要，并脱敏主机名、路径和长命令。需要完整现场细节时才使用 `-ai-include-sensitive` 或 Web 参数 `includeSensitive=1`。

Web 端路由：`/` 仪表盘、`/scan` 重新扫描、`/ioc` 导入情报、`/allow` 导入白名单、`/feed` 拉取特征、`/report?format=html|json|ioc|recovery|recovery-plan|recovery-script|ai|ai-json` 导出、`/api/scan.json` 机读接口。AI 专家报告导出（`/report?format=ai` 和 `/report?format=ai-json`）必须使用 `POST`；`GET` 返回 `405 Method Not Allowed`。

## 说明

- **Windows 根证书信任基线**：Guardian 按证书指纹比对本机 Microsoft AuthRoot，不按颁发者或主题名称判断可信。可在启动前设置 `$env:GUARDIAN_TRUSTED_ROOTS = 'C:\Guardian\approved-roots.txt'`，指向经组织审核且受写权限保护的本地文件。支持 PEM 证书包、单张 DER 证书或文本清单（每行一个 SHA-256 或 SHA-1 十六进制指纹，可使用 `sha256:` / `sha1:` 前缀；`#` 开头的行被忽略）。优先使用 SHA-256；仅在需要兼容旧清单时使用 SHA-1。此配置不会安装证书或更新系统信任，不可读的基线会显示在采集源状态中。
- **默认关闭的外连检查**：`-cloud-imds` 向 169.254.169.254 与 100.100.100.200 发送请求，检查 IMDSv1 是否开放，以及 Azure、GCP 元数据端点是否拒绝缺少必需请求头的请求。不读取响应内容；端点超时记为「触发上限」，无法连接或无法判断记为「依赖缺失」。`-k8s-api` 按当前 kubeconfig 运行 `kubectl get`（DaemonSet、CronJob、RBAC、准入 Webhook），集群可能在远程；控制平面节点上需要这些检查时也须显式开启。静态 Pod 清单与本地审计日志不受此开关影响。
- **离线云检查**：`-cloud-audit` 除 CloudTrail / ActionTrail / CloudAudit / CTS 日志外，也接受 GCP Cloud Audit Logs、Azure Activity Logs，以及 AWS、阿里云、腾讯云及华为云安全组 JSON 导出、OSS/S3 的桶 ACL、策略与 S3 Public Access Block JSON 导出。安全组检查全球可达的入站敏感端口；桶检查结合同一快照中提供的阻止设置。发现项反映导出配置或敏感操作，不等于确认入侵；缺少桶权限、账户级设置或其他上下文不代表私有。
- **离线云办公审计**：`-cloud-office-audit` 导入 Microsoft 365（Entra ID / Purview）、飞书、钉钉和企业微信的 `.json`、`.jsonl`、`.json.gz` 或 UTF-8 `.csv` 导出文件或目录，检查风险登录、MFA 与凭据变更、应用授权、邮箱与文档操作等，并关联密码喷洒、爆破、短时跨国登录和批量下载。会话吊销仅作为低风险遏制记录；不会连接租户或执行处置。若导出不含可区分的平台字段，可在记录中加入 `provider` 列或字段（`m365`、`feishu`、`dingtalk`、`wecom`）。请按租户分开导入缺少租户标识的日志，避免错误关联；无发现不代表未入侵，请同时查看数据来源状态。
- **实时云检查（默认关闭）**：`-cloud-live` 启用 AWS EC2/S3 或阿里云 ECS/OSS 的只读 API 盘点；`-cloud-provider auto|aws|aliyun` 默认按已配置凭据选择，若两者均已配置请明确指定。AWS 使用 `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`（临时凭据还需 `AWS_SESSION_TOKEN`）或共享凭据文件，区域默认 `us-east-1`，可用 `-cloud-account` 跳过 STS 查询。阿里云使用 `ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET`（或 `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET`），请指定 `-cloud-region` 或配置 `ALIBABA_CLOUD_REGION_ID`。如需使用自定义端点（包括 AWS 的 `AWS_ENDPOINT_URL`），只将凭据发给可信服务；仅回环地址允许 HTTP。
- 实时结果基于配置推导，不连接业务端口或下载对象内容。网络检查限所选地域和直接公网路径（公网地址、默认路由、已附加安全组和入站 ACL），不验证应用是否监听、返回路径或负载均衡等间接路径；对象存储只检查前 64 个桶及每桶最多 20 个对象 ACL（`-cloud-object-sample` 可调至 100）。权限不足、响应无法读取或达到采集上限时查看「数据来源状态」；无发现不等于全部私有。
- **Web 端访问控制**：无论监听地址是否为回环，启动时都会生成一次性访问 token 并打印在终端（自动打开的 URL 已带上，操作员无感）。回环不是可信边界——本机任意低权用户都能访问 `127.0.0.1:8088`，而 Web 端能杀进程、删账号、整机断网。
- **Web 端写操作只接受同源提交**：`/action/*`、`/scan`、`/ioc`、`/feed` 等会校验浏览器的 `Sec-Fetch-Site` / `Origin`，阻断挂马页面跨站触发处置。命令行（curl / 脚本）不带来源头，仍可正常驱动，只需带 token。
- **隔离动作只允许作用于扫描结果中出现过的路径**，避免任意路径被误传或篡改而移走关键文件。
- **处置动作逐条留审计**：所有改动系统状态的动作（结束进程 / 隔离文件 / 封禁·解封 IP / 禁用·启用·删除账号 / 删除服务·计划任务 / 网络隔离·解除）都会写入 `~/.guardian/action-audit.log`（JSON Lines、仅追加、权限 0600），记录时间、动作、作用对象、发起来源、执行身份、工具版本与成败。**失败的尝试同样记录**，用于说明护栏为什么拦下了某次操作。Web 端「处置记录」页可直接查看。
  这些动作在事后看与攻击者的破坏行为难以区分，没有审计日志，「这个服务是谁删的」就永远说不清，工具本身反倒成了取证的干扰项。留痕失败不会阻断处置（应急优先止损），但会在界面上告知本次未留痕。
  注意日志就在被排查的主机上，拿到权限的攻击者能删改它；作为正式证据需要在处置后尽快归档外送。
- **Web 端原生 HTTPS / TLS**：监听非回环地址时，建议启用 `-tls-selfsigned`（内存中签发 24 小时 ECDSA P-256 自签证书，不落盘，终端打印 SHA-256 指纹供核对，Cookie 自动附加 `Secure` 属性）或通过 `-tls-cert` / `-tls-key` 指定外部 PEM 证书；未启用 TLS 时仍建议改用 SSH 端口转发：`ssh -L 8088:127.0.0.1:8088 <host>`。
- **自动化 CI 与发布**：`.github/workflows/ci.yml` 在 Linux / Windows / macOS 三平台原生运行单元测试并校验 CLR agent 可复现构建；推送 `v*` 标签由 `.github/workflows/release.yml` 自动构建 6 平台单文件与 `SHA256SUMS.txt` 并创建 GitHub Release。
- **Windows 日志审计**读取安全日志（Security）通常需要管理员权限；非管理员时优雅降级，仍读取可访问的系统日志。
- **Linux 账号安全**基于 `/etc/passwd` 等文件，仅在 Linux 目标上输出；读取 `/etc/shadow` 等需对应权限。
- 工具仅做只读取证采集，仅供**授权**的安全排查与取证留存使用。
- 开源协议：详见仓库根目录 [LICENSE](LICENSE)（MIT License）。
