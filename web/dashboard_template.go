package web

const dashboardHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Guardian · 应急响应 Web 端 · {{.Res.Host.Hostname}}</title>
<style>
  :root{--bg:#0f121c;--elev:#161b29;--elev2:#1d2435;--border:#2a3147;--text:#e6e9f0;--dim:#94a3b8;
    --high:#f87171;--medium:#fbbf24;--low:#60a5fa;--ok:#34d399;--accent:#38bdf8;}
  *{box-sizing:border-box;}
  body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:13px;}
  header{display:flex;align-items:center;gap:18px;padding:12px 22px;background:var(--elev);border-bottom:1px solid var(--border);flex-wrap:wrap;}
  .brand{font-size:18px;font-weight:700;letter-spacing:.5px;}
  .brand small{display:block;font-size:11px;color:var(--dim);font-weight:400;}
  .host{font-size:12px;color:var(--dim);line-height:1.5;}
  .host b{color:var(--text);}
  .actions{margin-left:auto;display:flex;gap:10px;align-items:center;flex-wrap:wrap;}
  .btn{background:var(--elev2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 14px;font-size:13px;cursor:pointer;text-decoration:none;display:inline-block;}
  .btn:hover{border-color:var(--accent);}
  .btn.primary{background:var(--accent);color:#06121c;border-color:var(--accent);font-weight:600;}
  main{padding:18px 22px;}
  .banner{padding:9px 14px;border-radius:8px;margin-bottom:14px;font-size:13px;}
  .banner.ok{background:rgba(52,211,153,.14);border:1px solid rgba(52,211,153,.45);color:var(--ok);}
  .banner.err{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.45);color:var(--high);}
  .banner.scan{background:rgba(245,158,11,.12);border:1px solid rgba(245,158,11,.4);color:var(--medium);}
  .abortbtn{margin-left:12px;padding:3px 12px;font-size:12px;border-color:rgba(248,113,113,.5);color:#fca5a5;vertical-align:baseline;}
  .abortbtn:hover{border-color:var(--high);background:rgba(248,113,113,.12);}
  /* 禁用态必须看得出来：按下之后中断要十几秒才收尾，按钮若仍是可点的样子，
     用户会反复点，最后判定它坏了而去杀进程——那正是中断要避免的结局。 */
  .abortbtn[disabled]{opacity:.55;cursor:default;border-color:var(--border);color:var(--dim);background:var(--elev2);}
  /* env/info 单独立类而不是复用 .scan：页面底部的轮询脚本靠 querySelector('.banner.scan')
     判断「是否正在扫描」，蹭那个类会让一条常驻的环境声明把页面变成永久自动刷新。 */
  .banner.env{background:rgba(245,158,11,.14);border:1px solid rgba(245,158,11,.5);color:var(--medium);line-height:1.8;}
  /* timeout 比 env 更红：视野受限时数字至少是那个视野里的真话，采集卡住时数字
     连真话都不是。同样不能蹭 .banner.scan，那个类会被轮询脚本当成扫描进行中。 */
  .banner.timeout{background:rgba(239,68,68,.14);border:1px solid rgba(239,68,68,.55);color:#fca5a5;line-height:1.8;}
  .banner.info{background:rgba(59,130,246,.12);border:1px solid rgba(59,130,246,.45);color:#93c5fd;line-height:1.8;}
  .banner ul{margin:6px 0 0;padding-left:20px;}
  .banner li{margin:2px 0;}
  .cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:12px;margin-bottom:16px;}
  .card{background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:14px;}
  .num{font-size:26px;font-weight:700;}
  .lbl{color:var(--dim);font-size:12px;margin-top:2px;}
  .c-high .num{color:var(--high);}.c-medium .num{color:var(--medium);}.c-low .num{color:var(--low);}
  nav.tabs{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:14px;flex-wrap:wrap;}
  .tab{background:none;border:none;color:var(--dim);padding:9px 16px;font-size:14px;cursor:pointer;border-bottom:2px solid transparent;}
  .tab:hover{color:var(--text);}
  .tab.active{color:var(--accent);border-bottom-color:var(--accent);font-weight:600;}
  section.pane{display:none;}
  section.pane.active{display:block;}
  .filter{width:320px;max-width:60%;background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:7px 10px;margin-bottom:10px;font-size:13px;}
  .tlbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;}
  .tlbar label{color:var(--dim);font-size:12px;display:flex;align-items:center;gap:4px;}
  .tlbar input[type=datetime-local],.tlbar input[type=number]{background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:6px 8px;font-size:12px;color-scheme:dark;}
  .tlbtn{background:var(--elev2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:6px 12px;font-size:12px;cursor:pointer;}
  .tlbtn:hover{border-color:#38bdf8;}
  .tlcount{color:var(--dim);font-size:12px;margin-left:auto;}
  .tlcur{color:var(--text);font-size:12px;background:var(--elev2);border:1px solid var(--border);border-radius:8px;padding:5px 10px;}
  .tlcur b{color:#38bdf8;}
  .tlsep{color:var(--border);}
  .tlstatus{color:#38bdf8;font-size:12px;}
  .tlbtn:disabled{opacity:.5;cursor:not-allowed;}
  .tlhint{color:var(--dim);font-size:11px;margin:-4px 0 10px;}
  table{width:100%;border-collapse:collapse;background:var(--elev);border:1px solid var(--border);border-radius:8px;overflow:hidden;}
  th,td{padding:7px 10px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-all;}
  th{background:var(--elev2);color:var(--dim);font-weight:600;white-space:nowrap;position:sticky;top:0;}
  tr:hover td{background:rgba(56,189,248,.05);}
  .mono{font-family:"Cascadia Code","Consolas",monospace;font-size:12px;}
  .badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap;}
  .b-high{background:rgba(239,68,68,.18);color:var(--high);border:1px solid rgba(239,68,68,.45);}
  .b-medium{background:rgba(245,158,11,.16);color:var(--medium);border:1px solid rgba(245,158,11,.45);}
  .b-low{background:rgba(59,130,246,.16);color:var(--low);border:1px solid rgba(59,130,246,.4);}
  .b-info{background:rgba(148,163,184,.12);color:var(--dim);border:1px solid rgba(148,163,184,.3);}
  .reasons{color:var(--medium);font-size:12px;}
  .empty{color:var(--ok);padding:10px 0;}
  .act{background:var(--elev2);border:1px solid var(--border);border-radius:6px;color:var(--text);padding:3px 9px;font-size:12px;cursor:pointer;}
  .act:hover{border-color:var(--accent);}
  .act.danger{color:var(--high);border-color:rgba(239,68,68,.45);}
  form.inline{display:inline;margin-right:4px;}
  details.ioc{margin-bottom:14px;background:var(--elev);border:1px solid var(--border);border-radius:10px;padding:10px 14px;}
  details.ioc summary{cursor:pointer;color:var(--accent);}
  textarea{width:100%;height:120px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px;font-family:"Cascadia Code","Consolas",monospace;font-size:12px;margin:8px 0;}
  footer{color:var(--dim);font-size:11px;border-top:1px solid var(--border);padding:12px 22px;}
  h2{font-size:15px;margin:18px 0 8px;border-left:3px solid var(--accent);padding-left:9px;}
</style>
</head>
<body>
<header>
  <div class="brand">🛡 Guardian<small>纯 Go Web 端 · 应急响应</small></div>
  <div class="host">
    主机 <b>{{.Res.Host.Hostname}}</b> · {{.Res.Host.Platform}} {{.Res.Host.PlatformVer}}（{{.Res.Host.KernelArch}}）<br>
    扫描 {{.Res.ScanTime}} · 耗时 {{.Res.DurationMs}}ms · 页面 {{.Generated}}{{if .Res.ToolVersion}} · Guardian {{.Res.ToolVersion}}{{end}}
  </div>
  <div class="actions">
    <form method="post" action="/scan" style="margin:0"><button class="btn primary" type="submit">↻ 重新扫描</button></form>
    <a class="btn" href="/report?format=html">导出 HTML</a>
    <a class="btn" href="/report?format=json">导出 JSON</a>
    <a class="btn" href="/report?format=ioc">导出 IOC</a>
    <a class="btn primary" href="/report?format=recovery">AI恢复报告</a>
    <a class="btn" href="/report?format=recovery-plan">恢复计划JSON</a>
    <a class="btn" href="/report?format=recovery-script">恢复脚本</a>
    <form method="post" action="{{.AIReportHTML}}" style="margin:0">
      <button class="btn primary" type="submit">AI专家报告</button>
      <button class="btn" type="submit" formaction="{{.AIReportJSON}}">AI报告JSON</button>
    </form>
    <form method="post" action="/action/isolate" style="margin:0" onsubmit="return confirm('⚠ 确认【网络隔离】本机？\n将用防火墙阻断所有进出站流量（切断 C2 回连 / 横向 / 数据外传），但同时会断开本机的远程连接(含 RDP / 远程访问本页面)！\n请确保你有本地或控制台通道，再继续。')"><button class="btn danger" type="submit">⛔ 网络隔离</button></form>
    <form method="post" action="/action/unisolate" style="margin:0" onsubmit="return confirm('确认【解除隔离】、还原到隔离前的防火墙策略？')"><button class="btn" type="submit">✓ 解除隔离</button></form>
    <form method="post" action="/action/unban" style="margin:0;display:flex;gap:4px" onsubmit="return confirm('确认解除对该 IP 的防火墙封禁？')"><input name="ip" required placeholder="要解封的 IP" style="width:118px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:0 8px;font-size:12px"><button class="btn" type="submit">解封 IP</button></form>
  </div>
</header>
<main>
  {{if .Msg}}<div class="banner ok">✓ {{.Msg}}</div>{{end}}
  {{if .Err}}<div class="banner err">✗ {{.Err}}</div>{{end}}
  {{if .Scanning}}<div class="banner scan"><span id="scanmsg">{{if .Aborting}}■ 已请求停止，正在汇总已采集到的部分…（正在跑的那一项要跑完，可能还需十几秒）{{else}}⟳ 正在后台重新扫描…页面将自动刷新{{end}}</span>{{if not .Aborting}}<button class="btn abortbtn" id="abortbtn" type="button" onclick="abortScan(this)">■ 停止扫描</button>{{end}}</div>{{end}}
  {{if .Res.Summary.SilverFoxCount}}<div class="banner err">🦊 检测到<b>疑似银狐木马(ValleyRAT/Winos)</b> {{.Res.Summary.SilverFoxCount}} 处！请在各 Tab 查看标红项并处置（结束进程 / 隔离文件 / 删服务·任务 / 封禁 C2）。</div>{{end}}
  {{if .Res.Summary.FamilyCount}}<div class="banner err">🧬 检测到<b>已知恶意家族特征</b> {{.Res.Summary.FamilyCount}} 处（CobaltStrike / Mimikatz / PlugX / 远控 / 挖矿 / 勒索等）！请在各 Tab 查看标红项并处置。</div>{{end}}

  {{/* 运行环境声明排在统计卡片之前。视野受限时下面每一个数字都只描述那个受限
       视野——「进程 47」在容器里是真话，读的人却会把它当成宿主机的进程总数。
       声明放到数字后面就晚了。 */}}
  {{if .Res.Runtime.Kind}}{{with .Res.Runtime}}
  {{if .Isolated}}<div class="banner env">⚠ 本次扫描运行在<b>{{.Headline}}</b>——下面所有结论的适用范围受此限制：
    <ul>{{range .Scope}}<li>{{.}}</li>{{end}}</ul>
    {{if .Evidence}}<div style="margin-top:6px;opacity:.8;font-size:12px">判定依据：{{range .Evidence}}{{.}}；{{end}}</div>{{end}}
  </div>
  {{else}}<div class="tlhint" style="margin-bottom:14px">运行环境 <b>{{.Headline}}</b>{{range .Scope}}<br>{{.}}{{end}}</div>{{end}}
  {{if .Blindspots}}<div class="banner info">本机存在本次采集进不去的环境：
    <ul>{{range .Blindspots}}<li>{{.}}</li>{{end}}</ul>
  </div>{{end}}
  {{end}}{{else}}<div class="tlhint" style="margin-bottom:14px">本次结果未附运行环境声明（可能来自旧版本导入）——无法确认采集是否受容器或 WSL 等隔离环境遮挡</div>{{end}}

  {{/* 超时声明同样排在卡片之前：卡住的采集会让下面的数字变小甚至归零，
       而小和零看上去就是「干净」。 */}}
  {{if .Res.TimeoutHeadline}}<div class="banner timeout">⚠ {{.Res.TimeoutHeadline}}——下面的数字是不完整的：
    <ul>{{range .Res.TimeoutScope}}<li>{{.}}</li>{{end}}</ul>
  </div>{{end}}

  <div class="cards">
    <div class="card c-high" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.HighCount}}</div><div class="lbl">高危项</div></div>
    <div class="card c-medium" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.MediumCount}}</div><div class="lbl">可疑项</div></div>
    <div class="card c-low" onclick="goTab('overview')" style="cursor:pointer"><div class="num">{{.Res.Summary.LowCount}}</div><div class="lbl">关注项</div></div>
    <div class="card" onclick="goTab('process')" style="cursor:pointer"><div class="num">{{.Res.Summary.ProcessCount}}</div><div class="lbl">进程</div></div>
    <div class="card" onclick="goTab('network')" style="cursor:pointer"><div class="num">{{.Res.Summary.ConnectionCount}}</div><div class="lbl">连接</div></div>
    <div class="card" onclick="goTab('persistence')" style="cursor:pointer"><div class="num">{{.Res.Summary.PersistenceCount}}</div><div class="lbl">自启项</div></div>
    <div class="card" onclick="goTab('accounts')" style="cursor:pointer"><div class="num">{{.Res.Summary.AccountCount}}</div><div class="lbl">账号</div></div>
    <div class="card" onclick="goTab('eventlog')" style="cursor:pointer"><div class="num">{{.Res.Summary.EventLogCount}}</div><div class="lbl">日志事件</div></div>
    <div class="card" onclick="goTab('filetimeline')" style="cursor:pointer"><div class="num">{{.Res.Summary.FileTimelineCount}}</div><div class="lbl">文件时间线</div></div>
    <div class="card" onclick="goTab('weblog')" style="cursor:pointer"><div class="num">{{.Res.Summary.WebLogCount}}</div><div class="lbl">Web 日志</div></div>
    <div class="card" onclick="goTab('cmdhist')" style="cursor:pointer"><div class="num">{{.Res.Summary.CmdHistoryCount}}</div><div class="lbl">命令历史</div></div>
    <div class="card" onclick="goTab('integrity')" style="cursor:pointer"><div class="num">{{.Res.Summary.IntegrityCount}}</div><div class="lbl">命令完整性</div></div>
    <div class="card" onclick="goTab('rules')" style="cursor:pointer"><div class="num">{{.Res.Summary.RuleHitCount}}</div><div class="lbl">规则命中</div></div>
    <div class="card" onclick="goTab('memshell')" style="cursor:pointer"><div class="num">{{.Res.Summary.MemShellCount}}</div><div class="lbl">内存马</div></div>
    <div class="card" onclick="goTab('execart')" style="cursor:pointer"><div class="num">{{.Res.Summary.ExecArtifactCount}}</div><div class="lbl">执行痕迹</div></div>
    <div class="card" onclick="goTab('netrecon')" style="cursor:pointer"><div class="num">{{.Res.Summary.NetReconCount}}</div><div class="lbl">网络快照</div></div>
    {{if .Diff.HasPrev}}<div class="card c-medium"><div class="num">{{.Diff.Count}}</div><div class="lbl">较上次新增</div></div>{{end}}
  </div>

  <nav class="tabs">
    <button class="tab active" data-tab="overview">概览</button>
    <button class="tab" data-tab="process">进程</button>
    <button class="tab" data-tab="network">网络</button>
    <button class="tab" data-tab="persistence">自启 / 持久化</button>
    <button class="tab" data-tab="sshchg">SSH 改动</button>
    <button class="tab" data-tab="accounts">账号</button>
    <button class="tab" data-tab="eventlog">日志审计</button>
    <button class="tab" data-tab="filetimeline">文件时间线</button>
    <button class="tab" data-tab="weblog">Web 日志</button>
    <button class="tab" data-tab="timeline">攻击时间线</button>
    <button class="tab" data-tab="path">入侵路径</button>
    <button class="tab" data-tab="cmdhist">命令历史</button>
    <button class="tab" data-tab="integrity">命令完整性</button>
    <button class="tab" data-tab="rules">规则命中</button>
    <button class="tab" data-tab="memshell">内存马</button>
    <button class="tab" data-tab="execart">执行痕迹</button>
    <button class="tab" data-tab="netrecon">网络快照</button>
    <button class="tab" data-tab="coverage">采集范围{{if .UnrunDims}} <span class="badge b-medium">{{.UnrunDims}}</span>{{end}}</button>
    <button class="tab" data-tab="audit">处置记录{{if .Audit}} <span class="badge b-info">{{len .Audit}}</span>{{end}}</button>
    {{if .Diff.HasPrev}}<button class="tab" data-tab="diff">变化对比</button>{{end}}
  </nav>

  <section class="pane active" id="overview">
    <details class="ioc" {{if .IOC.Total}}open{{end}}>
      <summary>威胁情报 (IOC) 导入 ── 当前已加载：哈希 {{.IOC.Hashes}} · IP {{.IOC.IPs}} · 域名 {{.IOC.Domains}} · 关键词 {{.IOC.Keywords}}</summary>
      <form method="post" action="/ioc">
        <textarea name="ioc" placeholder="44d88612fea8a8f36de82e1278abb02f&#10;8.8.8.8&#10;evil.example.com&#10;xmrig&#10;# 每行/逗号/空格分隔，# 之后为注释，命中即升为高危"></textarea>
        <button class="btn primary" type="submit">导入并重新比对</button>
      </form>
      <form method="post" action="/feed" style="margin-top:8px;display:flex;gap:8px;align-items:center">
        <input name="url" placeholder="情报源 URL（返回纯文本 IOC：哈希/IP/域名/关键词，每行一个）— 拉取银狐最新特征" style="flex:1;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12px">
        <button class="btn" type="submit">⬇ 拉取最新特征</button>
      </form>
      <form method="post" action="/allow" style="margin-top:8px">
        <textarea name="allow" placeholder="白名单基线（路径/哈希/IP/域名/关键词，每行一个）— 命中即降级为正常，压制已知良性的误报"></textarea>
        <button class="btn" type="submit">✓ 导入白名单并重扫</button>
      </form>
      <form method="post" action="/rules" enctype="multipart/form-data" style="margin-top:8px">
        <select name="format" aria-label="规则格式"><option value="auto">按文件扩展名识别（文本默认简化格式）</option><option value="sigma">Sigma YAML</option><option value="yara">YARA</option><option value="legacy">简化格式</option></select>
        <input type="file" name="file" accept=".yar,.yara,.yml,.yaml,.txt" aria-label="规则文件">
        <textarea name="rules" placeholder="上传文件或粘贴规则。简化格式：[规则名|家族|阈值] 后接 str: / hex: / re:"></textarea>
        <button class="btn" type="submit">✓ 导入规则并重扫</button>
      </form>
    </details>
    <h2>重点关注（高危 / 可疑）</h2>
    {{if .Highs}}
    <table><thead><tr><th>风险</th><th>类别</th><th>对象</th><th>详情</th></tr></thead><tbody>
    {{range .Highs}}<tr>
      <td><span class="badge b-{{.Level}}">{{if eq .Level "high"}}高危{{else}}可疑{{end}}</span></td>
      <td>{{.Kind}}</td><td>{{.Label}}</td><td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{else}}<div class="empty">✓ 未发现高危 / 可疑项（仍建议逐 Tab 复核）</div>{{end}}
  </section>

  <section class="pane" id="process">
    <div class="tlbar">
      <input class="filter" id="tp_q" placeholder="过滤进程…" onkeyup="tfApply('tp',5)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tp_from" step="1" onchange="tfApply('tp',5)"></label>
      <label>止 <input type="datetime-local" id="tp_to" step="1" onchange="tfApply('tp',5)"></label>
      <button class="tlbtn" onclick="tfClear('tp',5)">清除</button>
      <button class="tlbtn" onclick="tfSort('tp')">⇅ 时间正序/倒序</button>
      <span id="tp_cnt" class="tlcount"></span>
    </div>
    <table id="tp"><thead><tr><th>风险</th><th>PID</th><th>进程</th><th>用户</th><th>CPU%</th><th>启动时间</th><th>路径 / 命令行</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Processes}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.PID}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Username}}</td>
      <td>{{printf "%.1f" .CPUPercent}}</td>
      <td class="mono">{{ts .CreateTime}}</td>
      <td class="mono">{{.Exe}}{{if .Cmdline}}<br>{{.Cmdline}}{{end}}</td>
      <td>
        <form class="inline" method="post" action="/action/kill" onsubmit="return confirm('确认结束进程 {{.Name}}（PID {{.PID}}）？')"><input type="hidden" name="pid" value="{{.PID}}"><button class="act danger" type="submit">结束</button></form>
        {{if .Exe}}<form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Exe}} ？')"><input type="hidden" name="path" value="{{.Exe}}"><button class="act" type="submit">隔离</button></form>{{end}}
      </td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="network">
    <div class="tlbar">
      <input class="filter" id="tn_q" placeholder="过滤连接…" onkeyup="tfApply('tn',5)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tn_from" step="1" onchange="tfApply('tn',5)"></label>
      <label>止 <input type="datetime-local" id="tn_to" step="1" onchange="tfApply('tn',5)"></label>
      <button class="tlbtn" onclick="tfClear('tn',5)">清除</button>
      <button class="tlbtn" onclick="tfSort('tn')">⇅ 时间正序/倒序</button>
      <span id="tn_cnt" class="tlcount"></span>
    </div>
    <table id="tn"><thead><tr><th>风险</th><th>协议</th><th>本地</th><th>远端</th><th>状态</th><th>采集时间</th><th>PID</th><th>进程</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Connections}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Proto}}</td>
      <td class="mono">{{.LocalAddr}}:{{.LocalPort}}</td>
      <td class="mono">{{if .RemoteAddr}}{{.RemoteAddr}}:{{.RemotePort}}{{else}}-{{end}}</td>
      <td>{{.Status}}</td><td class="mono">{{$.Res.ScanTime}}</td><td>{{.PID}}</td>
      <td>{{.ProcessName}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{if .RemoteAddr}}<form class="inline" method="post" action="/action/ban" onsubmit="return confirm('确认用防火墙封禁 {{.RemoteAddr}} ？')"><input type="hidden" name="ip" value="{{.RemoteAddr}}"><button class="act danger" type="submit">封禁IP</button></form>{{end}}</td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="persistence">
    <div class="tlbar">
      <input class="filter" id="ts_q" placeholder="过滤自启项…" onkeyup="tfApply('ts',4)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ts_from" step="1" onchange="tfApply('ts',4)"></label>
      <label>止 <input type="datetime-local" id="ts_to" step="1" onchange="tfApply('ts',4)"></label>
      <button class="tlbtn" onclick="tfClear('ts',4)">清除</button>
      <button class="tlbtn" onclick="tfSort('ts')">⇅ 时间正序/倒序</button>
      <span id="ts_cnt" class="tlcount"></span>
    </div>
    <table id="ts"><thead><tr><th>风险</th><th>类型</th><th>名称</th><th>用户</th><th>采集时间</th><th>命令 / 路径</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Persistence}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Category}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.User}}</td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td class="mono">{{.Command}}<br>{{.Location}}</td>
      <td>
        {{if eq .Category "计划任务"}}<form class="inline" method="post" action="/action/del-task" onsubmit="return confirm('确认删除计划任务 {{.Name}} ？')"><input type="hidden" name="name" value="{{.Name}}"><button class="act danger" type="submit">删除任务</button></form>
        {{else if eq .Category "自启服务"}}<form class="inline" method="post" action="/action/del-service" onsubmit="return confirm('确认删除服务 {{.Name}} ？')"><input type="hidden" name="name" value="{{.Name}}"><button class="act danger" type="submit">删除服务</button></form>
        {{else if or (eq .Category "SUID/SGID") (eq .Category "启动文件夹") (eq .Category "Webshell")}}<form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Command}} ？')"><input type="hidden" name="path" value="{{.Command}}"><button class="act" type="submit">隔离文件</button></form>
        {{else}}—{{end}}
      </td>
    </tr>{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="sshchg">
    <p class="muted" style="margin:8px 0">SSH 关键文件改动时间与配置审计（红队改 sshd / 公钥做后门的直接证据；mtime 可被 touch 伪造，ctime 更可信）。这些项同时计入「自启/持久化」，此处单独聚合便于快速定位。</p>
    <div class="tlbar">
      <input class="filter" id="tssh_q" placeholder="过滤 SSH 项…" onkeyup="tfApply('tssh',3)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tssh_from" step="1" onchange="tfApply('tssh',3)"></label>
      <label>止 <input type="datetime-local" id="tssh_to" step="1" onchange="tfApply('tssh',3)"></label>
      <button class="tlbtn" onclick="tfClear('tssh',3)">清除</button>
      <button class="tlbtn" onclick="tfSort('tssh')">⇅ 时间正序/倒序</button>
      <span id="tssh_cnt" class="tlcount"></span>
    </div>
    <table id="tssh"><thead><tr><th>风险</th><th>类型</th><th>对象</th><th>改动时间 / 详情</th><th>路径</th></tr></thead><tbody>
    {{range .Res.Persistence}}{{if or (eq .Category "SSH配置时间") (eq .Category "SSH授权时间") (eq .Category "SSHD程序") (eq .Category "SSH配置审计") (eq .Category "SSH授权审计") (eq .Category "SSH库劫持") (eq .Category "SSH客户端后门") (eq .Category "SSH私钥") (eq .Category "SSH出站") (eq .Category "SSH登录脚本")}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Category}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Command}}</td>
      <td class="mono">{{.Location}}</td>
    </tr>{{end}}{{end}}
    </tbody></table>
  </section>

  <section class="pane" id="accounts">
    <div class="tlbar">
      <input class="filter" id="ta_q" placeholder="过滤账号…" onkeyup="tfApply('ta',6)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ta_from" step="1" onchange="tfApply('ta',6)"></label>
      <label>止 <input type="datetime-local" id="ta_to" step="1" onchange="tfApply('ta',6)"></label>
      <button class="tlbtn" onclick="tfClear('ta',6)">清除</button>
      <button class="tlbtn" onclick="tfSort('ta')">⇅ 时间正序/倒序</button>
      <span id="ta_cnt" class="tlcount"></span>
    </div>
    <table id="ta"><thead><tr><th>风险</th><th>账号</th><th>UID</th><th>口令</th><th>sudo</th><th>SSH公钥</th><th>最近变更</th><th>Shell</th><th>用户组</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Accounts}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Username}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.UID}}</td><td>{{.PasswdStatus}}</td>
      <td class="mono">{{.Sudo}}</td>
      <td class="mono">{{if .SSHKeys}}{{.SSHKeys}} 条 {{.SSHKeyInfo}}{{end}}</td>
      <td class="mono">{{.LastChange}}</td>
      <td class="mono">{{.Shell}}</td><td>{{.Groups}}</td>
      <td>
        {{if or (eq .PasswdStatus "已禁用") (eq .PasswdStatus "已锁定")}}
        <form class="inline" method="post" action="/action/enable" onsubmit="return confirm('确认启用账号 {{.Username}} ？')"><input type="hidden" name="user" value="{{.Username}}"><button class="act" type="submit">启用</button></form>
        {{else}}
        <form class="inline" method="post" action="/action/disable" onsubmit="return confirm('确认禁用账号 {{.Username}} ？')"><input type="hidden" name="user" value="{{.Username}}"><button class="act" type="submit">禁用</button></form>
        {{end}}
        <form class="inline" method="post" action="/action/del-account" onsubmit="return confirm('确认删除账号 {{.Username}} ？此操作不可逆！')"><input type="hidden" name="user" value="{{.Username}}"><button class="act danger" type="submit">删除</button></form>
      </td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Accounts}}<div class="empty">无账号数据（账号排查目前支持 Linux 目标）</div>{{end}}
  </section>

  <section class="pane" id="eventlog">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="e_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="ecScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="ecScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="ecScan(30)">近30天</button>
      <label>近 <input type="number" id="e_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){ecScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="ecScan(parseInt(document.getElementById('e_days').value,10))">采集并查看</button></label>
      <span id="e_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="te_q" placeholder="过滤日志事件…" onkeyup="tfApply('te',1)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="te_from" step="1" onchange="tfApply('te',1)"></label>
      <label>止 <input type="datetime-local" id="te_to" step="1" onchange="tfApply('te',1)"></label>
      <button class="tlbtn" onclick="tfClear('te',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('te')">⇅ 时间正序/倒序</button>
      <span id="te_cnt" class="tlcount"></span>
    </div>
    <div class="tlhint">本页有两类来源，时间范围不同：<b>日志类</b>（Windows 事件日志、PowerShell 脚本块 4104、Linux auth.log/auditd/wtmp）受上方「回溯 N 天」限制；<b>注册表持久记录</b>——USBSTOR（U 盘、移动硬盘）与 WPD（手机、平板等 MTP 设备，不占盘符因而在可移动存储策略的视野之外）——是<b>全量历史，不随天数变化</b>。后者不设时间窗是有意的：一块在时间窗之前插过、之后再没出现的盘，正是「外带完成后被带走」的形态。<br><b>4104 脚本块</b>查的是 PowerShell 脚本<b>正文本体</b>（进程创建 4688 只能看到入口命令行，而恶意逻辑通常全在脚本体内）。这条通道依赖 ScriptBlockLogging 组策略：<b>未开启时本页会出现一条「脚本块日志未开启」的声明</b>——那种情况下的空白是取证盲区，不是「没有可疑脚本」，且补开策略也追不回历史记录。</div>
    <table id="te"><thead><tr><th>风险</th><th>时间</th><th>日志</th><th>事件ID</th><th>含义</th><th>详情</th></tr></thead><tbody>
    {{range .Res.EventLogs}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{.Time}}</td><td>{{.Channel}}</td><td>{{if .EventID}}{{.EventID}}{{else}}-{{end}}</td>
      <td>{{.Category}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.EventLogs}}<div class="empty">无日志事件（Windows：Get-WinEvent 事件日志 + PowerShell 脚本块 4104 + USBSTOR/WPD 外接设备接入历史，读安全日志需管理员；Linux：auth.log 登录/爆破 + bash_history 可疑命令）</div>{{end}}
  </section>

  <section class="pane" id="filetimeline">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="tf_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="ftScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="ftScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="ftScan(30)">近30天</button>
      <label>近 <input type="number" id="tf_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){ftScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="ftScan(parseInt(document.getElementById('tf_days').value,10))">采集并查看</button></label>
      <span id="tf_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tf_q" placeholder="过滤文件…" onkeyup="tfApply('tf',1)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tf_from" step="1" onchange="tfApply('tf',1)"></label>
      <label>止 <input type="datetime-local" id="tf_to" step="1" onchange="tfApply('tf',1)"></label>
      <button class="tlbtn" onclick="tfClear('tf',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tf')">⇅ 时间正序/倒序</button>
      <span id="tf_cnt" class="tlcount"></span>
    </div>
    {{if .Res.Summary.TimestompCount}}<div class="empty" style="color:var(--high)">⚠ 有 {{.Res.Summary.TimestompCount}} 个文件的时间戳自相矛盾（ATT&amp;CK T1070.006 时间戳篡改）：它们的「修改时间」不可采信，本表与攻击时间线已改按 ctime / 创建时间排列。注意 <span class="mono">find -mtime</span> 一类按 mtime 的排查会漏掉这些文件。</div>{{end}}
    <table id="tf"><thead><tr><th>风险</th><th>修改时间</th><th>距今</th><th>文件</th><th>大小</th><th>属主</th><th>路径</th><th>处置</th></tr></thead><tbody>
    {{range .Res.FileTimeline}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{.ModTime}}{{if .Timestomp}}<br><span class="reasons">⚠ mtime 不可信<br>{{.TrustSource}} {{.TrustTime}}</span>{{end}}</td>
      <td>{{if .Timestomp}}<span class="reasons">按{{.TrustSource}}算</span>{{else}}{{.Age}}{{end}}</td>
      <td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{hsize .Size}}</td>
      <td class="mono">{{.Owner}}</td>
      <td class="mono">{{.Dir}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.FileTimeline}}<div class="empty">✓ 近 7 天内未发现可疑落地文件（扫描临时目录 / Web 根 / 用户目录 / 系统 bin / 计划任务目录）</div>{{end}}
  </section>

  <section class="pane" id="weblog">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="w_cur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="wcScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="wcScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="wcScan(30)">近30天</button>
      <label>近 <input type="number" id="w_days" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){wcScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="wcScan(parseInt(document.getElementById('w_days').value,10))">采集并查看</button></label>
      <span id="w_status" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tw_q" placeholder="过滤 Web 日志…" onkeyup="tfApply('tw',7)" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tw_from" step="1" onchange="tfApply('tw',7)"></label>
      <label>止 <input type="datetime-local" id="tw_to" step="1" onchange="tfApply('tw',7)"></label>
      <button class="tlbtn" onclick="tfClear('tw',7)">清除</button>
      <button class="tlbtn" onclick="tfSort('tw')">⇅ 时间正序/倒序</button>
      <span id="tw_cnt" class="tlcount"></span>
    </div>
    <table id="tw"><thead><tr><th>风险</th><th>来源 IP</th><th>请求数</th><th>4xx</th><th>路径数</th><th>User-Agent</th><th>代表请求</th><th>最近时间</th><th>处置</th></tr></thead><tbody>
    {{range .Res.WebLogs}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{if .ClientIP}}{{.ClientIP}}{{else}}未知{{end}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Hits}}</td><td>{{.Bad4xx}}</td><td>{{.Paths}}</td>
      <td class="mono">{{.UserAgent}}</td>
      <td class="mono">{{.SamplePath}}</td>
      <td class="mono">{{.LastTime}}</td>
      <td>{{if .ClientIP}}<form class="inline" method="post" action="/action/ban" onsubmit="return confirm('确认用防火墙封禁 {{.ClientIP}} ？')"><input type="hidden" name="ip" value="{{.ClientIP}}"><button class="act danger" type="submit">封禁IP</button></form>{{end}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.WebLogs}}<div class="empty">✓ 未发现可疑 Web 访问（解析 apache/nginx/IIS access.log；无日志或无可疑来源时为空）</div>{{end}}
  </section>

  <section class="pane" id="path">
    {{template "intrusionPath" .Res.IntrusionPath}}
  </section>
  <section class="pane" id="timeline">
    <div class="tlbar">
      <span class="tlcur">采集回溯 <b id="tlCur">{{if .Days}}{{.Days}}{{else}}7{{end}}</b> 天</span>
      <button class="tlbtn collectbtn" onclick="tlScan(1)">近1天</button>
      <button class="tlbtn collectbtn" onclick="tlScan(7)">近7天</button>
      <button class="tlbtn collectbtn" onclick="tlScan(30)">近30天</button>
      <label>近 <input type="number" id="tlDays" min="1" placeholder="N" style="width:58px" onkeydown="if(event.key==='Enter'){tlScan(parseInt(this.value,10));return false;}"> 天 <button class="tlbtn collectbtn" onclick="tlScan(parseInt(document.getElementById('tlDays').value,10))">采集并查看</button></label>
      <span id="tlStatus" class="tlstatus"></span>
      <span class="tlsep">│</span>
      <input class="filter" id="tlText" placeholder="过滤…" onkeyup="tlRender()" style="width:auto;flex:1;min-width:90px">
      <label>起 <input type="datetime-local" id="tlFrom" step="1" onchange="tlRender()"></label>
      <label>止 <input type="datetime-local" id="tlTo" step="1" onchange="tlRender()"></label>
      <button class="tlbtn" onclick="tlClear()">清除</button>
      <button class="tlbtn" onclick="tlSort()">⇅ 正序/倒序</button>
      <span id="tlCount" class="tlcount"></span>
    </div>
    <table id="tt"><thead><tr><th>时间</th><th>类别</th><th>风险</th><th>对象</th><th>详情</th></tr></thead><tbody>
    {{range .Res.Timeline}}<tr>
      <td class="mono">{{.Time}}</td>
      <td>{{.Kind}}</td>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Summary}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Timeline}}<div class="empty">✓ 无可构成攻击链的时间线事件（聚合文件落地 / Web 攻击 / 日志 / 账号 / 进程的高危·可疑项）</div>{{end}}
  </section>

  <section class="pane" id="cmdhist">
    <div class="tlbar">
      <input class="filter" id="tc_q" placeholder="过滤命令历史…" onkeyup="tfApply('tc',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tc_from" step="1" onchange="tfApply('tc',1)"></label>
      <label>止 <input type="datetime-local" id="tc_to" step="1" onchange="tfApply('tc',1)"></label>
      <button class="tlbtn" onclick="tfClear('tc',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tc')">⇅ 时间正序/倒序</button>
      <span id="tc_cnt" class="tlcount"></span>
    </div>
    <table id="tc"><thead><tr><th>风险</th><th>时间</th><th>用户</th><th>Shell</th><th>命令</th><th>来源</th></tr></thead><tbody>
    {{range .Res.CmdHistory}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{if .Time}}{{.Time}}{{else}}—{{end}}</td>
      <td>{{.User}}</td>
      <td>{{.Shell}}</td>
      <td class="mono">{{.Command}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Source}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.CmdHistory}}<div class="empty">✓ 命令历史中未发现可疑命令（解析全用户 bash/zsh/PowerShell 历史）</div>{{end}}
  </section>

  <section class="pane" id="integrity">
    <div class="tlbar">
      <input class="filter" id="ti_q" placeholder="过滤完整性…" onkeyup="tfApply('ti',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="ti_from" step="1" onchange="tfApply('ti',1)"></label>
      <label>止 <input type="datetime-local" id="ti_to" step="1" onchange="tfApply('ti',1)"></label>
      <button class="tlbtn" onclick="tfClear('ti',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('ti')">⇅ 时间正序/倒序</button>
      <span id="ti_cnt" class="tlcount"></span>
    </div>
    <table id="ti"><thead><tr><th>风险</th><th>采集时间</th><th>命令路径</th><th>校验工具</th><th>标志位</th><th>处置</th></tr></thead><tbody>
    {{range .Res.Integrity}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td class="mono">{{.Path}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Tool}}</td>
      <td class="mono">{{.Issue}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Integrity}}<div class="empty">✓ 关键系统命令完整性正常（Linux：rpm -V / dpkg -V 比对；其它平台不适用）</div>{{end}}
  </section>

  <section class="pane" id="rules">
    <div class="tlbar">
      <input class="filter" id="tr_q" placeholder="过滤规则命中…" onkeyup="tfApply('tr',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tr_from" step="1" onchange="tfApply('tr',1)"></label>
      <label>止 <input type="datetime-local" id="tr_to" step="1" onchange="tfApply('tr',1)"></label>
      <button class="tlbtn" onclick="tfClear('tr',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tr')">⇅ 时间正序/倒序</button>
      <span id="tr_cnt" class="tlcount"></span>
    </div>
    <table id="tr"><thead><tr><th>风险</th><th>采集时间</th><th>规则</th><th>家族</th><th>命中模式</th><th>文件</th><th>处置</th></tr></thead><tbody>
    {{range .Res.RuleHits}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.Rule}}</td><td>{{.Family}}</td>
      <td class="mono">{{.Matched}}</td>
      <td class="mono">{{.Path}}</td>
      <td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm('确认隔离文件 {{.Path}} ？')"><input type="hidden" name="path" value="{{.Path}}"><button class="act" type="submit">隔离</button></form></td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.RuleHits}}<div class="empty">✓ 规则引擎未命中（内置 CobaltStrike/Mimikatz/Webshell 等规则；可在概览导入自定义规则）</div>{{end}}
  </section>

  <section class="pane" id="memshell">
    <div class="tlhint">扫描 Java、.NET、PHP、Python、Node 等进程的内存马家族特征及运行时异常。启动参数与行为特征是排查线索，不等于确认入侵。<b>-jvm-attach</b> 枚举 Java 框架组件及其来源，默认不检查字节码篡改；Attach 本身会向目标 JVM 加载 agent，宜使用目标进程的运行账户。<strong>警告：重转换可能撤销一次性 ClassFileTransformer 的修改，改变服务行为并破坏现场证据。</strong>仅在接受风险后，同时加上 <b>-jvm-retransform</b> 显式开启字节码检查；空结果不能排除字节码篡改。也可用 JDK 的 <b>jcmd</b> 下载 JVM 现场快照，快照可能含敏感启动参数，请妥善保管。.NET 可用 <b>-clr-scan</b> 枚举无磁盘程序集。</div>
    <div class="tlbar">
      <input class="filter" id="tm_q" placeholder="过滤内存马扫描…" onkeyup="tfApply('tm',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tm_from" step="1" onchange="tfApply('tm',1)"></label>
      <label>止 <input type="datetime-local" id="tm_to" step="1" onchange="tfApply('tm',1)"></label>
      <button class="tlbtn" onclick="tfClear('tm',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tm')">⇅ 时间正序/倒序</button>
      <span id="tm_cnt" class="tlcount"></span>
    </div>
    <table id="tm"><thead><tr><th>风险</th><th>扫描时间</th><th>PID</th><th>进程</th><th>命中特征</th><th>动态类(CAFEBABE)</th><th>说明</th><th>操作</th></tr></thead><tbody>
    {{range .Res.MemShell}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.PID}}</td>
      <td class="mono">{{.Name}}{{if .Exe}}<br><span class="reasons">{{.Exe}}</span>{{end}}</td>
      <td class="mono">{{if .Hits}}{{join .Hits}}{{else}}—{{end}}</td>
      <td class="mono">{{.DynClasses}}</td>
      <td>{{.Note}}</td>
      <td>{{if isJVM .Name}}<form class="inline" method="post" action="/action/jcmd-dump"><input type="hidden" name="pid" value="{{.PID}}"><button class="act" type="submit">jcmd 现场采集</button></form>{{end}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.MemShell}}<div class="empty">未发现运行中的可注入运行时进程(java/tomcat/weblogic/jboss、.NET w3wp/iisexpress/dotnet、php、python、node 等)，本机无需扫描内存马；有相应中间件/应用运行时，重扫后这里会列出每个被扫描进程及结果。</div>{{end}}
  </section>

  <section class="pane" id="execart">
    <div class="tlhint">程序执行痕迹及取证上下文：Prefetch 和 UserAssist 记录运行历史；ShimCache、SRUM、快捷方式、下载来源及 NTFS 记录应结合其他证据解读，不能单独用于证明执行。权限问题或采集上限见来源状态。</div>
    <div class="tlbar">
      <input class="filter" id="tx_q" placeholder="过滤执行痕迹…" onkeyup="tfApply('tx',4)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tx_from" step="1" onchange="tfApply('tx',4)"></label>
      <label>止 <input type="datetime-local" id="tx_to" step="1" onchange="tfApply('tx',4)"></label>
      <button class="tlbtn" onclick="tfClear('tx',4)">清除</button>
      <button class="tlbtn" onclick="tfSort('tx')">⇅ 时间正序/倒序</button>
      <span id="tx_cnt" class="tlcount"></span>
    </div>
    <table id="tx"><thead><tr><th>风险</th><th>来源</th><th>程序 / 文件</th><th>详情</th><th>记录时间</th></tr></thead><tbody>
    {{range .Res.ExecArtifacts}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td>{{.Source}}</td>
      <td class="mono">{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td>{{.Detail}}</td>
      <td class="mono">{{.Time}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.ExecArtifacts}}<div class="empty">未输出执行痕迹或取证记录；请查看来源状态，部分来源需要管理员权限。</div>{{end}}
  </section>

  <section class="pane" id="netrecon">
    <div class="tlhint">网络现场快照：DNS、ARP 邻居、本机监听端口；Windows 另查 UDP 端点、IPv4/IPv6 路由及入站 SMB 会话和打开的文件。Linux 从 <span class="mono">/proc/net/*</span> 直接读网络信息，不依赖 ss/netstat。发现隧道接口、备用网关或管理共享不等于入侵，请结合授权配置和其他证据核实。</div>
    <div class="tlbar">
      <input class="filter" id="tnr_q" placeholder="过滤网络快照…" onkeyup="tfApply('tnr',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tnr_from" step="1" onchange="tfApply('tnr',1)"></label>
      <label>止 <input type="datetime-local" id="tnr_to" step="1" onchange="tfApply('tnr',1)"></label>
      <button class="tlbtn" onclick="tfClear('tnr',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tnr')">⇅ 时间正序/倒序</button>
      <span id="tnr_cnt" class="tlcount"></span>
    </div>
    <table id="tnr"><thead><tr><th>风险</th><th>采集时间</th><th>类型</th><th>值</th><th>详情</th></tr></thead><tbody>
    {{range .Res.NetRecon}}<tr>
      <td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td>
      <td class="mono">{{$.Res.ScanTime}}</td>
      <td>{{.Kind}}</td>
      <td class="mono">{{.Value}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td>
      <td class="mono">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.NetRecon}}<div class="empty">未输出网络快照；请查看来源状态。</div>{{end}}
  </section>

  <section class="pane" id="coverage">
    <div class="tlhint">本次扫描实际覆盖了哪些维度。<b>某个标签页是空的，可能是这台机器确实干净，也可能是那个维度没被执行</b>——两者在界面上长得一样而结论完全相反，所以在这里逐项列出。下结论前先确认对应维度状态为「已执行」：标为「本平台不支持」或「已跳过」的维度不构成任何阴性结论。<br>这份清单只回答「查了哪些维度」，不回答「查的是哪台机器」——后者见页首的运行环境声明。若本工具跑在容器或 WSL 里，下表每一项都会显示「已执行」，而它们描述的全是那个隔离环境内部的情况。</div>
    <table><thead><tr><th>维度</th><th>状态</th><th>条目数</th><th>说明</th></tr></thead><tbody>
    {{range .Res.Coverage}}<tr>
      <td>{{.Dimension}}</td>
      <td><span class="badge {{if .Ran}}b-low{{else if eq .Status "已跳过"}}b-medium{{else}}b-info{{end}}">{{.Status}}</span></td>
      <td class="mono">{{if .Ran}}{{.Count}}{{else}}—{{end}}</td>
      <td class="reasons">{{.Note}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Res.Coverage}}<div class="empty">本次结果未附采集范围清单（扫描结果可能来自旧版本导入）</div>{{end}}
    {{if .Res.Sources}}
    <h2 style="margin-top:18px">采集源读取明细（{{len .Res.Sources}} 个来源）</h2>
    {{if .Res.SourceHeadline}}<div class="tlhint" style="border-color:#b45309">{{.Res.SourceHeadline}}。未完整读取的来源对应的空白或低计数不代表无异常。</div>{{end}}
    <table id="tsrc"><thead><tr><th>维度</th><th>片段</th><th>采集源</th><th>状态</th><th>计数</th><th>说明</th></tr></thead><tbody>
    {{range .Res.Sources}}<tr>
      <td>{{.Dimension}}</td>
      <td class="reasons">{{.Part}}</td>
      <td class="mono">{{.Source}}</td>
      <td style="white-space:nowrap"><span class="badge {{if eq .Status "已读"}}b-low{{else if eq .Status "未发现"}}b-info{{else if eq .Status "触发上限"}}b-medium{{else}}b-high{{end}}">{{.Status}}</span></td>
      <td class="mono" style="white-space:nowrap">{{if .Count}}{{.Count}}{{else}}—{{end}}</td>
      <td class="reasons">{{.Detail}}</td>
    </tr>{{end}}
    </tbody></table>
    {{end}}
  </section>

  <section class="pane" id="audit">
    <div class="tlhint">本工具在这台机器上执行过的处置动作（结束进程 / 隔离文件 / 封禁 IP / 禁用·删除账号 / 删除服务·计划任务 / 网络隔离）。这些动作会改变系统状态，事后与攻击者的破坏行为难以区分，因此逐条留痕；<b>失败的尝试同样记录</b>，用于说明护栏为什么拦下了某次操作。完整日志：<span class="mono">{{.AuditPath}}</span>（JSON Lines，仅追加，权限 0600）。</div>
    <div class="tlbar">
      <input class="filter" id="tad_q" placeholder="过滤处置记录…" onkeyup="tfApply('tad',1)" style="width:auto;flex:1;min-width:120px">
      <label>起 <input type="datetime-local" id="tad_from" step="1" onchange="tfApply('tad',1)"></label>
      <label>止 <input type="datetime-local" id="tad_to" step="1" onchange="tfApply('tad',1)"></label>
      <button class="tlbtn" onclick="tfClear('tad',1)">清除</button>
      <button class="tlbtn" onclick="tfSort('tad')">⇅ 时间正序/倒序</button>
      <span id="tad_cnt" class="tlcount"></span>
    </div>
    <table id="tad"><thead><tr><th>结果</th><th>时间</th><th>动作</th><th>作用对象</th><th>发起来源</th><th>执行身份</th><th>工具版本</th></tr></thead><tbody>
    {{range .Audit}}<tr>
      <td>{{if .OK}}<span class="badge b-info">成功</span>{{else}}<span class="badge b-high">失败</span>{{end}}</td>
      <td class="mono">{{uts .Unix}}</td>
      <td>{{.Action}}{{if .Error}}<br><span class="reasons">{{.Error}}</span>{{end}}</td>
      <td class="mono">{{.Target}}</td>
      <td class="mono">{{.Origin}}</td>
      <td class="mono">{{.Actor}}</td>
      <td class="mono">{{.Version}}</td>
    </tr>{{end}}
    </tbody></table>
    {{if not .Audit}}<div class="empty">尚无处置记录：本工具还没有在这台机器上执行过任何改动系统状态的动作。采集扫描是只读的，不记入此表。</div>{{end}}
  </section>

  <section class="pane" id="diff">
    {{if .Diff.HasPrev}}
      {{if .Diff.NewProcs}}<h2>新增风险进程（{{len .Diff.NewProcs}}）</h2>
      <table><thead><tr><th>风险</th><th>PID</th><th>进程</th><th>路径 / 命令行</th></tr></thead><tbody>
      {{range .Diff.NewProcs}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.PID}}</td><td>{{.Name}}{{if .RiskReasons}}<br><span class="reasons">{{join .RiskReasons}}</span>{{end}}</td><td class="mono">{{.Exe}} {{.Cmdline}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewConns}}<h2>新增风险连接（{{len .Diff.NewConns}}）</h2>
      <table><thead><tr><th>风险</th><th>远端</th><th>进程</th></tr></thead><tbody>
      {{range .Diff.NewConns}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td class="mono">{{.RemoteAddr}}:{{.RemotePort}}</td><td>{{.ProcessName}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewPersist}}<h2>新增自启 / 持久化（{{len .Diff.NewPersist}}）</h2>
      <table><thead><tr><th>风险</th><th>类型</th><th>名称</th><th>命令</th></tr></thead><tbody>
      {{range .Diff.NewPersist}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.Category}}</td><td>{{.Name}}</td><td class="mono">{{.Command}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewFiles}}<h2>新增落地文件（{{len .Diff.NewFiles}}）</h2>
      <table><thead><tr><th>风险</th><th>时间</th><th>路径</th></tr></thead><tbody>
      {{range .Diff.NewFiles}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td class="mono">{{.ModTime}}</td><td class="mono">{{.Path}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if .Diff.NewAccts}}<h2>新增账号（{{len .Diff.NewAccts}}）</h2>
      <table><thead><tr><th>风险</th><th>账号</th><th>UID</th></tr></thead><tbody>
      {{range .Diff.NewAccts}}<tr><td><span class="badge b-{{.RiskLevel}}">{{label .RiskLevel}}</span></td><td>{{.Username}}</td><td>{{.UID}}</td></tr>{{end}}
      </tbody></table>{{end}}
      {{if not .Diff.Count}}<div class="empty">✓ 较上次扫描无新增风险项</div>{{end}}
    {{else}}<div class="empty">尚无上一次扫描可对比，重新扫描一次后即可看到「新增变化」</div>{{end}}
  </section>
</main>
<footer>本页由 Guardian 纯 Go Web 端实时渲染。处置动作均为高危操作，仅供授权的安全排查与取证留存使用。</footer>
<script>
  var intrusionPathStale=false;
  document.querySelectorAll('.tab').forEach(function(t){
    t.addEventListener('click',function(){
      if(t.dataset.tab==='path' && intrusionPathStale){
        var url=new URL(location.href);
        url.searchParams.set('tab','path');
        location.assign(url.href);
        return;
      }
      document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('active')});
      document.querySelectorAll('section.pane').forEach(function(x){x.classList.remove('active')});
      t.classList.add('active');
      document.getElementById(t.dataset.tab).classList.add('active');
    });
  });
  // 概览统计卡片点击 → 快速跳转到对应标签页
  function goTab(id){ var b=document.querySelector('.tab[data-tab="'+id+'"]'); if(b){ b.click(); window.scrollTo({top:0,behavior:'smooth'}); } }
  // 重扫后按 ?tab=timeline 自动切到对应标签页
  (function(){ var t=new URLSearchParams(location.search).get('tab'); if(t){ var b=document.querySelector('.tab[data-tab="'+t+'"]'); if(b) b.click(); } })();
  // 停止扫描。先改按钮和横幅、再发请求：中断到结果落地之间有十几秒（正在跑的片段
  // 要跑到自然结束，之后还有汇总），这段时间界面若一动不动，用户会当它没反应而去
  // 杀进程——那样丢掉的正是中断本来要保住的那份部分结果。
  function abortScan(btn){
    if(!confirm('确认停止本次扫描？\n\n剩余采集不再执行，已采到的部分仍会汇总成一份完整结构的结果，并在覆盖清单里标注哪些维度没查完。\n\n正在运行的那一项停不下来（会跑到自然结束），所以点下去之后可能还要等十几秒。')) return;
    var m=document.getElementById('scanmsg');
    btn.disabled=true; btn.textContent='正在停止…';
    if(m) m.textContent='■ 已请求停止，正在汇总已采集到的部分…';
    fetch('/scan/abort?ajax=1',{method:'POST',cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
      // 点下去的那一刻扫描可能刚好自己跑完了，那这一下什么都没中断，别谎报「正在停止」。
      if(!s.scanning && m) m.textContent='⟳ 扫描已在此之前完成，页面即将刷新';
    }).catch(function(){
      btn.disabled=false; btn.textContent='■ 停止扫描';
      if(m) m.textContent='✗ 停止请求没有送达，扫描仍在继续（可重试，或在终端按 Ctrl+C）';
    });
  }
  // 后台扫描中：静默轮询状态，完成后只整页刷新「一次」(并保留当前标签)，不再每隔几秒刷屏。
  (function(){
    var scanning = {{if .Scanning}}true{{else}}false{{end}};
    if(!scanning) return;
    var msg=document.getElementById('scanmsg'); var abtn=document.getElementById('abortbtn'); var t0=Date.now();
    var poll=function(){
      fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
        if(!s.scanning){
          var a=document.querySelector('.tab.active'); var tab=a?a.getAttribute('data-tab'):'';
          location.href = tab ? ('/?tab='+tab) : '/';
          return;
        }
        // 只改 #scanmsg，不动整条横幅：早先这里写的是 bn.textContent=…，
        // 那会把同一个 div 里的停止按钮一起抹掉——功能在，两秒半后按钮就没了。
        if(msg) msg.textContent = s.aborting
          ? '■ 已请求停止，正在汇总已采集到的部分…（正在跑的那一项要跑完，可能还需十几秒）'
          : '⟳ 正在后台扫描…已用 '+Math.round((Date.now()-t0)/1000)+'s（完成后自动刷新一次，期间可正常浏览各标签）';
        // 中断也可能来自另一个浏览器标签页或终端的 Ctrl+C，所以按钮状态跟着服务端走，
        // 而不只在本页点击时才更新。
        if(abtn && s.aborting && !abtn.disabled){ abtn.disabled=true; abtn.textContent='正在停止…'; }
        setTimeout(poll,2500);
      }).catch(function(){ setTimeout(poll,3000); });
    };
    setTimeout(poll,2500);
  })();
  function flt(input,id){
    var f=input.value.toLowerCase();
    document.querySelectorAll('#'+id+' tbody tr').forEach(function(tr){
      tr.style.display = tr.textContent.toLowerCase().indexOf(f)>-1 ? '' : 'none';
    });
  }
  // 通用「时间筛选 + 关键词 + 正倒序」：作用于表格 #id 的第 col 列(时间)。日志审计/文件时间线/Web日志等复用。
  function tfParse(s){ s=(s||'').trim(); if(!s) return null;
    var m=s.match(/^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})/); // apache/nginx: 10/Oct/2026:13:55:36
    if(m){ var da=new Date(m[1]+' '+m[2]+' '+m[3]+' '+m[4]+':'+m[5]+':'+m[6]); return isNaN(da.getTime())?null:da; }
    var d=new Date(s.replace(' ','T')); if(!isNaN(d.getTime())) return d;
    var d2=new Date(s); return isNaN(d2.getTime())?null:d2; }
  function tfApply(id,col){
    var qe=document.getElementById(id+'_q'); var q=(qe?qe.value:'').toLowerCase();
    var fe=document.getElementById(id+'_from'), te=document.getElementById(id+'_to');
    var from=(fe&&fe.value)?new Date(fe.value):null, to=(te&&te.value)?new Date(te.value):null;
    var rows=document.querySelectorAll('#'+id+' tbody tr'), shown=0;
    rows.forEach(function(tr){ var show=true;
      if(q && tr.textContent.toLowerCase().indexOf(q)<0) show=false;
      if(show && (from||to)){ var d=tfParse(tr.cells[col]?tr.cells[col].textContent:''); if(!d){ show=false; } else { if(from&&d<from)show=false; if(to&&d>to)show=false; } }
      tr.style.display=show?'':'none'; if(show)shown++; });
    var c=document.getElementById(id+'_cnt'); if(c) c.textContent='显示 '+shown+' / '+rows.length+' 条'; }
  function tfClear(id,col){ ['_q','_from','_to'].forEach(function(x){var e=document.getElementById(id+x); if(e)e.value='';}); tfApply(id,col); }
  function tfSort(id){ var tb=document.querySelector('#'+id+' tbody'); if(!tb)return; var rows=Array.prototype.slice.call(tb.rows); rows.reverse(); rows.forEach(function(r){tb.appendChild(r)}); }
  // 攻击时间线：文本过滤 + 时间范围(起止) + 正序/倒序，纯前端作用于当前扫描结果。
  function tlParseTime(s){ s=(s||'').trim(); if(!s) return null; var d=new Date(s.replace(' ','T')); return isNaN(d.getTime())?null:d; }
  function tlRender(){
    var tEl=document.getElementById('tlText'); var q=(tEl?tEl.value:'').toLowerCase();
    var fv=document.getElementById('tlFrom').value, tv=document.getElementById('tlTo').value;
    var from=fv?new Date(fv):null, to=tv?new Date(tv):null;
    var rows=document.querySelectorAll('#tt tbody tr'), shown=0;
    rows.forEach(function(tr){
      var show=true;
      if(q && tr.textContent.toLowerCase().indexOf(q)<0) show=false;
      if(show && (from||to)){
        var d=tlParseTime(tr.cells[0]?tr.cells[0].textContent:'');
        if(d){ if(from && d<from) show=false; if(to && d>to) show=false; }
      }
      tr.style.display=show?'':'none'; if(show) shown++;
    });
    var c=document.getElementById('tlCount'); if(c) c.textContent='显示 '+shown+' / '+rows.length+' 条';
  }
  // 近 N 天：静默触发后端按 N 天重新采集（不跳页、不整页刷新），轮询完成后就地重建时间线表格。
  var tlScanning=false;
  function tlEsc(s){ return (s==null?'':String(s)).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }
  function tlLabel(r){ return {high:'高危',medium:'可疑',low:'关注',normal:'正常',info:'信息'}[r]||r; }
  function tlBusy(b){ tlScanning=b; document.querySelectorAll('.collectbtn').forEach(function(e){ e.disabled=b; }); }
  function ftHSize(b){ b=+b||0; var u=['B','KB','MB','GB','TB'],i=0; while(b>=1024&&i<u.length-1){b/=1024;i++;} return (i===0?b:b.toFixed(1))+u[i]; }
  function ftFill(tj){
    var tb=document.querySelector('#tf tbody'); if(!tb) return;
    var ev=(tj&&tj.fileTimeline)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      var qp=tlEsc(e.path||'');
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+tlEsc(e.modTime)+'</td><td>'+tlEsc(e.age)+'</td>'+
        '<td>'+tlEsc(e.name)+rs+'</td><td class="mono">'+ftHSize(e.size)+'</td>'+
        '<td class="mono">'+tlEsc(e.owner)+'</td><td class="mono">'+tlEsc(e.dir)+'</td>'+
        '<td><form class="inline" method="post" action="/action/quarantine" onsubmit="return confirm(\'确认隔离该文件？\')"><input type="hidden" name="path" value="'+qp+'"><button class="act" type="submit">隔离</button></form></td></tr>';
    }).join('');
    var c=document.getElementById('tf_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('tf',1);
  }
  function tlFill(tj){
    var tb=document.querySelector('#tt tbody'); if(!tb) return;
    var ev=(tj&&tj.timeline)||[];
    tb.innerHTML = ev.map(function(e){
      return '<tr><td class="mono">'+tlEsc(e.time)+'</td><td>'+tlEsc(e.kind)+'</td><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td><td>'+tlEsc(e.summary)+'</td><td class="mono">'+tlEsc(e.detail)+'</td></tr>';
    }).join('');
    var cur=document.getElementById('tlCur'); if(cur) cur.textContent=(tj&&tj.days)?tj.days:7;
    tlRender();
  }
  // 通用「近N天」采集：触发后端按 N 天重采，完成后就地重建对应表格（攻击时间线 #tt / 文件时间线 #tf）。
  function gCollect(n, kind, statusId){
    if(!n||isNaN(n)||n<=0){ alert('请输入正确的天数'); return; }
    if(tlScanning) return;
    var st=document.getElementById(statusId);
    tlBusy(true); if(st) st.textContent='⟳ 采集回溯 '+n+' 天中…(后台扫描，约 1–3 分钟，勿关页面)';
    var t0=Date.now();
    fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s0){
      var seq0=s0.seq||0;
      fetch('/scan/timeline?days='+n+'&ajax=1',{method:'POST',cache:'no-store'}).then(function(){
        var poll=function(){
          fetch('/api/status',{cache:'no-store'}).then(function(r){return r.json();}).then(function(s){
            var sec=Math.round((Date.now()-t0)/1000);
            if(!((s.seq>seq0) && !s.scanning)){ if(st) st.textContent='⟳ 采集回溯 '+n+' 天中…已用 '+sec+'s'; setTimeout(poll,2000); return; }
            intrusionPathStale=true;
            if(document.querySelector('#path.active')){ goTab('path'); return; }
            var url = kind==='filetimeline'?'/api/filetimeline.json' : kind==='eventlog'?'/api/eventlog.json' : kind==='weblog'?'/api/weblog.json' : '/api/timeline.json';
            fetch(url,{cache:'no-store'}).then(function(r){return r.json();}).then(function(tj){
              var cnt=0;
              if(kind==='filetimeline'){ ftFill(tj); cnt=(tj.fileTimeline||[]).length; }
              else if(kind==='eventlog'){ ecFill(tj); cnt=(tj.eventLogs||[]).length; }
              else if(kind==='weblog'){ wcFill(tj); cnt=(tj.webLogs||[]).length; }
              else { tlFill(tj); cnt=(tj.timeline||[]).length; }
              var d=(tj&&tj.days)?tj.days:n;
              ['tlCur','tf_cur','e_cur','w_cur'].forEach(function(id){var c=document.getElementById(id); if(c)c.textContent=d;});
              if(st) st.textContent='✓ 已采集回溯 '+d+' 天（用时 '+sec+'s，'+cnt+' 条）'; tlBusy(false);
              setTimeout(function(){ if(st&&st.textContent.indexOf('✓')===0) st.textContent=''; },8000);
            });
          }).catch(function(e){ if(st) st.textContent='状态查询失败: '+e.message; tlBusy(false); });
        };
        setTimeout(poll,2000);
      }).catch(function(e){ if(st) st.textContent='触发采集失败: '+e.message; tlBusy(false); });
    }).catch(function(e){ if(st) st.textContent='状态查询失败: '+e.message; tlBusy(false); });
  }
  function tlScan(n){ gCollect(n,'timeline','tlStatus'); }
  function ftScan(n){ gCollect(n,'filetimeline','tf_status'); }
  function ecScan(n){ gCollect(n,'eventlog','e_status'); }
  function wcScan(n){ gCollect(n,'weblog','w_status'); }
  // 日志审计 #te 就地重建
  function ecFill(tj){
    var tb=document.querySelector('#te tbody'); if(!tb) return;
    var ev=(tj&&tj.eventLogs)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+tlEsc(e.time)+'</td><td>'+tlEsc(e.channel)+'</td><td>'+(e.eventId?tlEsc(e.eventId):'-')+'</td>'+
        '<td>'+tlEsc(e.category)+rs+'</td><td class="mono">'+tlEsc(e.detail)+'</td></tr>';
    }).join('');
    var c=document.getElementById('e_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('te',1);
  }
  // Web 日志 #tw 就地重建（含封禁IP按钮）
  function wcFill(tj){
    var tb=document.querySelector('#tw tbody'); if(!tb) return;
    var ev=(tj&&tj.webLogs)||[];
    tb.innerHTML = ev.map(function(e){
      var rs=(e.riskReasons&&e.riskReasons.length)?('<br><span class="reasons">'+tlEsc(e.riskReasons.join(' · '))+'</span>'):'';
      var ip=tlEsc(e.clientIP||'');
      return '<tr><td><span class="badge b-'+tlEsc(e.riskLevel)+'">'+tlLabel(e.riskLevel)+'</span></td>'+
        '<td class="mono">'+ip+rs+'</td><td>'+(e.hits||0)+'</td><td>'+(e.bad4xx||0)+'</td><td>'+(e.paths||0)+'</td>'+
        '<td class="mono">'+tlEsc(e.userAgent)+'</td><td class="mono">'+tlEsc(e.samplePath)+'</td><td class="mono">'+tlEsc(e.lastTime)+'</td>'+
        '<td><form class="inline" method="post" action="/action/ban" onsubmit="return confirm(\'确认用防火墙封禁该 IP？\')"><input type="hidden" name="ip" value="'+ip+'"><button class="act danger" type="submit">封禁IP</button></form></td></tr>';
    }).join('');
    var c=document.getElementById('w_cur'); if(c) c.textContent=(tj&&tj.days)?tj.days:7;
    tfApply('tw',7);
  }
  function tlClear(){ document.getElementById('tlText').value=''; document.getElementById('tlFrom').value=''; document.getElementById('tlTo').value=''; var di=document.getElementById('tlDays'); if(di) di.value=''; tlRender(); }
  function tlSort(){ var tb=document.querySelector('#tt tbody'); if(!tb) return; var rows=Array.prototype.slice.call(tb.rows); rows.reverse(); rows.forEach(function(r){tb.appendChild(r)}); tlRender(); }
</script>
</body>
</html>`
