//go:build windows

package host

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

func CollectNamedPipesWin() []model.PersistenceItem {
	const source = `\\.\pipe\*`
	src := shared.SourceFor(model.DimPersistence, "命名管道")
	var data windows.Win32finddata
	h, err := windows.FindFirstFile(windows.StringToUTF16Ptr(source), &data)
	if err != nil {
		forensics.RecordWinArtifactError(src, source, err)
		return nil
	}
	defer windows.FindClose(h)
	pipes := make([]string, 0, 256)
	for {
		pipes = append(pipes, windows.UTF16ToString(data.FileName[:]))
		err := windows.FindNextFile(h, &data)
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			src.Read(source, len(pipes), "已枚举的管道名")
			break
		}
		if err != nil {
			forensics.RecordWinArtifactError(src, source, err)
			break
		}
		if len(pipes) >= 4096 {
			src.HitLimit(source, len(pipes), "达到管道数上限")
			break
		}
	}
	return AnalyzeNamedPipes(pipes)
}

const winPSResultPrelude = `
$ErrorActionPreference='Stop'
function EvidenceFailure($e) {
  if($e.CategoryInfo.Category -eq 'PermissionDenied' -or $e.Exception -is [System.UnauthorizedAccessException] -or $e.FullyQualifiedErrorId -match '80070005|MI RESULT 2|MI_RESULT_ACCESS_DENIED') { return 'permission' }
  if($e.Exception -is [System.Management.Automation.CommandNotFoundException] -or $e.FullyQualifiedErrorId -match 'InvalidClass|InvalidNamespace|80041010|8004100e') { return 'missing' }
  return 'incomplete'
}
`

type winPSResult[T any] struct {
	State, Detail string
	Rows          []T
}

func runWinEvidencePS[T any](src model.SourceScope, source, body string, timeout time.Duration) (winPSResult[T], bool) {
	var r winPSResult[T]
	if _, err := exec.LookPath("powershell"); err != nil {
		src.MissingDep(source, "未找到 PowerShell")
		r.State = "missing"
		return r, false
	}
	data := shared.PSRunJSON(winPSResultPrelude+`
$state='read'; $detail=''; $rows=@()
try {
`+body+`
} catch { $state=EvidenceFailure $_; $detail=$_.FullyQualifiedErrorId }
$json=ConvertTo-Json -InputObject @{State=$state;Detail=$detail;Rows=@($rows)} -Compress -Depth 5
`, timeout)
	if len(data) == 0 || json.Unmarshal(data, &r) != nil || r.State == "" {
		src.HitLimit(source, 0, "PowerShell 超时、执行失败或未返回有效结果")
		return r, false
	}
	switch r.State {
	case "read":
		src.Read(source, len(r.Rows), r.Detail)
	case "partial":
		src.Read(source, len(r.Rows), r.Detail)
		src.NoPermission(source+"（部分对象）", "部分进程、模块或签名文件不可读")
	case "permission":
		src.NoPermission(source, r.Detail)
	case "missing":
		src.MissingDep(source, r.Detail)
	case "notfound":
		src.NotFound(source, r.Detail)
	default:
		src.HitLimit(source, len(r.Rows), r.Detail)
	}
	return r, r.State == "read" || r.State == "partial" || len(r.Rows) > 0
}

func CollectUnsignedDLLsWin() []model.PersistenceItem {
	src := shared.SourceFor(model.DimProcess, "未签名DLL")
	const script = `
$deadline=(Get-Date).AddSeconds(35)
$sensitive=@('lsass','svchost','explorer','services','winlogon','csrss','smss','spoolsv','taskhostw','dllhost')
$dlls=@{}
$result=New-Object System.Collections.ArrayList
$denied=0; $unchecked=0; $limited=$false; $count=0
$processes=Get-Process | Where-Object Id -gt 4 | Sort-Object @{Expression={if($_.Name -in $sensitive){0}else{1}}}, Id
:processLoop foreach($p in $processes) {
  if($count -ge 512 -or (Get-Date) -gt $deadline) { $limited=$true; break }
  $count++
  try { $modules=$p.Modules } catch { $denied++; continue }
  if($null -eq $modules) { $denied++; continue }
  foreach($m in $modules) {
    $path=[string]$m.FileName
    if($path -notlike '*.dll' -or $path -like "$env:SystemRoot\WinSxS\*") { continue }
    if($p.Name -notin $sensitive -and $path -notmatch '\\(?:temp|appdata|users\\public|programdata|downloads|\$recycle\.bin|perflogs)\\') { continue }
    if((Get-Date) -gt $deadline) { $limited=$true; break processLoop }
    if(-not $dlls.ContainsKey($path)) {
      if($dlls.Count -ge 384) { $limited=$true; break processLoop }
      try { $sig=Get-AuthenticodeSignature -LiteralPath $path } catch { $denied++; $sig=$null }
      $dlls[$path]=$sig
      if($null -eq $sig -or [string]$sig.Status -in @('UnknownError','NotSupportedFileFormat')) { $unchecked++ }
    }
    $sig=$dlls[$path]
    if($null -ne $sig -and [string]$sig.Status -ne 'Valid') {
      $signer=''; if($sig.SignerCertificate){ $signer=[string]$sig.SignerCertificate.Subject }
      [void]$result.Add(@{PID=[int]$p.Id;ProcessName=($p.Name+'.exe');DLLPath=$path;SignatureStatus=[string]$sig.Status;Signer=$signer})
      if($result.Count -ge 2000) { $limited=$true; break processLoop }
    }
  }
}
$rows=$result.ToArray()
$detail="检查 $count 个进程、$($dlls.Count) 个不同路径；不可访问 $denied、签名未确定 $unchecked；排除 WinSxS"
if($limited){$state='limit'} elseif($denied -gt 0){$state='partial'} elseif($unchecked -gt 0){$state='incomplete'}
`
	result, _ := runWinEvidencePS[LoadedDLLInfo](src, "Get-AuthenticodeSignature / 进程模块", script, 48*time.Second)
	return AnalyzeLoadedDLLs(result.Rows)
}

func collectWinUDPAndRoutesAndSMB() []model.NetReconItem {
	udp := shared.SourceFor(model.DimNetRecon, "UDP监听")
	routes := shared.SourceFor(model.DimNetRecon, "路由表")
	smb := shared.SourceFor(model.DimNetRecon, "SMB会话")

	udpRows, _ := runWinEvidencePS[WinUDPRow](udp, "Get-NetUDPEndpoint", `
$pids=@{}
$raw=@(Get-NetUDPEndpoint | Select-Object -First 1001)
if($raw.Count -gt 1000){ $state='limit'; $detail='UDP 端点数量达到上限' }
$rows=@($raw | Select-Object -First 1000 | ForEach-Object {
  $owner=[int]$_.OwningProcess
  if(-not $pids.ContainsKey($owner)){ $pids[$owner]=Get-Process -Id $owner -ErrorAction SilentlyContinue }
  $p=$pids[$owner]
  @{LocalAddress=[string]$_.LocalAddress;LocalPort=[int]$_.LocalPort;OwningProcess=$owner;ProcessName=[string]$p.ProcessName;ProcessPath=[string]$p.Path}
})
`, 20*time.Second)
	routeRows, _ := runWinEvidencePS[WinRouteRow](routes, "Get-NetRoute IPv4/IPv6", `
$counts=@{ IPv4=0; IPv6=0 }
$rows=@(Get-NetRoute | ForEach-Object {
  $family=if($_.DestinationPrefix -like '*:*'){ 'IPv6' }else{ 'IPv4' }
  $counts[$family]++
  if($counts[$family] -le 1000){ $_ | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric }
  else { $state='limit'; $detail='IPv4/IPv6 路由数量达到每个地址族的上限' }
})
`, 20*time.Second)

	sessions, ok := runWinEvidencePS[WinSMBSessionRow](smb, "Get-SmbSession", `
$raw=@(Get-SmbSession | Select-Object -First 501)
if($raw.Count -gt 500){ $state='limit'; $detail='SMB 会话数量达到上限' }
$rows=@($raw | Select-Object -First 500 ClientComputerName,ClientUserName,NumOpens)
`, 15*time.Second)
	if !ok {
		sessions.Rows = collectLegacySMBSessions(smb)
	}
	files, _ := runWinEvidencePS[WinSMBOpenFileRow](smb, "Get-SmbOpenFile", `
$raw=@(Get-SmbOpenFile | Select-Object -First 501)
if($raw.Count -gt 500){ $state='limit'; $detail='SMB 打开的文件数量达到上限' }
$shares=@()
if(Get-Command Get-SmbShare -ErrorAction SilentlyContinue){
  $shares=@(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Path })
}
$rows=@($raw | Select-Object -First 500 | ForEach-Object {
  $path=[string]$_.Path; $rel=[string]$_.ShareRelativePath; $root=$path
  if($rel -and $path.EndsWith('\'+$rel,[StringComparison]::OrdinalIgnoreCase)){ $root=$path.Substring(0,$path.Length-$rel.Length-1) }
  $fileScope=[string]$_.ScopeName
  $share=@($shares | Where-Object { $_.Path.TrimEnd('\') -eq $root.TrimEnd('\') -and (-not $fileScope -or $_.ScopeName -eq $fileScope) })
  if($share.Count -eq 1){ $rel=[string]$share[0].Name+'\'+$rel }
  @{ClientComputerName=[string]$_.ClientComputerName;ClientUserName=[string]$_.ClientUserName;Path=$path;ShareRelativePath=$rel}
})
`, 15*time.Second)
	out := ParseWinUDPListeners(udpRows.Rows)
	out = append(out, ParseWinRoutes(routeRows.Rows)...)
	return append(out, ParseWinSMBSessions(sessions.Rows, files.Rows)...)
}

// NetSessionEnum is the language-independent Server service API behind net session.
func collectLegacySMBSessions(src model.SourceScope) []WinSMBSessionRow {
	const source = "NetSessionEnum (net session)"
	api := windows.NewLazySystemDLL("netapi32.dll")
	enum, free := api.NewProc("NetSessionEnum"), api.NewProc("NetApiBufferFree")
	if enum.Find() != nil || free.Find() != nil {
		src.MissingDep(source, "NetAPI 不可用")
		return nil
	}
	type sessionInfo1 struct {
		client, user                *uint16
		opens, seconds, idle, flags uint32
	}
	var data *sessionInfo1
	var entries, total uint32
	code, _, _ := enum.Call(0, 0, 0, 1, uintptr(unsafe.Pointer(&data)), 64<<10,
		uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&total)), 0)
	if data != nil {
		defer free.Call(uintptr(unsafe.Pointer(data)))
	}
	switch err := syscall.Errno(code); err {
	case 0, windows.ERROR_MORE_DATA:
		if data == nil && entries != 0 {
			src.HitLimit(source, 0, "NetSessionEnum 未返回有效会话缓冲区")
			return nil
		}
		count := min(entries, 500)
		var rows []WinSMBSessionRow
		for _, row := range unsafe.Slice(data, count) {
			rows = append(rows, WinSMBSessionRow{windows.UTF16PtrToString(row.client), windows.UTF16PtrToString(row.user), int(row.opens)})
		}
		if err == windows.ERROR_MORE_DATA || count < entries {
			src.HitLimit(source, len(rows), fmt.Sprintf("仅读取首批 SMB 会话（系统报告 %d 条）", total))
		} else {
			src.Read(source, len(rows), "兼容 SMB 会话枚举；不包含打开文件路径")
		}
		return rows
	case syscall.Errno(2114), windows.ERROR_SERVICE_NOT_ACTIVE:
		src.NotFound(source, "Windows Server 服务未运行")
	default:
		forensics.RecordWinArtifactError(src, source, err)
	}
	return nil
}
