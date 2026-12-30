//go:build windows

package persistence

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	winPersistServices   = `HKLM\SYSTEM\CurrentControlSet\Services (ServiceDll)`
	winPersistTaskCache  = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree + System32\Tasks`
	winPersistSAMRecords = `HKLM\SAM\SAM\Domains\Account\Users (RID/F)`
	winPersistSAMNames   = `HKLM\SAM\SAM\Domains\Account\Users\Names`
	winPersistLocalUsers = "Get-LocalUser"
	winPersistHKU        = "HKU (已加载用户 SID)"
	winPersistProfiles   = "用户配置文件启动目录"
	winHiveMountBase     = "GuardianTmp_"
	winHiveLoaderFile    = "loader.pid"
)

func CollectPersistExtendedWin() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, "Windows 扩展持久化")
	names := []string{winPersistServices, winPersistTaskCache, winPersistSAMRecords, winPersistSAMNames, winPersistLocalUsers, winPersistHKU, winPersistProfiles,
		`Cert:\LocalMachine\Root`, `Cert:\CurrentUser\Root`, shared.WinAuthRootSource,
		`HKLM\SOFTWARE\Microsoft\Command Processor`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Command Processor`,
		`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions`, `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes`,
		`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions`, `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`}
	scratch, err := os.MkdirTemp("", "guardian-user-hives-")
	mountPrefix := fmt.Sprintf("%s%d_%s_", winHiveMountBase, os.Getpid(), rand.Text())
	cleanupUserHiveMounts(scope, "")
	if err == nil {
		defer os.RemoveAll(scratch)
		defer func() {
			if err := waitUserHiveLoader(scratch); err != nil {
				scope.HitLimit("HKU 临时挂载", 0, err.Error())
			}
			cleanupUserHiveMounts(scope, mountPrefix)
		}()
	}
	body := fmt.Sprintf("$services='%s'\n$tasks='%s'\n$samRecords='%s'\n$samNames='%s'\n$localUsers='%s'\n$hku='%s'\n$profiles='%s'\n$hiveScratch='%s'\n$mountPrefix='%s'\n$loaderFile='%s'\n",
		winPersistServices, winPersistTaskCache, winPersistSAMRecords, winPersistSAMNames, winPersistLocalUsers, winPersistHKU, winPersistProfiles,
		strings.ReplaceAll(scratch, "'", "''"), mountPrefix, winHiveLoaderFile) + winPersistScript
	var rows, local []winPersistRecord
	localRead, authRootRead := false, false
	for _, result := range shared.ReadWinExtSources[winPersistRecord](scope, names, body, 80*time.Second) {
		shared.RecordWinExtSource(scope, result)
		if result.Source == shared.WinAuthRootSource {
			authRootRead = result.State == "read" || result.State == "absent"
		}
		if result.Source == winPersistLocalUsers {
			local, localRead = result.Rows, result.State == "read"
			continue
		}
		rows = append(rows, result.Rows...)
	}
	samNames := make(map[string]bool)
	for _, row := range rows {
		if row.Kind == "sam-name" {
			samNames[shared.WinEvidencePath(row.Name)] = true
		}
		if (row.Kind == "root" || row.Kind == "authroot") && shared.NormalizeWinRootThumbprint(row.ThumbprintSHA256, 64) == "" {
			scope.NoPermission(row.Location+" / "+row.Name, "未能从根证书内容读取 SHA-256 指纹")
		}
	}
	for _, row := range local {
		if !samNames[shared.WinEvidencePath(row.Name)] {
			rows = append(rows, row)
		}
	}
	return scoreWinPersistRecords(rows, local, localRead, shared.LoadWinOrgRoots(os.Getenv(shared.WinOrgRootEnv), scope, winLocalRootBaseline), authRootRead)
}

func winLocalRootBaseline(path string) bool {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' {
		return false
	}
	drive, err := windows.UTF16PtrFromString(volume + `\`)
	if err != nil {
		return false
	}
	switch windows.GetDriveType(drive) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM, windows.DRIVE_RAMDISK:
		return true
	default:
		return false
	}
}

var (
	winHiveMountName       = regexp.MustCompile(`(?i)^GuardianTmp_([1-9][0-9]*)_[A-Z2-7]{26,}_([1-9][0-9]*)_[0-9a-f]{32}$`)
	winLegacyHiveMountName = regexp.MustCompile(`(?i)^GuardianTmp_[0-9a-f]{32}$`)
)

func winHiveProcessSnapshot() (map[uint32]windows.ProcessEntry32, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	processes := make(map[uint32]windows.ProcessEntry32)
	var p windows.ProcessEntry32
	p.Size = uint32(unsafe.Sizeof(p))
	if err := windows.Process32First(snap, &p); err != nil {
		return nil, err
	}
	for {
		processes[p.ProcessID] = p
		if err := windows.Process32Next(snap, &p); err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return processes, nil
			}
			return nil, err
		}
	}
}

// A native reg.exe may outlive a timed-out PowerShell parent.
func waitUserHiveLoader(scratch string) error {
	data, err := os.ReadFile(filepath.Join(scratch, winHiveLoaderFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	parent, err := strconv.ParseUint(string(data), 10, 32)
	if err != nil {
		return err
	}
	processes, err := winHiveProcessSnapshot()
	if err != nil {
		return err
	}
	for _, p := range processes {
		if p.ParentProcessID != uint32(parent) || !strings.EqualFold(windows.UTF16ToString(p.ExeFile[:]), "reg.exe") {
			continue
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, p.ProcessID)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // 已退出
		}
		if err != nil {
			return err
		}
		event, err := windows.WaitForSingleObject(h, 5000)
		windows.CloseHandle(h)
		if err != nil {
			return err
		}
		if event != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("等待临时注册表挂载命令退出失败（状态 %d）", event)
		}
	}
	return nil
}

func cleanupUserHiveMounts(scope model.SourceScope, prefix string) {
	names, err := registry.USERS.ReadSubKeyNames(-1)
	if err != nil {
		scope.HitLimit("HKU 临时挂载", 0, err.Error())
		return
	}
	prefix = strings.ToUpper(prefix)
	var mounts []string
	for _, name := range names {
		if prefix != "" {
			if strings.HasPrefix(strings.ToUpper(name), prefix) && winHiveMountName.MatchString(name) {
				mounts = append(mounts, name)
			}
		} else if winHiveMountName.MatchString(name) || winLegacyHiveMountName.MatchString(name) {
			mounts = append(mounts, name)
		}
	}
	if len(mounts) == 0 {
		return
	}
	if prefix == "" {
		processes, err := winHiveProcessSnapshot()
		if err != nil {
			scope.HitLimit("HKU 临时挂载", 0, err.Error())
			return
		}
		mounts = staleUserHiveMounts(mounts, processes)
	}
	if len(mounts) == 0 {
		return
	}
	sysdir, err := windows.GetSystemDirectory()
	if err != nil {
		scope.HitLimit("HKU 临时挂载", 0, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, name := range mounts {
		key := `HKU\` + name
		cmd := exec.CommandContext(ctx, filepath.Join(sysdir, "reg.exe"), "unload", key)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		if err := cmd.Run(); err != nil {
			k, openErr := registry.OpenKey(registry.USERS, name, registry.ENUMERATE_SUB_KEYS)
			if openErr == nil {
				k.Close()
			}
			if !errors.Is(openErr, registry.ErrNotExist) {
				scope.HitLimit(key, 0, "无法卸载临时用户注册表："+err.Error())
			}
		}
	}
}

func staleUserHiveMounts(mounts []string, processes map[uint32]windows.ProcessEntry32) []string {
	legacyBusy := false
	regParents := make(map[uint32]bool)
	for _, p := range processes {
		exe := windows.UTF16ToString(p.ExeFile[:])
		switch strings.ToLower(exe) {
		case "reg.exe":
			regParents[p.ParentProcessID] = true
			legacyBusy = true
		case "powershell.exe":
			legacyBusy = true
		}
	}
	var stale []string
	for _, name := range mounts {
		if match := winHiveMountName.FindStringSubmatch(name); match != nil {
			owner, ownerErr := strconv.ParseUint(match[1], 10, 32)
			loader, loaderErr := strconv.ParseUint(match[2], 10, 32)
			_, ownerActive := processes[uint32(owner)]
			_, loaderActive := processes[uint32(loader)]
			if ownerErr == nil && loaderErr == nil && !ownerActive && !loaderActive && !regParents[uint32(loader)] {
				stale = append(stale, name)
			}
		} else if !legacyBusy && winLegacyHiveMountName.MatchString(name) {
			stale = append(stale, name)
		}
	}
	return stale
}

const winPersistUserHiveRoots = `
function ReadUserHiveRoots($root,$sid){
    if($sid -eq $currentSID -and $currentUserRoots.State -eq 'read'){ return }
    $key='Software\Microsoft\SystemCertificates\Root\Certificates'
    $loc='HKU\'+$sid+'\'+$key
    ReadSource $loc {
        $k=OpenUserKey $root $key
        try {
            foreach($thumb in $k.GetSubKeyNames()){
                RegistryRootRow (OpenUserKey $k $thumb) $thumb $loc $sid 'root'
            }
        } finally { $k.Dispose() }
    }
}
`

const winPersistScript = winPersistUserHiveRoots + `
$sy=$env:SystemRoot
$sam='HKLM:\SAM\SAM\Domains\Account\Users'
$currentSID=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function RegRow($kind,$name,$value,$loc,$user){
    [pscustomobject]@{Kind=$kind;Name=$name;Value=[string]$value;Location=$loc;User=$user;SystemRoot=$sy}
}
function Values($key,$kind,$user,$only){
    $k=Get-Item -LiteralPath $key
    try { RegistryValues $k $kind $user $only $k.Name } finally { $k.Dispose() }
}
function RegistryValues($k,$kind,$user,$only,$location){
    foreach($n in $k.GetValueNames()){
        if($only -and $n -ne $only){ continue }
        $v=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        RegRow $kind $n ($v -join '; ') $location $user
    }
}
function RootRow($cert,$loc,$user,$kind,$registryThumb){
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $sha256=[BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','') } finally { $sha.Dispose() }
    [pscustomobject]@{Kind=$kind;Name=$cert.Subject;Location=$loc;User=$user;Subject=$cert.Subject;Issuer=$cert.Issuer;
        Thumbprint=$cert.Thumbprint;ThumbprintSHA256=$sha256;RegistryThumbprint=$registryThumb;Expired=($cert.NotAfter -lt (Get-Date))}
}
function DecodeRoot($blob){
    for($i=0; $i+12 -le $blob.Length; ){
        $prop=[BitConverter]::ToUInt32($blob,$i)
        $size=[BitConverter]::ToUInt32($blob,$i+8)
        $i+=12
        if($size -gt ($blob.Length-$i)){ break }
        if($prop -eq 32 -and $size -gt 0){
            $der=New-Object byte[] $size
            [Array]::Copy($blob,$i,$der,0,$size)
            return New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(,$der)
        }
        $i+=$size
    }
}
function RegistryRootRow($key,$thumb,$loc,$user,$kind){
    try { $blob=$key.GetValue('Blob') } finally { $key.Dispose() }
    $cert=$null
    if($blob -is [byte[]]){ try { $cert=DecodeRoot $blob } catch {} }
    if($cert -and $cert.Handle -ne [IntPtr]::Zero){
        try { RootRow $cert $loc $user $kind $thumb } finally { $cert.Reset() }
    } else {
        [pscustomobject]@{Kind=$kind;Name=$thumb;Location=$loc;User=$user;RegistryThumbprint=$thumb}
    }
}
function FolderRead($dir,$kind,$owner){
    foreach($f in Get-ChildItem -LiteralPath $dir -Force -File){
        if($f.Name -ne 'desktop.ini'){ RegRow $kind $f.Name $f.FullName $dir $owner }
    }
}
function OpenUserKey($root,$key){
    $k=$root.OpenSubKey($key)
    if($null -eq $k){ throw [System.Management.Automation.ItemNotFoundException]::new($key) }
    return $k
}
function ReadUserHive($root,$sid,$profilePath){
    foreach($entry in @(
        @{Key='Software\Microsoft\Windows\CurrentVersion\Run';Kind='run';CollectedInHKCU=$true}
        @{Key='Software\Microsoft\Windows\CurrentVersion\RunOnce';Kind='run';CollectedInHKCU=$true}
        @{Key='Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run';Kind='run'}
        @{Key='Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce';Kind='run'}
        @{Key='Software\Microsoft\Windows NT\CurrentVersion\Winlogon';Kind='shell';Name='Shell'}
        @{Key='Software\Microsoft\Windows NT\CurrentVersion\Winlogon';Kind='userinit';Name='Userinit'}
        @{Key='Control Panel\Desktop';Kind='screensaver';Name='SCRNSAVE.EXE'}
        @{Key='Environment';Kind='logon-script';Name='UserInitMprLogonScript'}
        @{Key='Software\Microsoft\Command Processor';Kind='autorun';Name='AutoRun'}
        @{Key='Software\Wow6432Node\Microsoft\Command Processor';Kind='autorun';Name='AutoRun'}
    )){
        if($sid -eq $currentSID -and $entry.CollectedInHKCU){ continue }
        $label='HKU\'+$sid+'\'+$entry.Key
        if($entry.Name){ $label+=' ['+$entry.Name+']' }
        ReadSource $label {
            $k=OpenUserKey $root $entry.Key
            try { RegistryValues $k $entry.Kind $sid $entry.Name $label } finally { $k.Dispose() }
        }
    }
    ReadUserHiveRoots $root $sid
    $key='Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $loc='HKU\'+$sid+'\'+$key
    $redirect=ReadSource ($loc+' [Startup]') {
        $k=OpenUserKey $root $key
        try {
            $value=[string]$k.GetValue('Startup',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally { $k.Dispose() }
        if([string]::IsNullOrWhiteSpace($value)){ return }
        if($profilePath){ $value=$value -ireplace '%USERPROFILE%', ($profilePath.Replace('$','$$')) }
        $path=$value.Trim()
        if($path -match '^[\\/]{2}'){
            RegRow 'userstartup' 'User Shell Folders\Startup' $path $loc $sid
            return
        }
        if(-not [IO.Path]::IsPathRooted($path)){ throw 'Startup redirect is not an absolute path' }
        RegRow 'startup-setting' 'Startup' ([IO.Path]::GetFullPath($path)) $loc $sid
    }
    $redirect
    foreach($setting in $redirect.Rows){
        if($setting.Kind -ne 'startup-setting'){ continue }
        $path=$setting.Value
        if($profilePath){
            $default=[IO.Path]::Combine($profilePath,$startupSuffix)
            if($path.TrimEnd('\','/') -eq [IO.Path]::GetFullPath($default).TrimEnd('\','/')){ continue }
        }
        ReadSource $path { FolderRead $path 'startup' $sid }
    }
}
function OpenOfflineHive($file){
    if(-not ('GuardianOfflineHive' -as [type])){
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class GuardianOfflineHive {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegLoadAppKeyW")]
    public static extern int Open(string path, out SafeRegistryHandle key, int access, int options, int reserved);
}
'@
    }
    $handle=$null
    $code=[GuardianOfflineHive]::Open($file,[ref]$handle,0x20019,1,0)
    if($code -ne 0){ throw [ComponentModel.Win32Exception]::new($code) }
    try { return [Microsoft.Win32.RegistryKey]::FromHandle($handle) }
    catch { $handle.Dispose(); throw }
}
function MountUserHive($action,$key,$file){
    $reg=Get-Command -Name ([IO.Path]::Combine([Environment]::SystemDirectory,'reg.exe')) -CommandType Application
    $ErrorActionPreference='Continue'
    if($action -eq 'load'){ & $reg.Source $action $key $file 2>$null | Out-Null }
    else { & $reg.Source $action $key 2>$null | Out-Null }
    if($LASTEXITCODE -ne 0){ throw "reg $action failed for $key (exit $LASTEXITCODE)" }
}
function ReadOfflineUserHive($file,$sid,$profilePath){
    try { $root=OpenOfflineHive $file }
    catch {
        $mount=$mountPrefix+$PID+'_'+[Guid]::NewGuid().ToString('N')
        $loaderPath=[IO.Path]::Combine($hiveScratch,$loaderFile)
        [IO.File]::WriteAllText($loaderPath,[string]$PID)
        MountUserHive 'load' ('HKU\'+$mount) $file
        try {
            $root=OpenUserKey ([Microsoft.Win32.Registry]::Users) $mount
            try { ReadUserHive $root $sid $profilePath } finally { $root.Dispose() }
        } finally {
            [GC]::Collect()
            MountUserHive 'unload' ('HKU\'+$mount)
            [IO.File]::Delete($loaderPath)
        }
        return
    }
    try { ReadUserHive $root $sid $profilePath } finally { $root.Dispose() }
}
$startupSuffix='AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
$results=@(
    ReadSource $services {
        $base='HKLM:\SYSTEM\CurrentControlSet\Services'
        $issue=$null
        foreach($svc in Get-ChildItem -LiteralPath $base){
            try {
                $k=Get-Item -LiteralPath ($base+'\'+$svc.PSChildName+'\Parameters')
                $dll=$k.GetValue('ServiceDll',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if($dll){ RegRow 'servicedll' $svc.PSChildName $dll $k.Name '' }
            } catch { if((SourceError $_) -ne 'absent'){ $issue=$_ } }
        }
        if($issue){ throw $issue }
    }
    ReadSource $tasks {
        $tree='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
        $root=Join-Path $sy 'System32\Tasks'
        $base=Get-Item -LiteralPath $tree
        $issue=$null
        Get-ChildItem -LiteralPath $tree -Recurse | ForEach-Object {
            $k=$_
            if($k.GetValueNames() -contains 'Id'){
                $rel=$k.Name.Substring($base.Name.Length+1)
                $missing=$false
                try { $missing=(Get-Item -Force -LiteralPath (Join-Path $root $rel)).PSIsContainer }
                catch { if((SourceError $_) -eq 'absent'){ $missing=$true } else { $issue=$_ } }
                [pscustomobject]@{Kind='taskcache';Name=$rel;Value=[string]$k.GetValue('Id');Location=$k.Name;
                    MissingSD=($k.GetValueNames() -notcontains 'SD');MissingXML=$missing}
            }
        }
        if($issue){ throw $issue }
    }
    ReadSource $samRecords {
        $seen=@{}
        $sha=[System.Security.Cryptography.SHA256]::Create()
        try {
            foreach($acct in Get-ChildItem -LiteralPath $sam){
                $rid=$acct.PSChildName
                if($rid -notmatch '^[a-f0-9]{8}$'){ continue }
                $f=$acct.GetValue('F')
                if($f -isnot [byte[]] -or $f.Length -lt 52){
                    [pscustomobject]@{Kind='sam-record';Name=$rid;RegistryRID=$rid.ToUpperInvariant();Location=$acct.Name}
                    continue
                }
                $embedded=[BitConverter]::ToUInt32($f,48).ToString('X8')
                $digest=[Convert]::ToBase64String($sha.ComputeHash($f))
                $dupe=$seen.ContainsKey($digest)
                $seen[$digest]=$true
                [pscustomobject]@{Kind='sam-record';Name=$rid;RegistryRID=$rid.ToUpperInvariant();EmbeddedRID=$embedded;Cloned=$dupe;Location=$acct.Name}
            }
        } finally { $sha.Dispose() }
    }
    ReadSource $samNames {
        foreach($acct in Get-ChildItem -LiteralPath ($sam+'\Names')) {
            RegRow 'sam-name' $acct.PSChildName '' $acct.Name ''
        }
    }
    ReadSource $localUsers {
        Get-LocalUser | ForEach-Object { RegRow 'local-user' $_.Name '' 'Get-LocalUser' '' }
    }
    $authPath='HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates'
    ReadSource $authPath {
        foreach($k in Get-ChildItem -LiteralPath ('Registry::HKEY_LOCAL_MACHINE'+$authPath.Substring(4))){
            RegistryRootRow $k $k.PSChildName $authPath '' 'authroot'
        }
    }
    $machineRoots=ReadSource 'Cert:\LocalMachine\Root' {
        foreach($cert in Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root'){
            RootRow $cert 'Cert:\LocalMachine\Root' '' 'root' ''
        }
    }
    $machineRoots
    $machineThumbprints=@{}
    foreach($row in $machineRoots.Rows){ $machineThumbprints[$row.ThumbprintSHA256]=$true }
    $currentUserRoots=ReadSource 'Cert:\CurrentUser\Root' {
        foreach($cert in Get-ChildItem -LiteralPath 'Cert:\CurrentUser\Root'){
            $row=RootRow $cert 'Cert:\CurrentUser\Root' '' 'root' ''
            if(!$machineThumbprints.ContainsKey($row.ThumbprintSHA256)){ $row }
        }
    }
    $currentUserRoots
    foreach($k in @('SOFTWARE\Microsoft\Command Processor','SOFTWARE\Wow6432Node\Microsoft\Command Processor')){
        ReadSource ('HKLM\'+$k) { Values ('HKLM:\'+$k) 'autorun' '' 'AutoRun' }
    }
    foreach($base in @('SOFTWARE\Microsoft\Windows Defender','SOFTWARE\Policies\Microsoft\Windows Defender')){
        foreach($part in @('Extensions','Processes')){
            $k=$base+'\Exclusions\'+$part
            if($part -eq 'Extensions'){ $kind='defender-extension' } else { $kind='defender-process' }
            ReadSource ('HKLM\'+$k) { Values ('HKLM:\'+$k) $kind '' '' }
        }
    }
    $loaded=ReadSource $hku {
        Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-\d+(?:-\d+)+$' } | ForEach-Object {
            RegRow 'hive' $_.PSChildName $_.PSPath $_.Name $_.PSChildName
        }
    }
    $loaded
    $dirs=ReadSource $profiles {
        $paths=@{}
        $profileList='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        foreach($k in Get-ChildItem -LiteralPath $profileList){
            $p=[string]$k.GetValue('ProfileImagePath')
            if($p){ $paths[$p]=$k.PSChildName }
        }
        $parent=[string](Get-Item -LiteralPath $profileList).GetValue('ProfilesDirectory')
        if(-not $parent){ $parent=Join-Path $env:SystemDrive 'Users' }
        $issue=$null
        try {
            foreach($dir in Get-ChildItem -LiteralPath $parent -Directory -Force){
                if(($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and -not $paths.ContainsKey($dir.FullName)){
                    $paths[$dir.FullName]=$dir.Name
                }
            }
        } catch { if((SourceError $_) -ne 'absent'){ $issue=$_ } }
        foreach($p in $paths.Keys){ RegRow 'profile' $paths[$p] $p $p $paths[$p] }
        if($issue){ throw $issue }
    }
    $dirs
    $profilePaths=@{}
    $loadedSIDs=@{}
    foreach($owner in $dirs.Rows){
        $profilePaths[$owner.User]=$owner.Value
        $dir=[IO.Path]::Combine($owner.Value,$startupSuffix)
        if($owner.User -ne $currentSID -and $dir -notmatch '^[\\/]{2}'){
            ReadSource $dir { FolderRead $dir 'startup' $owner.User }
        }
    }
    foreach($owner in $loaded.Rows){
        $sid=$owner.Name
        $loadedSIDs[$sid]=$true
        $hive=ReadSource ('HKU\'+$sid) {
            $root=OpenUserKey ([Microsoft.Win32.Registry]::Users) $sid
            try { ReadUserHive $root $sid $profilePaths[$sid] } finally { $root.Dispose() }
        }
        if($hive.State -ne 'read'){
            [pscustomobject]@{Source=$hive.Source;State=$hive.State;Detail=$hive.Detail;Rows=@()}
        }
        $hive.Rows
    }
    $offline=@($dirs.Rows | Where-Object { $_.User -match '^S-1-(?:5-21|12-1)-(\d+-){3}\d+$' -and -not $loadedSIDs.ContainsKey($_.User) })
    if($offline.Count -eq 0 -and $dirs.State -eq 'read' -and $loaded.State -eq 'read'){
        [pscustomobject]@{Source='未加载用户注册表';State='absent';Detail='没有未加载的用户配置文件';Rows=@()}
    }
    foreach($owner in $offline){
        $sid=$owner.User
        $file=[IO.Path]::Combine($owner.Value,'NTUSER.DAT')
        $hive=ReadSource ("$sid NTUSER.DAT") {
            if($file -match '^[\\/]{2}' -or -not [IO.Path]::IsPathRooted($file)){
                throw 'Remote or relative user hive not opened'
            }
            $item=Get-Item -LiteralPath $file -Force
            if($item.PSIsContainer){ throw 'NTUSER.DAT is not a file' }
            if(-not $hiveScratch){ throw 'Cannot create private hive working directory' }
            $scratch=[IO.Path]::Combine($hiveScratch,('guardian-hive-'+[Guid]::NewGuid()))
            [void][IO.Directory]::CreateDirectory($scratch)
            try {
                $copy=[IO.Path]::Combine($scratch,'NTUSER.DAT')
                [IO.File]::Copy($file,$copy)
                foreach($suffix in @('.LOG1','.LOG2')){
                    try { [IO.File]::Copy(($file+$suffix),($copy+$suffix)) }
                    catch [IO.FileNotFoundException] {}
                }
                ReadOfflineUserHive $copy $sid $owner.Value
            } finally { [IO.Directory]::Delete($scratch,$true) }
        }
        $count=0
        foreach($source in $hive.Rows){ $count+=$source.Rows.Count; $source }
        [pscustomobject]@{Source=$hive.Source;State=$hive.State;Detail=$hive.Detail;Rows=@();Count=$count}
    }
)
$json=ConvertTo-Json -InputObject $results -Depth 6 -Compress
`
