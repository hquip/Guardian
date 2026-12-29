//go:build windows

package collector

import (
	"fmt"
	"time"
)

const (
	winPersistServices   = `HKLM\SYSTEM\CurrentControlSet\Services (ServiceDll)`
	winPersistTaskCache  = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree + System32\Tasks`
	winPersistSAMRecords = `HKLM\SAM\SAM\Domains\Account\Users (RID/F)`
	winPersistSAMNames   = `HKLM\SAM\SAM\Domains\Account\Users\Names`
	winPersistLocalUsers = "Get-LocalUser"
	winPersistHKU        = "HKU (已加载用户 SID)"
	winPersistProfiles   = "用户配置文件启动目录"
)

func CollectPersistExtendedWin() []PersistenceItem {
	scope := SourceFor(DimPersistence, "Windows 扩展持久化")
	names := []string{winPersistServices, winPersistTaskCache, winPersistSAMRecords, winPersistSAMNames, winPersistLocalUsers, winPersistHKU, winPersistProfiles,
		`Cert:\LocalMachine\Root`, `Cert:\CurrentUser\Root`, `HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates`,
		`HKLM\SOFTWARE\Microsoft\Command Processor`, `HKLM\SOFTWARE\Wow6432Node\Microsoft\Command Processor`,
		`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions`, `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes`,
		`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions`, `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes`}
	body := fmt.Sprintf("$services='%s'\n$tasks='%s'\n$samRecords='%s'\n$samNames='%s'\n$localUsers='%s'\n$hku='%s'\n$profiles='%s'\n",
		winPersistServices, winPersistTaskCache, winPersistSAMRecords, winPersistSAMNames, winPersistLocalUsers, winPersistHKU, winPersistProfiles) + winPersistScript
	var rows, local []winPersistRecord
	localRead := false
	for _, result := range readWinExtSources[winPersistRecord](scope, names, body, 80*time.Second) {
		recordWinExtSource(scope, result)
		if result.Source == winPersistLocalUsers {
			local, localRead = result.Rows, result.State == "read"
			continue
		}
		rows = append(rows, result.Rows...)
	}
	samNames := make(map[string]bool)
	for _, row := range rows {
		if row.Kind == "sam-name" {
			samNames[winEvidencePath(row.Name)] = true
		}
	}
	for _, row := range local {
		if !samNames[winEvidencePath(row.Name)] {
			rows = append(rows, row)
		}
	}
	return scoreWinPersistRecords(rows, local, localRead)
}

const winPersistScript = `
$sy=$env:SystemRoot
$sam='HKLM:\SAM\SAM\Domains\Account\Users'
$currentSID=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function RegRow($kind,$name,$value,$loc,$user){
    [pscustomobject]@{Kind=$kind;Name=$name;Value=[string]$value;Location=$loc;User=$user;SystemRoot=$sy}
}
function Values($key,$kind,$user,$only){
    $k=Get-Item -LiteralPath $key
    foreach($n in $k.GetValueNames()){
        if($only -and $n -ne $only){ continue }
        $v=$k.GetValue($n,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        RegRow $kind $n ($v -join '; ') $k.Name $user
    }
}
function RootRow($cert,$loc,$user,$public){
    [pscustomobject]@{Kind='root';Name=$cert.Subject;Location=$loc;User=$user;Subject=$cert.Subject;Issuer=$cert.Issuer;
        Thumbprint=$cert.Thumbprint;PublicRoot=$public;KnownRoot=$known.ContainsKey($cert.Thumbprint);Expired=($cert.NotAfter -lt (Get-Date))}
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
function FolderRead($dir,$kind,$owner){
    foreach($f in Get-ChildItem -LiteralPath $dir -Force -File){
        if($f.Name -ne 'desktop.ini'){ RegRow $kind $f.Name $f.FullName $dir $owner }
    }
}
$known=@{}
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
    $auth=ReadSource $authPath {
        foreach($k in Get-ChildItem -LiteralPath ('Registry::HKEY_LOCAL_MACHINE'+$authPath.Substring(4))){
            $k.PSChildName
        }
    }
    foreach($thumb in $auth.Rows){ $known[$thumb]=$true }
    [pscustomobject]@{Source=$auth.Source;State=$auth.State;Detail=$auth.Detail;Rows=@(foreach($thumb in $auth.Rows){ RegRow 'authroot' $thumb '' $authPath '' })}
    $machineRoots=ReadSource 'Cert:\LocalMachine\Root' {
        foreach($cert in Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Root'){
            RootRow $cert 'Cert:\LocalMachine\Root' '' $true
        }
    }
    $machineRoots
    $machineThumbprints=@{}
    foreach($row in $machineRoots.Rows){ $machineThumbprints[$row.Thumbprint]=$true }
    ReadSource 'Cert:\CurrentUser\Root' {
        foreach($cert in Get-ChildItem -LiteralPath 'Cert:\CurrentUser\Root'){
            if($machineThumbprints.ContainsKey($cert.Thumbprint)){ continue }
            RootRow $cert 'Cert:\CurrentUser\Root' '' $false
        }
    }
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
    $hives=@{}
    foreach($owner in $loaded.Rows){
        $sid=$owner.Name
        $base=$owner.Value
        $hives[$sid]=$base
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
            ReadSource $label { Values ($base+'\'+$entry.Key) $entry.Kind $sid $entry.Name }
        }
        $key='Software\Microsoft\SystemCertificates\Root\Certificates'
        $loc='HKU\'+$sid+'\'+$key
        ReadSource $loc {
            foreach($r in Get-ChildItem -LiteralPath ($base+'\'+$key)){
                $blob=$r.GetValue('Blob')
                $cert=$null
                if($blob -is [byte[]]){ try { $cert=DecodeRoot $blob } catch {} }
                if($cert -and $cert.Handle -ne [IntPtr]::Zero){
                    try { RootRow $cert $loc $sid $false } finally { $cert.Reset() }
                } else {
                    [pscustomobject]@{Kind='root';Name=$r.PSChildName;Location=$loc;User=$sid;Thumbprint=$r.PSChildName;KnownRoot=$known.ContainsKey($r.PSChildName)}
                }
            }
        }
    }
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
    foreach($owner in $dirs.Rows){
        $dir=Join-Path $owner.Value 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        if($owner.User -ne $currentSID){ ReadSource $dir { FolderRead $dir 'startup' $owner.User } }
        if(-not $hives.ContainsKey($owner.User)){ continue }
        $key='Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
        $redirect=ReadSource ('HKU\'+$owner.User+'\'+$key+' [Startup]') {
            $k=Get-Item -LiteralPath ($hives[$owner.User]+'\'+$key)
            $value=[string]$k.GetValue('Startup',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if(-not [string]::IsNullOrWhiteSpace($value)){
                $path=($value -ireplace '%USERPROFILE%', ($owner.Value.Replace('$','$$'))).Trim()
                if($path -match '^[\\/]{2}'){
                    RegRow 'userstartup' 'User Shell Folders\Startup' $path $k.Name $owner.User
                    return
                }
                if(-not [IO.Path]::IsPathRooted($path)){ throw 'Startup redirect is not an absolute path' }
                RegRow 'startup-setting' 'Startup' ([IO.Path]::GetFullPath($path)) $k.Name $owner.User
            }
        }
        $redirect
        foreach($setting in $redirect.Rows){
            if($setting.Kind -ne 'startup-setting'){ continue }
            $path=$setting.Value
            if($path.TrimEnd('\','/') -eq [IO.Path]::GetFullPath($dir).TrimEnd('\','/')){ continue }
            ReadSource $path { FolderRead $path 'startup' $owner.User }
        }
    }
)
$json=ConvertTo-Json -InputObject $results -Depth 6 -Compress
`
