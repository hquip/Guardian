//go:build windows

package host

import (
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func CollectRemoteAndTunnelWin() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, "远控与隧道工具")
	names := []string{"Win32_Process", "Win32_Service", "远控与隧道安装/配置目录"}
	var rows []remoteTunnelRecord
	for _, result := range shared.ReadWinExtSources[remoteTunnelRecord](scope, names, winRemoteTunnelScript, 35*time.Second) {
		shared.RecordWinExtSource(scope, result)
		rows = append(rows, result.Rows...)
	}
	return scoreRemoteTunnelRecords(rows)
}

const winRemoteTunnelScript = `
function ToolRow($kind,$name,$path,$location,$user){
    [pscustomobject]@{Kind=$kind;Name=$name;Path=$path;Location=$location;User=$user}
}
function ToolFolders($paths){
    foreach($p in $paths){
        if($p){ $p }
    }
}
$results=@(
    ReadSource 'Win32_Process' {
        Get-CimInstance -ClassName Win32_Process | ForEach-Object {
            ToolRow 'process' $_.Name $_.ExecutablePath ('Win32_Process PID='+$_.ProcessId) ''
        }
    }
    ReadSource 'Win32_Service' {
        Get-CimInstance -ClassName Win32_Service | ForEach-Object {
            ToolRow 'service' ($_.Name+' / '+$_.DisplayName) $_.PathName ('Windows Service: '+$_.Name) $_.StartName
        }
    }
    $dirs=ReadSource '远控与隧道安装/配置目录' {
        $paths=@{}
        foreach($p in (ToolFolders @($env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData))){
            $paths[$p]=''
        }
        $profileList='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $issue=$null
        try {
            foreach($key in Get-ChildItem -LiteralPath $profileList){
                $p=[string]$key.GetValue('ProfileImagePath')
                if(-not $p){ continue }
                foreach($suffix in @('.','AppData\Local','AppData\Local\Programs','AppData\Roaming','.config')){
                    $paths[(Join-Path $p $suffix)]=$key.PSChildName
                }
            }
        } catch { $issue=$_ }
        foreach($p in $paths.Keys){ ToolRow 'directory' '' $p $p $paths[$p] }
        if($issue){ throw $issue }
    }
    $dirs
    foreach($dir in $dirs.Rows){
        ReadSource $dir.Path {
            $n=0
            Get-ChildItem -LiteralPath $dir.Path -Force | ForEach-Object {
                $n++
                if($n -gt 1000){ throw 'Directory entry limit (1000)' }
                ToolRow 'install' $_.Name $_.FullName $dir.Path $dir.User
            }
            if($dir.Path -eq $env:ProgramFiles -or $dir.Path -eq ${env:ProgramFiles(x86)} -or $dir.Path -eq $env:ProgramData){
                $oray=Join-Path $dir.Path 'Oray'
                try {
                    Get-ChildItem -LiteralPath $oray -Force | ForEach-Object {
                        ToolRow 'install' $_.Name $_.FullName $oray ''
                    }
                } catch { if((SourceError $_) -ne 'absent'){ throw } }
            }
        }
    }
)
$json=ConvertTo-Json -InputObject $results -Depth 5 -Compress
`
