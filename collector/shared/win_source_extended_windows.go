//go:build windows

package shared

import (
	"encoding/json"
	"os/exec"
	"time"

	"guardian/model"
)

type WinSourceResult[T any] struct {
	Source string
	State  string
	Detail string
	Rows   []T
	Count  int
}

// Windows PowerShell sources return their rows and error category separately so
// that inaccessible and partially read sources are not mistaken for empty ones.
const WinSourcePSSupport = `
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function SourceError($err) {
    switch -Regex ($err.FullyQualifiedErrorId) {
        'NoMatchingEventsFound' { return 'read' }
        'NoMatchingLogsFound|PathNotFound|ItemNotFound|EventLogNotFound' { return 'absent' }
        'UnauthorizedAccess|AccessDenied|PermissionDenied' { return 'denied' }
        'CommandNotFound|InvalidNamespace|InvalidClass|ProviderNotFound' { return 'dep' }
    }
    switch ($err.CategoryInfo.Category.ToString()) {
        'PermissionDenied' { return 'denied' }
        'SecurityError' { return 'denied' }
        'ObjectNotFound' { return 'absent' }
    }
    for($ex=$err.Exception; $null -ne $ex; $ex=$ex.InnerException){
        if($ex -is [System.Management.Automation.ItemNotFoundException]){ return 'absent' }
        if($ex -is [System.UnauthorizedAccessException]){ return 'denied' }
        if($ex -is [System.ComponentModel.Win32Exception] -and $ex.NativeErrorCode -in @(5,1314)){ return 'denied' }
    }
    return 'incomplete'
}
function ReadSource($name,[scriptblock]$read) {
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $state = 'read'
    $detail = ''
    try { & $read | ForEach-Object { $rows.Add($_) } }
    catch {
        $state = SourceError $_
        if ($rows.Count -gt 0 -and $state -eq 'absent') { $state = 'incomplete' }
        $detail = $_.FullyQualifiedErrorId
    }
    [pscustomobject]@{Source=$name;State=$state;Detail=$detail;Rows=$rows.ToArray()}
}
`

func ReadWinExtSources[T any](scope model.SourceScope, names []string, script string, timeout time.Duration, env ...string) []WinSourceResult[T] {
	if _, err := exec.LookPath("powershell"); err != nil {
		for _, name := range names {
			scope.MissingDep(name, "PowerShell 不可用")
		}
		return nil
	}
	data := PSRunJSON(WinSourcePSSupport+script, timeout, env...)
	var results []WinSourceResult[T]
	if err := json.Unmarshal(data, &results); err != nil {
		for _, name := range names {
			scope.HitLimit(name, 0, "PowerShell 未返回可读结果（可能超时或采集失败）")
		}
		return nil
	}
	got := make(map[string]bool)
	for _, result := range results {
		got[result.Source] = true
	}
	for _, name := range names {
		if !got[name] {
			scope.HitLimit(name, 0, "PowerShell 未报告此采集源")
		}
	}
	return results
}

func RecordWinExtSource[T any](scope model.SourceScope, r WinSourceResult[T]) {
	count := max(r.Count, len(r.Rows))
	switch r.State {
	case "read":
		scope.Read(r.Source, count, r.Detail)
	case "absent":
		scope.NotFound(r.Source, r.Detail)
	case "denied":
		scope.Record(r.Source, model.SourceNoPermission, count, r.Detail)
	case "dep":
		scope.MissingDep(r.Source, r.Detail)
	default:
		scope.HitLimit(r.Source, count, r.Detail)
	}
}
