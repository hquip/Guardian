package persistence

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
)

func TestWinExtendedRegistrySourceStates(t *testing.T) {
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		scope := shared.SourceFor(model.DimPersistence, "registry fixture")
		rows := shared.ReadWinExtSources[string](scope, []string{"existing", "missing", "denied", "other"}, `
$results=@(
    ReadSource 'existing' { 'value' }
    ReadSource 'missing' { throw [System.Management.Automation.ItemNotFoundException]::new('fixture subkey') }
    ReadSource 'denied' { throw [System.UnauthorizedAccessException]::new('fixture denied') }
    ReadSource 'other' { throw [System.Management.Automation.SessionStateException]::new('fixture other') }
)
$json=ConvertTo-Json -InputObject $results -Depth 4 -Compress
`, 15*time.Second)
		for _, row := range rows {
			shared.RecordWinExtSource(scope, row)
		}
	})
	want := map[string]model.SourceState{"existing": model.SourceRead, "missing": model.SourceNotFound, "denied": model.SourceNoPermission, "other": model.SourceHitLimit}
	got := tracker.List()
	if len(got) != len(want) {
		t.Fatalf("unexpected sources: %+v", got)
	}
	for _, source := range got {
		if source.Status != want[source.Source] {
			t.Errorf("unexpected source status: %+v", source)
		}
	}
}

func TestWinExtendedCurrentUserRootFallback(t *testing.T) {
	tracker := model.NewSourceTracker()
	scope := tracker.Scope(model.DimPersistence, "root fixture")
	rows := shared.ReadWinExtSources[winPersistRecord](scope, nil, winPersistUserHiveRoots+`
function OpenUserKey($root,$key){
    throw [System.Management.Automation.ItemNotFoundException]::new($key)
}
$currentSID='S-1-5-21-1-2-3-1001'
$otherSID='S-1-5-21-1-2-3-1002'
$currentUserRoots=[pscustomobject]@{State='read';Rows=@()}
$results=@(
    ReadUserHiveRoots $null $currentSID
    ReadUserHiveRoots $null $otherSID
    foreach($state in @('denied','incomplete','absent')){
        $currentUserRoots.State=$state
        ReadUserHiveRoots $null $currentSID
    }
)
$json=ConvertTo-Json -InputObject $results -Depth 4 -Compress
`, 15*time.Second)
	const rootKey = `\Software\Microsoft\SystemCertificates\Root\Certificates`
	want := []string{`HKU\S-1-5-21-1-2-3-1002`, `HKU\S-1-5-21-1-2-3-1001`, `HKU\S-1-5-21-1-2-3-1001`, `HKU\S-1-5-21-1-2-3-1001`}
	if len(rows) != len(want) {
		t.Fatalf("expected only the other user's read and current-user fallbacks, got %+v", rows)
	}
	for i, row := range rows {
		if row.Source != want[i]+rootKey || row.State != "absent" {
			t.Errorf("fallback %d: got %+v, want absent %s", i, row, want[i]+rootKey)
		}
	}
}

func TestMatchBYOVDDriver(t *testing.T) {
	for path, want := range map[string]string{
		`C:\Windows\System32\drivers\EhStorTcgDrv.sys`: "",
		`C:\gdrv.sys\other.sys`:                        "",
		`C:\Windows\System32\drivers\GDRV.SYS`:         "gdrv.sys",
		`"C:\My Drivers\RTCore64.sys"`:                 "rtcore64",
		"gdrv.sys.bak":                                 "",
		"":                                             "",
	} {
		if got := shared.MatchBYOVDDriver(path); got != want {
			t.Errorf("%q: got %q, want %q", path, got, want)
		}
	}
}

func TestIsUnknownLSAPackage(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, " \t ": false, `""`: false, ` "  " `: false,
		" Kerberos.DLL ": false, `"WDigest.dll"`: false, "custom.dll": true,
	} {
		if got := isUnknownLSAPackage(value); got != want {
			t.Errorf("%q: got %t, want %t", value, got, want)
		}
	}
}

func TestScoreWinWMIPersistenceSCM(t *testing.T) {
	for _, tc := range []struct {
		row  winWMIPersistRow
		want model.RiskLevel
	}{
		{winWMIPersistRow{Kind: "__EventFilter", Name: "SCM Event Log Filter", Detail: "select * from MSFT_SCMEventLogEvent"}, model.RiskLow},
		{winWMIPersistRow{Kind: "__FilterToConsumerBinding", Name: `__EventFilter.Name="SCM Event Log Filter" -> NTEventLogEventConsumer.Name="SCM Event Log Consumer"`}, model.RiskLow},
		{winWMIPersistRow{Kind: "__FilterToConsumerBinding", Name: `__EventFilter.Name="SCM Event Log Filter" -> CommandLineEventConsumer.Name="SCM Event Log Consumer"`}, model.RiskHigh},
		{winWMIPersistRow{Kind: "__EventFilter", Name: "SCM Event Log Filter", Detail: "select * from __InstanceCreationEvent"}, model.RiskMedium},
		{winWMIPersistRow{Kind: "__EventFilter", Name: "BVTFilter"}, model.RiskMedium},
	} {
		got := scoreWinWMIPersistence([]winWMIPersistRow{tc.row})
		if len(got) != 1 || got[0].RiskLevel != tc.want {
			t.Errorf("%+v: unexpected persistence scores %+v", tc, got)
		}
	}
	if got := scoreWinWMIPersistence(nil); len(got) != 0 {
		t.Errorf("empty source produced findings: %+v", got)
	}
}

func TestDecodeTaskXML(t *testing.T) {
	const command = "C:\\工具\\任务.exe"
	const arguments = "--name 測試🚀 &amp; more"
	const body = `<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>` +
		command + `</Command><Arguments>` + arguments + `</Arguments></Exec></Actions></Task>`
	tests := []struct {
		name string
		data []byte
	}{
		{"UTF-8", []byte(`<?xml version="1.0" encoding="UTF-8"?>` + body)},
		{"UTF-8 with BOM", []byte("\xef\xbb\xbf" + body)},
		{"UTF-16LE with BOM", taskXMLUTF16(binary.LittleEndian, true, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE with BOM", taskXMLUTF16(binary.BigEndian, true, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16LE without BOM", taskXMLUTF16(binary.LittleEndian, false, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE without BOM", taskXMLUTF16(binary.BigEndian, false, `<?xml version="1.0" encoding="UTF-16"?>`+body)},
		{"UTF-16BE without declaration", taskXMLUTF16(binary.BigEndian, false, "\n"+body)},
		{"explicit UTF-16LE", taskXMLUTF16(binary.LittleEndian, false, `<?xml version="1.0" encoding="UTF-16LE"?>`+body)},
		{"explicit UTF-16BE", taskXMLUTF16(binary.BigEndian, false, `<?xml version="1.0" encoding="UTF-16BE"?>`+body)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var task taskXML
			if err := decodeTaskXML(tt.data, &task); err != nil {
				t.Fatal(err)
			}
			exec := task.Actions.Exec
			if len(exec) != 1 || exec[0].Command != command || exec[0].Arguments != "--name 測試🚀 & more" {
				t.Fatalf("unexpected actions: %+v", exec)
			}
		})
	}
}

func TestDecodeTaskXMLInvalid(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated UTF-16", []byte{0xff, 0xfe, '<'}},
		{"malformed XML", taskXMLUTF16(binary.LittleEndian, true, "<Task>")},
		{"unsupported declaration", taskXMLUTF16(binary.BigEndian, true, `<?xml version="1.0" encoding="ISO-8859-1"?><Task/>`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := decodeTaskXML(tt.data, &taskXML{}); err == nil {
				t.Fatal("invalid task XML was accepted")
			}
		})
	}
}

func taskXMLUTF16(order binary.AppendByteOrder, bom bool, text string) []byte {
	var data []byte
	if bom {
		data = order.AppendUint16(data, 0xfeff)
	}
	for _, unit := range utf16.Encode([]rune(text)) {
		data = order.AppendUint16(data, unit)
	}
	return data
}
