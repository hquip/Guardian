package collector

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

var adTestNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const adTestDomain = "S-1-5-21-111-222-333"

func adTestPtr[T any](v T) *T { return &v }

func adTestSnapshot(t *testing.T, snap adSnapshot) []byte {
	t.Helper()
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func adTestFindings(t *testing.T, snap adSnapshot) []PersistenceItem {
	t.Helper()
	snap.DC = adTestPtr(true)
	snap.DomainSID, snap.ForestSID = adTestDomain, adTestDomain
	items, _ := parseADTriage(adTestSnapshot(t, snap), adTestNow)
	return items
}

func TestADTriageFindings(t *testing.T) {
	const dn = "CN=example,DC=example,DC=test"
	const replica = "1131F6AA-9C07-11D1-F79F-00C04FC2DCD2"
	const enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	stamp := func(days int) int64 { return (adTestNow.AddDate(0, 0, -days).Unix() + 11_644_473_600) * 10_000_000 }
	ace := func(rights uint32, objectType string) adACE {
		return adACE{SID: adTestDomain + "-513", Allow: true, Rights: rights, ObjectType: objectType}
	}
	for _, tc := range []struct {
		name string
		snap adSnapshot
		want map[string][]RiskLevel
	}{
		{"privileged membership", adSnapshot{Groups: []adMembership{
			{Group: "Domain Admins", SID: adTestDomain + "-500", Enabled: adTestPtr(true)},
			{Group: "Enterprise Admins", SID: adTestDomain + "-500"},
			{Group: "Administrators", SID: adTestDomain + "-512"},
			{Group: "DnsAdmins", SID: adTestDomain + "-500", Enabled: adTestPtr(true)},
			{Group: "Schema Admins", SID: "S-1-5-21-7-8-9-500"},
			{Group: "Account Operators", Enabled: adTestPtr(false)},
			{Group: "Server Operators"}, {Group: "Print Operators"}, {Group: "Backup Operators"},
		}}, map[string][]RiskLevel{"特权组": {RiskHigh, RiskMedium, RiskMedium, RiskMedium, RiskMedium, RiskMedium}}},
		{"krbtgt at 180 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(180)}}, nil},
		{"krbtgt at 365 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(365)}}, map[string][]RiskLevel{"krbtgt": {RiskMedium}}},
		{"krbtgt over 365 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(366)}}, map[string][]RiskLevel{"krbtgt": {RiskHigh}}},
		{"krbtgt never set", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn}}, map[string][]RiskLevel{"krbtgt": {RiskHigh}}},
		{"SID history and key credentials", adSnapshot{Accounts: []adAccount{
			{DN: dn, SIDHistory: true, KeyCredential: true},
			{DN: dn, User: true, SIDHistory: true},
		}}, map[string][]RiskLevel{"SIDHistory": {RiskMedium, RiskMedium}, "影子凭据": {RiskMedium}}},
		{"preauth and SPNs", adSnapshot{Accounts: []adAccount{
			{DN: dn, User: true, UAC: 0x400002, SPN: true},
			{DN: dn, User: true, SPN: true}, {DN: dn, User: true, SPN: true, AdminCount: 1},
			{DN: dn, Name: "KRBTGT", User: true, SPN: true},
			{DN: dn, SPN: true, UAC: 0x400000},
		}}, map[string][]RiskLevel{"Kerberos 预认证": {RiskHigh}, "SPN 账号": {RiskMedium, RiskHigh}}},
		{"privileged ACLs", adSnapshot{
			HolderDN: dn, DomainDN: dn,
			Holder: []adACE{
				ace(0x10000000, ""), ace(0x40000000, ""), ace(0x40000, ""), ace(0x80000, ""), ace(0x20, ""),
				ace(0x10, ""), {SID: adTestDomain + "-512", Allow: true, Rights: 0x80000}, {SID: "denied", Rights: 0x20},
			},
			DomainACL: []adACE{
				ace(0x100, replica), ace(0x100, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
				ace(0x100, "89e95b76-444d-4c62-991a-0facbeda640c"), ace(0x100, ""), ace(0x10000000, ""),
				ace(0x100, enroll), ace(0x10, replica), {SID: "S-1-5-9", Allow: true, Rights: 0x100},
				{SID: adTestDomain + "-516", Allow: true, Rights: 0x100, ObjectType: replica},
			},
		}, map[string][]RiskLevel{"AdminSDHolder": {RiskHigh, RiskHigh, RiskHigh, RiskHigh, RiskHigh}, "DCSync 权限": {RiskHigh, RiskHigh, RiskHigh, RiskHigh, RiskHigh}}},
		{"delegation", adSnapshot{Accounts: []adAccount{
			{DN: dn, UAC: 0x80000}, {DN: dn, UAC: 0x82000}, {DN: dn, UAC: 0x4080000},
			{DN: dn, DelegateTo: true}, {DN: dn, DelegateTo: true, UAC: 0x1000000}, {DN: dn, RBCD: true},
		}}, map[string][]RiskLevel{"Kerberos 委派": {RiskHigh, RiskMedium, RiskHigh, RiskHigh}}},
		{"DSRM default", adSnapshot{DSRM: adTestPtr(0)}, nil},
		{"DSRM offline", adSnapshot{DSRM: adTestPtr(1)}, map[string][]RiskLevel{"DSRM": {RiskMedium}}},
		{"DSRM online", adSnapshot{DSRM: adTestPtr(2)}, map[string][]RiskLevel{"DSRM": {RiskHigh}}},
		{"trusts", adSnapshot{Trusts: []adTrust{
			{Name: "forest", Direction: 3, Type: 2, Attributes: 8},
			{Name: "same forest", Direction: 2, Type: 2, Attributes: 0x20},
			{Name: "quarantined", Direction: 1, Type: 2, Attributes: 4},
			{Name: "unfiltered", Direction: 2, Type: 2},
			{Name: "realm", Direction: 2, Type: 3},
		}}, map[string][]RiskLevel{"域信任": {RiskMedium, RiskMedium, RiskMedium, RiskMedium, RiskHigh}}},
		{"group policy", adSnapshot{Policies: []adPolicy{
			{Path: "Groups.xml", CPassword: true}, {Path: "Startup.ps1", Script: true, ModifiedUnix: adTestNow.Unix()},
			{Path: "ScheduledTasks.xml", Task: true, Tool: true},
			{Path: "old.cmd", Script: true, ModifiedUnix: adTestNow.AddDate(0, 0, -31).Unix()},
			{Path: "future.cmd", Script: true, ModifiedUnix: adTestNow.Add(time.Hour).Unix()},
		}}, map[string][]RiskLevel{"SYSVOL/GPO": {RiskHigh, RiskMedium, RiskHigh}}},
		{"ADCS", adSnapshot{
			Templates: []adTemplate{
				{Name: "unrestricted", DN: dn, NameFlags: 1, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "client auth", DN: dn, NameFlags: 1, EKU: []string{"1.3.6.1.5.5.7.3.2"}, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "any purpose", DN: dn, NameFlags: 1, EKU: []string{"2.5.29.37.0"}, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "server auth", DN: dn, NameFlags: 1, EKU: []string{"1.3.6.1.5.5.7.3.1"}, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "directory subject", DN: dn, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "requires approval", DN: dn, NameFlags: 1, EnrollmentFlags: 2, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "requires signature", DN: dn, NameFlags: 1, Signatures: 1, ACL: []adACE{ace(0x100, enroll)}},
				{Name: "not granted", DN: dn, NameFlags: 1, ACL: []adACE{ace(0x100, replica)}},
				{Name: "explicitly denied", DN: dn, NameFlags: 1, ACL: []adACE{
					{SID: "S-1-1-0", Rights: 0x100, ObjectType: enroll}, ace(0x100, enroll),
				}},
				{Name: "authenticated users denied", DN: dn, NameFlags: 1, ACL: []adACE{
					{SID: "S-1-5-11", Rights: 0x100, ObjectType: enroll},
					{SID: "S-1-1-0", Rights: 0x100, ObjectType: enroll, Allow: true},
				}},
			},
			CAs: []adCA{{Name: "SAN enabled", EditFlags: 0x40000}, {Name: "SAN disabled", EditFlags: 1}},
			Services: []adEnrollmentService{{Name: "CA", DN: dn, Endpoints: []string{
				"https://safe.invalid/certsrv", "http://example.invalid/certsrv", "http:/missing-host",
			}}},
		}, map[string][]RiskLevel{"ADCS": {RiskHigh, RiskHigh, RiskHigh, RiskHigh, RiskHigh}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string][]RiskLevel
			for _, item := range adTestFindings(t, tc.snap) {
				if !strings.HasPrefix(item.Category, "域控安全/") || len(item.RiskReasons) == 0 || item.Command != "" {
					t.Errorf("invalid finding: %+v", item)
				}
				if got == nil {
					got = make(map[string][]RiskLevel)
				}
				check := strings.TrimPrefix(item.Category, "域控安全/")
				got[check] = append(got[check], item.RiskLevel)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("findings = %v; want %v", got, tc.want)
			}
		})
	}
}

func TestADTriageSourceTracker(t *testing.T) {
	scopes := map[string]string{
		"host": adHost, "directory": adDirectory, "groups": adGroups, "krbtgt": adKrbtgt,
		"holder": adHolder, "domainACL": adDomainACL, "dsrm": adDSRM, "trusts": adTrusts,
		"sysvol": adSYSVOL, "templates": adTemplates, "services": adServices, "editFlags": adEditFlags, "web": adWeb,
	}
	snap := adSnapshot{DC: adTestPtr(true), Accounts: []adAccount{{DN: "user", SIDHistory: true}}}
	want := make(map[string]SourceState)
	for key, label := range scopes {
		state, sourceState := "read", SourceRead
		switch key {
		case "sysvol":
			state, sourceState = "limited", SourceHitLimit
		case "holder":
			state, sourceState = "denied", SourceNoPermission
		case "dsrm":
			state, sourceState = "absent", SourceNotFound
		case "editFlags":
			state, sourceState = "unavailable", SourceMissingDep
		}
		want[label] = sourceState
		snap.Sources = append(snap.Sources, adSource{Key: key, State: state, Count: 1, Detail: key})
	}
	tracker := NewSourceTracker()
	WithSourceTracker(tracker, func() {
		if items := collectADSnapshot(SourceFor(DimPersistence, partADTriage), adTestSnapshot(t, snap), adTestNow); len(items) != 1 {
			t.Errorf("partial read lost findings: %v", items)
		}
	})
	got := make(map[string]SourceState)
	for _, entry := range tracker.List() {
		if entry.Dimension != DimPersistence || entry.Part != partADTriage || entry.Count != 1 || entry.Detail == "" {
			t.Errorf("invalid source entry: %+v", entry)
		}
		got[entry.Source] = entry.Status
	}
	if !reflect.DeepEqual(got, want) || len(tracker.List()) != len(want) {
		t.Errorf("source states = %v; want %v", got, want)
	}
}

func TestADTriageEmptyAndInvalidSnapshots(t *testing.T) {
	for _, tc := range []struct {
		data  string
		count int
		host  SourceState
	}{
		{`{"DC":false,"Accounts":[{"SIDHistory":true}]}`, 1, SourceNotFound},
		{`{"DC":false,"Sources":[{"Key":"host","State":"absent"}]}`, 1, SourceNotFound},
		{`{"Sources":[{"Key":"host","State":"denied"}]}`, 1, SourceNoPermission},
		{`{"DC":true,"Sources":[{"Key":"host","State":"read"}]}`, 13, SourceRead},
		{`{"DC":true,"Sources":[{"Key":"host","State":"unexpected"}]}`, 13, SourceMissingDep},
		{`{"DC":`, 1, SourceMissingDep},
		{`null`, 1, SourceMissingDep},
		{"", 1, SourceMissingDep},
	} {
		items, states := parseADTriage([]byte(tc.data), adTestNow)
		if len(items) != 0 || len(states) != tc.count {
			t.Fatalf("snapshot %q returned %d findings and statuses %+v", tc.data, len(items), states)
		}
		for _, status := range states {
			want := SourceMissingDep
			if status.Source == adHost {
				want = tc.host
			}
			if status.Status != want {
				t.Errorf("snapshot %q, source %q: got %s; want %s", tc.data, status.Source, status.Status, want)
			}
		}
	}
}
