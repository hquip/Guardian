package ad

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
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

func adTestFindings(t *testing.T, snap adSnapshot) []model.PersistenceItem {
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
		want map[string][]model.RiskLevel
	}{
		{"privileged membership", adSnapshot{Groups: []adMembership{
			{Group: "Domain Admins", SID: adTestDomain + "-500", Enabled: adTestPtr(true)},
			{Group: "Enterprise Admins", SID: adTestDomain + "-500"},
			{Group: "Administrators", SID: adTestDomain + "-512"},
			{Group: "DnsAdmins", SID: adTestDomain + "-500", Enabled: adTestPtr(true)},
			{Group: "Schema Admins", SID: "S-1-5-21-7-8-9-500"},
			{Group: "Account Operators", Enabled: adTestPtr(false)},
			{Group: "Server Operators"}, {Group: "Print Operators"}, {Group: "Backup Operators"},
		}}, map[string][]model.RiskLevel{"特权组": {model.RiskHigh, model.RiskMedium, model.RiskMedium, model.RiskMedium, model.RiskMedium, model.RiskMedium}}},
		{"krbtgt at 180 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(180)}}, nil},
		{"krbtgt at 365 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(365)}}, map[string][]model.RiskLevel{"krbtgt": {model.RiskMedium}}},
		{"krbtgt over 365 days", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn, PwdLastSet: stamp(366)}}, map[string][]model.RiskLevel{"krbtgt": {model.RiskHigh}}},
		{"krbtgt never set", adSnapshot{Krbtgt: &adKrbtgtObject{DN: dn}}, map[string][]model.RiskLevel{"krbtgt": {model.RiskHigh}}},
		{"SID history and key credentials", adSnapshot{Accounts: []adAccount{
			{DN: dn, SIDHistory: true, KeyCredential: true},
			{DN: dn, User: true, SIDHistory: true},
		}}, map[string][]model.RiskLevel{"SIDHistory": {model.RiskMedium, model.RiskMedium}, "影子凭据": {model.RiskMedium}}},
		{"preauth and SPNs", adSnapshot{Accounts: []adAccount{
			{DN: dn, User: true, UAC: 0x400002, SPN: true},
			{DN: dn, User: true, SPN: true}, {DN: dn, User: true, SPN: true, AdminCount: 1},
			{DN: dn, Name: "KRBTGT", User: true, SPN: true},
			{DN: dn, SPN: true, UAC: 0x400000},
		}}, map[string][]model.RiskLevel{"Kerberos 预认证": {model.RiskHigh}, "SPN 账号": {model.RiskMedium, model.RiskHigh}}},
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
		}, map[string][]model.RiskLevel{"AdminSDHolder": {model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh}, "DCSync 权限": {model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh}}},
		{"delegation", adSnapshot{Accounts: []adAccount{
			{DN: dn, UAC: 0x80000}, {DN: dn, UAC: 0x82000}, {DN: dn, UAC: 0x4080000},
			{DN: dn, DelegateTo: true}, {DN: dn, DelegateTo: true, UAC: 0x1000000}, {DN: dn, RBCD: true},
		}}, map[string][]model.RiskLevel{"Kerberos 委派": {model.RiskHigh, model.RiskMedium, model.RiskHigh, model.RiskHigh}}},
		{"DSRM default", adSnapshot{DSRM: adTestPtr(0)}, nil},
		{"DSRM offline", adSnapshot{DSRM: adTestPtr(1)}, map[string][]model.RiskLevel{"DSRM": {model.RiskMedium}}},
		{"DSRM online", adSnapshot{DSRM: adTestPtr(2)}, map[string][]model.RiskLevel{"DSRM": {model.RiskHigh}}},
		{"trusts", adSnapshot{Trusts: []adTrust{
			{Name: "forest", Direction: 3, Type: 2, Attributes: 8},
			{Name: "same forest", Direction: 2, Type: 2, Attributes: 0x20},
			{Name: "quarantined", Direction: 1, Type: 2, Attributes: 4},
			{Name: "unfiltered", Direction: 2, Type: 2},
			{Name: "realm", Direction: 2, Type: 3},
		}}, map[string][]model.RiskLevel{"域信任": {model.RiskMedium, model.RiskMedium, model.RiskMedium, model.RiskMedium, model.RiskHigh}}},
		{"group policy", adSnapshot{Policies: []adPolicy{
			{Path: "Groups.xml", CPassword: true}, {Path: "Startup.ps1", Script: true, ModifiedUnix: adTestNow.Unix()},
			{Path: "ScheduledTasks.xml", Task: true, Tool: true},
			{Path: "old.cmd", Script: true, ModifiedUnix: adTestNow.AddDate(0, 0, -31).Unix()},
			{Path: "future.cmd", Script: true, ModifiedUnix: adTestNow.Add(time.Hour).Unix()},
		}}, map[string][]model.RiskLevel{"SYSVOL/GPO": {model.RiskHigh, model.RiskMedium, model.RiskHigh}}},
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
		}, map[string][]model.RiskLevel{"ADCS": {model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh, model.RiskHigh}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string][]model.RiskLevel
			for _, item := range adTestFindings(t, tc.snap) {
				if !strings.HasPrefix(item.Category, "域控安全/") || len(item.RiskReasons) == 0 || item.Command != "" {
					t.Errorf("invalid finding: %+v", item)
				}
				if got == nil {
					got = make(map[string][]model.RiskLevel)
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

func TestADAttributeSpecificWriteGrants(t *testing.T) {
	const attribute = "ea1dddc4-60ff-416e-8cc0-17cee534bce7"
	writer := adACE{SID: "S-1-5-11", Rights: 0x20, Allow: true, ObjectType: attribute}
	denied := adACE{SID: "S-1-1-0", Rights: 0x20, ObjectType: attribute}
	reader := adACE{SID: adTestDomain + "-513", Rights: 0x10, Allow: true, ObjectType: attribute}
	acl := []adACE{writer, denied, reader}
	snap := adSnapshot{
		DomainSID: adTestDomain,
		Holder:    acl,
		GPOs:      []adGPO{{Name: "Writable GPO", ACL: acl}},
		Templates: []adTemplate{{Name: "Writable template", ACL: acl}},
	}
	want := map[string]bool{"AdminSDHolder ACL": true, "Writable GPO": true, "Writable template": true}
	for _, item := range adTestFindings(t, snap) {
		if !want[item.Name] {
			t.Errorf("unexpected finding: %+v", item)
		}
		delete(want, item.Name)
	}
	if len(want) != 0 {
		t.Errorf("missing findings: %v", want)
	}
}

func TestADGPOFindings(t *testing.T) {
	const domain = "DC=example,DC=test"
	const base = ",CN=Policies,CN=System," + domain
	const gpo1 = "CN={11111111-1111-1111-1111-111111111111}" + base
	const gpo2 = "CN={22222222-2222-2222-2222-222222222222}" + base
	const missing = "CN={33333333-3333-3333-3333-333333333333}" + base
	const foreign = "CN={44444444-4444-4444-4444-444444444444},CN=Policies,CN=System,DC=foreign,DC=test"
	link := func(dn, flags string) string { return "[LDAP://" + dn + ";" + flags + "]" }
	writer := adACE{SID: "S-1-5-11", Rights: 0x40000, Allow: true}
	snap := adSnapshot{
		DomainDN: domain,
		Sources:  []adSource{{Key: "gpos", State: "read"}},
		GPOs: []adGPO{
			{Name: "Domain-linked", DN: gpo1, ACL: []adACE{writer, writer}},
			{Name: "DC-linked", DN: gpo2, ACL: []adACE{writer}, ChangedUnix: adTestNow.Unix()},
			{Name: "Default administrators", ACL: []adACE{{SID: adTestDomain + "-512", Rights: 0x40000, Allow: true}}},
			{Name: "Read-only and denied", ACL: []adACE{{SID: "S-1-5-11", Rights: 0x10, Allow: true}, {SID: "S-1-5-11", Rights: 0x20}}},
		},
		GPLinks: []adGPLink{
			{DN: domain, Links: link(strings.ToLower(gpo1), "2") + link(missing, "0") + link(foreign, "0")},
			{DN: "OU=Domain Controllers," + domain, Links: link(gpo2, "0")},
		},
	}
	verify := func(want map[string]model.RiskLevel) {
		t.Helper()
		got := make(map[string]model.RiskLevel)
		items := adTestFindings(t, snap)
		for _, item := range items {
			key := item.Name
			if strings.Contains(item.RiskReasons[0], "最近") {
				key += " recent"
			}
			got[key] = item.RiskLevel
		}
		if !reflect.DeepEqual(got, want) || len(items) != len(want) {
			t.Fatalf("GPO findings = %+v; want %v", items, want)
		}
	}
	verify(map[string]model.RiskLevel{"Domain-linked": model.RiskHigh, "DC-linked": model.RiskHigh, "DC-linked recent": model.RiskMedium, "悬空 GPO 链接": model.RiskMedium})
	snap.Sources[0].State = "limited"
	snap.GPLinks[1].Links = link(gpo2, "1")
	verify(map[string]model.RiskLevel{"Domain-linked": model.RiskHigh, "DC-linked": model.RiskMedium})
}

func TestADGPOSiteLinks(t *testing.T) {
	const domain = "DC=child,DC=example,DC=test"
	const site = `CN=Sales\, East,CN=Sites,CN=Configuration,DC=example,DC=test`
	const suffix = ",CN=Policies,CN=System," + domain
	const writable = "CN={11111111-1111-1111-1111-111111111111}" + suffix
	const missing = "CN={22222222-2222-2222-2222-222222222222}" + suffix
	for _, tc := range []struct {
		name, scope, flag, inventory string
		writeRisk                    model.RiskLevel
		orphan                       bool
	}{
		{"enabled", site, "0", "read", model.RiskHigh, true},
		{"disabled", site, "1", "read", model.RiskMedium, true},
		{"incomplete inventory", site, "0", "limited", model.RiskHigh, false},
		{"site descendant", "CN=NTDS Site Settings," + site, "0", "read", model.RiskMedium, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items := adTestFindings(t, adSnapshot{
				DomainDN: domain,
				Sources:  []adSource{{Key: "gpos", State: tc.inventory}},
				GPOs: []adGPO{{
					Name: "Writable site policy", DN: writable,
					ACL: []adACE{{SID: "S-1-5-11", Rights: 0x40000, Allow: true}},
				}},
				GPLinks: []adGPLink{{DN: tc.scope, Links: "[LDAP://" + writable + ";" + tc.flag + "][LDAP://" + missing + ";0]"}},
			})
			want := 1
			if tc.orphan {
				want++
			}
			if len(items) != want {
				t.Fatalf("findings = %+v; want %d", items, want)
			}
			writer := items[want-1]
			if writer.Name != "Writable site policy" || writer.RiskLevel != tc.writeRisk ||
				(strings.Contains(writer.RiskReasons[0], tc.scope) != (tc.writeRisk == model.RiskHigh)) {
				t.Errorf("unexpected writable policy finding: %+v", writer)
			}
			if tc.orphan && (items[0].Name != "悬空 GPO 链接" || items[0].Location != tc.scope ||
				!strings.Contains(items[0].RiskReasons[0], missing)) {
				t.Errorf("unexpected dangling link finding: %+v", items[0])
			}
		})
	}
}

func TestADCSWritePermissionsAndIISAuthentication(t *testing.T) {
	writer := adACE{SID: adTestDomain + "-513", Rights: 0x20, Allow: true}
	allow := adTestPtr(true)
	deny := adTestPtr(false)
	const http = "http://ca.example.test/certsrv"
	const https = "https://ca.example.test/certsrv"
	snap := adSnapshot{
		Templates: []adTemplate{
			{Name: "Writable template", ACL: []adACE{writer, writer}},
			{Name: "Description-only write", ACL: []adACE{{SID: writer.SID, ObjectType: "bf967950-0de6-11d0-a285-00aa003049e2", Rights: 0x20, Allow: true}}},
			{Name: "Only administrators", ACL: []adACE{{SID: adTestDomain + "-512", Rights: 0x40000, Allow: true}}},
		},
		Services: []adEnrollmentService{
			{Name: "Writable CA object", DNSHostName: "remote.example.test", ACL: []adACE{writer}},
			{Name: "HTTP no EPA", Endpoints: []string{http}, LocalIIS: true, WindowsAuthEnabled: allow, ExtendedProtection: "None"},
			{Name: "HTTP EPA accepted", Endpoints: []string{http}, LocalIIS: true, WindowsAuthEnabled: allow, ExtendedProtection: "Accept"},
			{Name: "HTTP EPA required", Endpoints: []string{http}, LocalIIS: true, WindowsAuthEnabled: allow, ExtendedProtection: "Require"},
			{Name: "HTTP auth disabled", Endpoints: []string{http}, LocalIIS: true, WindowsAuthEnabled: deny},
			{Name: "HTTP auth unknown", Endpoints: []string{http}, LocalIIS: true},
			{Name: "HTTPS no EPA", Endpoints: []string{https}, LocalIIS: true, WindowsAuthEnabled: allow},
			{Name: "HTTPS EPA accepted", Endpoints: []string{https}, LocalIIS: true, WindowsAuthEnabled: allow, ExtendedProtection: "Accept"},
			{Name: "HTTPS auth unknown", Endpoints: []string{https}, LocalIIS: true},
			{Name: "HTTPS EPA required", Endpoints: []string{https}, LocalIIS: true, WindowsAuthEnabled: allow, ExtendedProtection: "Require"},
		},
	}
	want := map[string]string{
		"Writable template": "ESC4", "Writable CA object": "remote.example.test",
		"HTTP no EPA": "未配置扩展保护", "HTTP auth unknown": "Windows 身份验证状态未知",
		"HTTP EPA accepted": "扩展保护未强制执行", "HTTPS no EPA": "未强制执行扩展保护", "HTTPS EPA accepted": "未强制执行扩展保护",
	}
	for _, item := range adTestFindings(t, snap) {
		reason, ok := want[item.Name]
		if !ok || !strings.Contains(item.RiskReasons[0], reason) {
			t.Errorf("unexpected finding: %+v", item)
		}
		delete(want, item.Name)
		risk := model.RiskHigh
		if item.Name == "HTTPS no EPA" || item.Name == "HTTPS EPA accepted" {
			risk = model.RiskMedium
		}
		if item.RiskLevel != risk {
			t.Errorf("%q risk = %q, want %q", item.Name, item.RiskLevel, risk)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing findings: %v", want)
	}
}

func TestADTriageSourceTracker(t *testing.T) {
	scopes := map[string]string{
		"host": adHost, "directory": adDirectory, "groups": adGroups, "krbtgt": adKrbtgt,
		"holder": adHolder, "domainACL": adDomainACL, "dsrm": adDSRM, "trusts": adTrusts,
		"sysvol": adSYSVOL, "templates": adTemplates, "services": adServices, "editFlags": adEditFlags, "web": adWeb,
		"gpos": adGPOs, "gpLinks": adGPLinks, "gpoRemote": adGPORemote, "gpoAccess": adGPOAccess,
		"remoteCA": adRemoteCA, "remoteWeb": adRemoteWeb,
	}
	snap := adSnapshot{DC: adTestPtr(true), Accounts: []adAccount{{DN: "user", SIDHistory: true}}}
	want := make(map[string]model.SourceState)
	for key, label := range scopes {
		state, sourceState := "read", model.SourceRead
		switch key {
		case "sysvol":
			state, sourceState = "limited", model.SourceHitLimit
		case "holder":
			state, sourceState = "denied", model.SourceNoPermission
		case "dsrm":
			state, sourceState = "absent", model.SourceNotFound
		case "editFlags":
			state, sourceState = "unavailable", model.SourceMissingDep
		}
		want[label] = sourceState
		snap.Sources = append(snap.Sources, adSource{Key: key, State: state, Count: 1, Detail: key})
	}
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		if items := collectADSnapshot(shared.SourceFor(model.DimPersistence, Part), adTestSnapshot(t, snap), adTestNow); len(items) != 1 {
			t.Errorf("partial read lost findings: %v", items)
		}
	})
	got := make(map[string]model.SourceState)
	for _, entry := range tracker.List() {
		if entry.Dimension != model.DimPersistence || entry.Part != Part || entry.Count != 1 || entry.Detail == "" {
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
		host  model.SourceState
	}{
		{`{"DC":false,"Accounts":[{"SIDHistory":true}]}`, 1, model.SourceNotFound},
		{`{"DC":false,"Sources":[{"Key":"host","State":"absent"}]}`, 1, model.SourceNotFound},
		{`{"Sources":[{"Key":"host","State":"denied"}]}`, 1, model.SourceNoPermission},
		{`{"DC":true,"Sources":[{"Key":"host","State":"read"}]}`, 19, model.SourceRead},
		{`{"DC":true,"Sources":[{"Key":"host","State":"unexpected"}]}`, 19, model.SourceMissingDep},
		{`{"DC":`, 1, model.SourceMissingDep},
		{`null`, 1, model.SourceMissingDep},
		{"", 1, model.SourceMissingDep},
	} {
		items, states := parseADTriage([]byte(tc.data), adTestNow)
		if len(items) != 0 || len(states) != tc.count {
			t.Fatalf("snapshot %q returned %d findings and statuses %+v", tc.data, len(items), states)
		}
		for _, status := range states {
			want := model.SourceMissingDep
			if status.Source == adHost {
				want = tc.host
			}
			if status.Status != want {
				t.Errorf("snapshot %q, source %q: got %s; want %s", tc.data, status.Source, status.Status, want)
			}
		}
	}
}

func TestADDefaultWindowsServerACLs(t *testing.T) {
	const (
		enroll     = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
		autoEnroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
		replica    = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	)
	snap := adSnapshot{
		HolderDN: "CN=AdminSDHolder,CN=System,DC=corp,DC=lab",
		DomainDN: "DC=corp,DC=lab",
		Holder: []adACE{
			{SID: adTestDomain + "-517", Allow: true, Rights: 0x30, ObjectType: "bf967a7f-0de6-11d0-a285-00aa003049e2"},
			{SID: "S-1-5-32-561", Allow: true, Rights: 0x30, ObjectType: "6db69a1c-9422-11d1-aebd-0000f80367c1"},
			{SID: "S-1-5-32-561", Allow: true, Rights: 0x30, ObjectType: "5805bc62-bdc9-4428-a5e2-856a0f4c185e"},
			{SID: "S-1-5-10", Allow: true, Rights: 0x130, ObjectType: "91e647de-d96f-4b70-9557-d63ff4f3ccd8"},
			// Broader or non-default rights for those same SIDs must still alert.
			{SID: "S-1-5-10", Allow: true, Rights: 0x40000, ObjectType: "91e647de-d96f-4b70-9557-d63ff4f3ccd8"},
			{SID: adTestDomain + "-517", Allow: true, Rights: 0x20},
		},
		DomainACL: []adACE{
			{SID: adTestDomain + "-498", Allow: true, Rights: 0x100, ObjectType: replica},
		},
		Templates: []adTemplate{
			{Name: "User", ACL: []adACE{
				{SID: adTestDomain + "-513", Allow: true, Rights: 0x130, ObjectType: enroll},
				{SID: adTestDomain + "-513", Allow: true, Rights: 0x130, ObjectType: autoEnroll},
			}},
			{Name: "Writable", ACL: []adACE{
				{SID: adTestDomain + "-513", Allow: true, Rights: 0x40130, ObjectType: enroll},
			}},
		},
	}
	items := adTestFindings(t, snap)
	if len(items) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(items), items)
	}
	got := map[string]int{}
	for _, item := range items {
		got[item.Name+":"+item.User]++
	}
	want := map[string]int{
		"AdminSDHolder ACL:S-1-5-10":                 1,
		"AdminSDHolder ACL:" + adTestDomain + "-517": 1,
		"Writable:" + adTestDomain + "-513":          1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings = %v; want %v", got, want)
	}
}
