package collector

import (
	"strings"
	"testing"
)

func TestADEffectiveRights(t *testing.T) {
	const user, group, edit, dacl = "S-1-5-21-1-2-3-1100", "S-1-5-21-1-2-3-1200", 0x20, 0x40000
	const attr = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
	const propertySet = "77b5b886-944a-11d1-aebd-0000f80367c1"
	token := map[string]bool{user: true, group: true}
	cases := []struct {
		name  string
		acl   []adACE
		owner string
		want  uint32
	}{
		{"group allow", []adACE{{SID: group, Rights: edit, Allow: true}}, "", edit},
		{"deny before allow", []adACE{{SID: user, Rights: edit}, {SID: group, Rights: edit, Allow: true}}, "", 0},
		{"allow before deny", []adACE{{SID: group, Rights: edit, Allow: true}, {SID: user, Rights: edit}}, "", edit},
		{"object deny is scoped", []adACE{{SID: user, Rights: edit, ObjectType: attr}, {SID: group, Rights: edit, Allow: true}}, "", edit},
		{"property set deny covers attribute allow", []adACE{{SID: user, Rights: edit, ObjectType: propertySet}, {SID: group, Rights: edit, ObjectType: attr, PropertySet: propertySet, Allow: true}}, "", 0},
		{"attribute deny leaves property set allow", []adACE{{SID: user, Rights: edit, ObjectType: attr}, {SID: group, Rights: edit, ObjectType: propertySet, Allow: true}}, "", edit},
		{"full deny covers object allow", []adACE{{SID: user, Rights: edit}, {SID: group, Rights: edit, ObjectType: attr, Allow: true}}, "", 0},
		{"generic write", []adACE{{SID: user, Rights: adGenericWrite, Allow: true}}, "", edit},
		{"owner", nil, group, dacl},
		{"owner rights limits owner", []adACE{{SID: adOwnerRights, Rights: 0x20000, Allow: true}}, user, 0},
		{"other principal", []adACE{{SID: "S-1-5-21-1-2-3-9", Rights: edit, Allow: true}}, "", 0},
	}
	for _, c := range cases {
		if got := adDirectoryRights.effective(c.acl, c.owner, token); got != c.want {
			t.Errorf("%s: got %#x want %#x", c.name, got, c.want)
		}
	}
}

func TestADEffectiveFolderScopes(t *testing.T) {
	const user, write = "S-1-5-21-1-2-3-1100", 0x2
	token := map[string]bool{user: true}
	deny := func(flags uint8) adACE { return adACE{SID: user, Rights: write, Flags: flags} }
	allow := func(flags uint8) adACE { return adACE{SID: user, Rights: write, Allow: true, Flags: flags} }
	inherit := uint8(adObjectInherit | adContainerInherit)
	for name, c := range map[string]struct {
		acl  []adACE
		want uint32
	}{
		"folder-only deny leaves files":    {[]adACE{deny(0), allow(adObjectInherit | adInheritOnly)}, write},
		"folder-only deny leaves children": {[]adACE{deny(0), allow(inherit)}, write},
		"inherited deny covers everything": {[]adACE{deny(inherit), allow(inherit)}, 0},
		"folder-only deny covers folder":   {[]adACE{deny(0), allow(0)}, 0},
		"file-only allow":                  {[]adACE{allow(adObjectInherit | adInheritOnly)}, write},
	} {
		if got := adFileRights.effectiveFolder(c.acl, "", token); got != c.want {
			t.Errorf("%s: got %#x want %#x", name, got, c.want)
		}
	}
}

func TestADEffectiveWritersMemberDenies(t *testing.T) {
	const group, alice, bob, other = adTestDomain + "-1200", adTestDomain + "-1400", adTestDomain + "-1401", adTestDomain + "-1500"
	gpo := adGPO{ACL: []adACE{{SID: alice, Rights: 0x20}, {SID: other, Rights: 0x20}, {SID: group, Rights: 0x20, Allow: true}}}
	principals := map[string]adPrincipal{group: {SID: group, Resolved: true, Members: []adMember{
		{Name: "alice", SID: alice, Resolved: true},
		{Name: "bob", SID: bob, Token: []string{other}, Resolved: true},
	}}}
	describe := func() string {
		grants := adEffectiveWriters(gpo, principals, adTestDomain, adTestDomain)
		if len(grants) != 1 {
			t.Fatalf("%+v", grants)
		}
		return grants[0].describe(principals)
	}
	if text := describe(); strings.Contains(text, "组内成员：") || !strings.Contains(text, "授予组的权限") || !strings.Contains(text, "挡住的成员：alice、bob") {
		t.Errorf("all denied: %s", text)
	}
	principals[group].Members[1].Token = nil
	if text := describe(); !strings.Contains(text, "有效权限") || !strings.Contains(text, "组内成员：bob") || !strings.Contains(text, "挡住的成员：alice") {
		t.Errorf("one denied: %s", text)
	}
}

func TestADGPOEffectiveAndCrossDomain(t *testing.T) {
	const child = "S-1-5-21-9-9-9"
	const helpdesk, denied, foreign = adTestDomain + "-1200", adTestDomain + "-1201", child + "-1300"
	const remote = "CN={BBBBBBBB-0000-0000-0000-000000000000},CN=Policies,CN=System,DC=child,DC=corp,DC=test"
	snap := adSnapshot{DomainSID: adTestDomain, ForestSID: adTestDomain}
	snap.DomainDN = "DC=corp,DC=test"
	const local = "CN={AAAAAAAA-0000-0000-0000-000000000000},CN=Policies,CN=System,DC=corp,DC=test"
	snap.GPOs = []adGPO{
		{Name: "Local", DN: local,
			ACL:       []adACE{{SID: denied, Rights: 0x20}, {SID: denied, Rights: 0x20, Allow: true}},
			SYSVOLACL: []adACE{{SID: helpdesk, Rights: 0x1301BF, Allow: true}}},
		{Name: "Child", DN: remote, DomainSID: child, ForeignPath: true, SYSVOL: `\\evil\share`,
			ACL: []adACE{{SID: child + "-512", Rights: 0xF01FF, Allow: true}, {SID: foreign, Rights: 0x20, Allow: true}}},
	}
	snap.GPLinks = []adGPLink{{DN: snap.DomainDN, Links: "[LDAP://" + remote + ";2]"}}
	snap.Principals = []adPrincipal{{SID: helpdesk, Resolved: true, Members: []adMember{{Name: "alice", SID: adTestDomain + "-1400", Resolved: true}}}}
	snap.MissingGPOs = []string{"CN={C},CN=Policies,CN=System,DC=gone,DC=test"}
	var all []string
	for _, item := range adGPOFindings(snap, true, adTestNow) {
		all = append(all, item.Name+"|"+item.User+"|"+string(item.RiskLevel)+"|"+strings.Join(item.RiskReasons, ";"))
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{
		"Local|" + helpdesk + "|", "有效权限：SYSVOL 文件可写", "组内成员：alice",
		"Child|" + foreign + "|high|", "生效链接范围：DC=corp,DC=test", "主体组成员关系未解析",
		"所属域 SYSVOL 之外", "跨域链接目标在所属域中不存在",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, unwanted := range []string{denied, child + "-512"} {
		if strings.Contains(text, unwanted) {
			t.Errorf("unexpected %q in\n%s", unwanted, text)
		}
	}
}
