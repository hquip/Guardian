package collector

import (
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const (
	adHost      = "Active Directory 域控"
	adDirectory = "LDAP 目录对象"
	adGroups    = "LDAP 特权组"
	adKrbtgt    = "LDAP krbtgt"
	adHolder    = "LDAP AdminSDHolder ACL"
	adDomainACL = "LDAP 域根 ACL"
	adTrusts    = "LDAP 域信任"
	adDSRM      = "DSRM 注册表"
	adSYSVOL    = "SYSVOL/GPO"
	adTemplates = "ADCS 证书模板"
	adServices  = "ADCS 注册服务"
	adEditFlags = "ADCS EditFlags 注册表"
	adWeb       = "ADCS 本机 Web 注册"
)

type adSnapshot struct {
	DC        *bool
	Sources   []adSource
	DomainSID string
	ForestSID string
	Accounts  []adAccount
	Groups    []adMembership
	Krbtgt    *adKrbtgtObject
	Holder    []adACE
	DomainACL []adACE
	HolderDN  string
	DomainDN  string
	DSRM      *int
	Trusts    []adTrust
	Policies  []adPolicy
	Templates []adTemplate
	Services  []adEnrollmentService
	CAs       []adCA
}

type adSource struct {
	Key, State, Detail string
	Count              int
}

type adAccount struct {
	Name, DN                             string
	User, SIDHistory                     bool
	SPN, KeyCredential, DelegateTo, RBCD bool
	UAC                                  uint32
	AdminCount                           int
}

type adMembership struct {
	Group, GroupDN, Member, SID string
	Enabled                     *bool
}

type adKrbtgtObject struct {
	DN         string
	PwdLastSet int64
}

type adACE struct {
	SID, ObjectType string
	Rights          uint32
	Allow           bool
}

type adTrust struct {
	Name, DN                    string
	Direction, Type, Attributes uint32
}

type adPolicy struct {
	Path                          string
	CPassword, Script, Task, Tool bool
	ModifiedUnix                  int64
}

type adTemplate struct {
	Name, DN                               string
	NameFlags, EnrollmentFlags, Signatures uint32
	EKU                                    []string
	ACL                                    []adACE
}

type adEnrollmentService struct {
	Name, DN  string
	Endpoints []string
}

type adCA struct {
	Name, Path string
	EditFlags  uint32
}

func parseADTriage(data []byte, now time.Time) ([]PersistenceItem, []SourceStatus) {
	var snap adSnapshot
	var statuses []SourceStatus
	record := func(source string, state SourceState, count int, detail string) {
		statuses = append(statuses, SourceStatus{
			Dimension: DimPersistence, Part: partADTriage, Source: source, Status: state, Count: count, Detail: detail,
		})
	}
	if json.Unmarshal(data, &snap) != nil {
		record(adHost, SourceMissingDep, 0, "PowerShell 未返回可解析的域控采集结果（组件不可用、执行失败或超时）")
		return nil, statuses
	}
	expected := map[string]string{"host": adHost}
	if snap.DC != nil && *snap.DC {
		expected = map[string]string{
			"host": adHost, "directory": adDirectory, "groups": adGroups, "krbtgt": adKrbtgt,
			"holder": adHolder, "domainACL": adDomainACL, "dsrm": adDSRM, "trusts": adTrusts,
			"sysvol": adSYSVOL, "templates": adTemplates, "services": adServices, "editFlags": adEditFlags, "web": adWeb,
		}
	}
	states := map[string]SourceState{
		"read": SourceRead, "absent": SourceNotFound, "denied": SourceNoPermission,
		"limited": SourceHitLimit, "unavailable": SourceMissingDep,
	}
	for _, source := range snap.Sources {
		if name, ok := expected[source.Key]; ok {
			if state, ok := states[source.State]; ok {
				if source.Key == "host" && snap.DC != nil && !*snap.DC && state == SourceNotFound {
					source.Detail = "本机非域控制器，跳过域控专项排查"
				}
				record(name, state, source.Count, source.Detail)
				delete(expected, source.Key)
			}
		}
	}
	for key, name := range expected {
		if key == "host" && snap.DC != nil && !*snap.DC {
			record(name, SourceNotFound, 0, "本机非域控制器，跳过域控专项排查")
		} else {
			record(name, SourceMissingDep, 0, "未返回此来源的采集状态")
		}
	}
	if snap.DC == nil || !*snap.DC {
		return nil, statuses
	}

	var items []PersistenceItem
	add := func(check, name, location, principal string, score int, reason string) {
		items = append(items, bump(newPersistItem("域控安全/"+check, name, "", location, principal), score, reason))
	}
	for _, group := range snap.Groups {
		if adDefaultMember(group, snap.DomainSID, snap.ForestSID) {
			continue
		}
		score, reason := 35, "特权组的非默认成员；核对授权及嵌套组"
		if group.Enabled != nil && *group.Enabled {
			score, reason = 65, "特权组的非默认成员，且账号已启用"
		}
		add("特权组", group.Group, group.GroupDN, group.Member, score, reason)
	}
	if k := snap.Krbtgt; k != nil {
		// pwdLastSet is the number of 100 ns intervals since 1601-01-01.
		switch {
		case k.PwdLastSet == 0:
			add("krbtgt", "krbtgt", k.DN, "", 65, "krbtgt 密码时间未设置")
		case k.PwdLastSet > 0:
			changed := time.Unix(k.PwdLastSet/10_000_000-11_644_473_600, (k.PwdLastSet%10_000_000)*100)
			age := now.Sub(changed)
			if age > 365*24*time.Hour {
				add("krbtgt", "krbtgt", k.DN, "", 65, "krbtgt 密码超过 365 天未轮换")
			} else if age > 180*24*time.Hour {
				add("krbtgt", "krbtgt", k.DN, "", 35, "krbtgt 密码超过 180 天未轮换")
			}
		}
	}
	for _, a := range snap.Accounts {
		if a.SIDHistory {
			add("SIDHistory", a.Name, a.DN, "", 35, "目录对象存在 SIDHistory；核对迁移记录")
		}
		if a.User && a.UAC&0x400000 != 0 {
			add("Kerberos 预认证", a.Name, a.DN, "", 65, "用户账号不要求 Kerberos 预认证")
		}
		if a.User && a.UAC&0x2 == 0 && a.SPN &&
			(snap.Krbtgt == nil || !strings.EqualFold(a.DN, snap.Krbtgt.DN)) && !strings.EqualFold(a.Name, "krbtgt") {
			score := 35
			if a.AdminCount == 1 {
				score = 65
			}
			add("SPN 账号", a.Name, a.DN, "", score, "已启用的用户账号注册了 SPN；核对服务账号与权限")
		}
		if a.KeyCredential {
			add("影子凭据", a.Name, a.DN, "", 35, "存在 msDS-KeyCredentialLink；核对登记记录和合法的密钥信任配置")
		}
		if a.UAC&0x80000 != 0 && a.UAC&(0x2000|0x4000000) == 0 {
			add("Kerberos 委派", a.Name, a.DN, "", 65, "非域控制器账号启用了非约束委派")
		}
		if a.DelegateTo {
			score := 35
			if a.UAC&0x1000000 != 0 {
				score = 65
			}
			add("Kerberos 委派", a.Name, a.DN, "", score, "账号启用了约束委派")
		}
		if a.RBCD {
			add("Kerberos 委派", a.Name, a.DN, "", 65, "目录对象配置了基于资源的约束委派")
		}
	}
	for _, ace := range snap.Holder {
		if ace.Allow && ace.Rights&(0x40000000|0x10000000|0x40000|0x80000|0x20) != 0 &&
			!adDefaultACL(ace.SID, snap.DomainSID, snap.ForestSID, false) {
			add("AdminSDHolder", "AdminSDHolder ACL", snap.HolderDN, ace.SID, 65, "非默认主体的 ACE 授予目录对象写入或权限修改权")
		}
	}
	for _, ace := range snap.DomainACL {
		if ace.Allow && adReplicationRight(ace) && !adDefaultACL(ace.SID, snap.DomainSID, snap.ForestSID, true) {
			add("DCSync 权限", "域根 ACL", snap.DomainDN, ace.SID, 65, "非默认主体的 ACE 授予目录复制相关权限")
		}
	}
	if snap.DSRM != nil && (*snap.DSRM == 1 || *snap.DSRM == 2) {
		score, reason := 35, "DSRM 管理员允许在目录服务停止时登录"
		if *snap.DSRM == 2 {
			score, reason = 65, "DSRM 管理员允许在目录服务运行时登录"
		}
		add("DSRM", "DsrmAdminLogonBehavior", `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "", score, reason)
	}
	for _, trust := range snap.Trusts {
		if trust.Direction == 3 {
			add("域信任", trust.Name, trust.DN, "", 35, "双向域信任；核对信任边界")
		}
		switch {
		case trust.Attributes&0x8 != 0:
			add("域信任", trust.Name, trust.DN, "", 35, "林信任；核对信任边界")
		case trust.Attributes&0x20 == 0 && (trust.Type == 1 || trust.Type == 2):
			add("域信任", trust.Name, trust.DN, "", 35, "外部域信任；核对信任边界")
			if trust.Attributes&0x4 == 0 {
				add("域信任", trust.Name, trust.DN, "", 65, "外部信任未设置 SID 筛选隔离标志")
			}
		}
	}
	for _, p := range snap.Policies {
		if p.CPassword {
			add("SYSVOL/GPO", "GPP cpassword", p.Path, "", 65, "组策略首选项含 cpassword 属性")
		}
		age := now.Sub(time.Unix(p.ModifiedUnix, 0))
		recent := p.ModifiedUnix > 0 && age >= 0 && age <= 30*24*time.Hour
		if (p.Script || p.Task) && (p.Tool || recent) {
			name := "组策略脚本"
			if p.Task {
				name = "组策略计划任务"
			}
			score, reason := 35, "组策略执行文件在最近 30 天内修改；核对授权变更"
			if p.Tool {
				score, reason = 65, "组策略执行文件含命令解释器或编码命令特征；核对授权变更"
			}
			add("SYSVOL/GPO", name, p.Path, "", score, reason)
		}
	}
	for _, template := range snap.Templates {
		if template.NameFlags&1 != 0 && template.EnrollmentFlags&2 == 0 && template.Signatures == 0 &&
			adClientAuth(template.EKU) && adLowPrivilegeEnroll(template.ACL, snap.DomainSID, snap.ForestSID) {
			add("ADCS", template.Name, template.DN, "", 65, "ESC1 配置特征：允许低权限主体注册客户端认证证书并自定义主题，无审批或授权签名")
		}
	}
	for _, ca := range snap.CAs {
		if ca.EditFlags&0x40000 != 0 {
			add("ADCS", ca.Name, ca.Path, "", 65, "ESC6 配置特征：CA 允许请求通过属性指定 SAN")
		}
	}
	for _, service := range snap.Services {
		for _, endpoint := range service.Endpoints {
			u, err := url.Parse(endpoint)
			if err == nil && strings.EqualFold(u.Scheme, "http") && u.Hostname() != "" {
				add("ADCS", service.Name, service.DN, "", 65, "ESC8 配置特征：目录公布 HTTP 注册端点（"+u.Host+"）；需核对认证及扩展保护")
			}
		}
	}
	return items, statuses
}

func collectADSnapshot(src SourceScope, data []byte, now time.Time) []PersistenceItem {
	items, statuses := parseADTriage(data, now)
	for _, status := range statuses {
		src.Record(status.Source, status.Status, status.Count, status.Detail)
	}
	return items
}

func adSID(sid, domainSID, rid string) bool {
	return domainSID != "" && sid == domainSID+"-"+rid
}

func adDefaultMember(g adMembership, domain, forest string) bool {
	admin := adSID(g.SID, domain, "500")
	forestAdmin := adSID(g.SID, forest, "500")
	switch g.Group {
	case "Domain Admins":
		return admin
	case "Enterprise Admins", "Schema Admins":
		return forestAdmin
	case "Administrators":
		return admin || adSID(g.SID, domain, "512") || adSID(g.SID, forest, "519")
	default:
		return false
	}
}

func adDefaultACL(sid, domain, forest string, replication bool) bool {
	return sid == "S-1-5-18" || sid == "S-1-5-32-544" ||
		adSID(sid, domain, "512") || adSID(sid, forest, "519") ||
		(replication && (sid == "S-1-5-9" || adSID(sid, domain, "516") || adSID(sid, domain, "521")))
}

const adAllObjectTypes = "00000000-0000-0000-0000-000000000000"

func adReplicationRight(ace adACE) bool {
	if ace.Rights&0x10000000 != 0 {
		return true
	}
	if ace.Rights&0x100 == 0 {
		return false
	}
	switch strings.ToLower(ace.ObjectType) {
	case "", adAllObjectTypes, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c":
		return true
	}
	return false
}

func adClientAuth(eku []string) bool {
	for _, oid := range eku {
		switch oid {
		case "1.3.6.1.5.5.7.3.2", "2.5.29.37.0", "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.2.3.4":
			return true
		}
	}
	return len(eku) == 0
}

func adLowPrivilegeEnroll(acl []adACE, domain, forest string) bool {
	everyone, authenticated := "S-1-1-0", "S-1-5-11"
	domainUsers := []string{domain, forest}
	tokens := [][]string{{everyone}, {everyone, authenticated}}
	for _, sid := range domainUsers {
		if sid != "" {
			tokens = append(tokens, []string{everyone, authenticated, sid + "-513"})
		}
	}
	const enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	for _, token := range tokens {
		for _, ace := range acl {
			objectType := strings.ToLower(ace.ObjectType)
			if (ace.Rights&0x10000000 == 0 && ace.Rights&0x100 == 0) ||
				(objectType != "" && objectType != adAllObjectTypes && objectType != enroll) {
				continue
			}
			match := false
			for _, sid := range token {
				match = match || sid == ace.SID
			}
			if match {
				if ace.Allow {
					return true
				}
				break
			}
		}
	}
	return false
}
