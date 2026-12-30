package ad

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/model"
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
	adGPOs      = "AD GPO 对象与权限"
	adGPLinks   = "AD GPO 链接"
	adTemplates = "ADCS 证书模板"
	adServices  = "ADCS 注册服务"
	adEditFlags = "ADCS EditFlags 注册表"
	adWeb       = "ADCS 本机 Web 注册"
	adGPORemote = "跨域 GPO 链接目标"
	adGPOAccess = "GPO 有效访问（权限与主体解析）"
	adRemoteCA  = "远程 CA EditFlags"
	adRemoteWeb = "远程 IIS 配置"
	adProbe     = "ADCS HTTP 端点实测"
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
	GPOs      []adGPO
	GPLinks   []adGPLink
	Templates []adTemplate
	Services  []adEnrollmentService
	CAs       []adCA

	Principals []adPrincipal
	// MissingGPOs 是已确认在目标域不存在的跨域链接目标。
	MissingGPOs []string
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
	// PropertySet 是 ObjectType 所指属性归属的属性集。
	PropertySet string
	// Flags 是 ACE 继承标志。
	Flags uint8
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

type adGPO struct {
	Name, DN, SYSVOL string
	ChangedUnix      int64
	ACL              []adACE
	Owner            string
	SYSVOLACL        []adACE
	SYSVOLOwner      string
	// DomainSID 仅跨域 GPO 填写。
	DomainSID string
	// ForeignPath 表示 gPCFileSysPath 不在所属域的 SYSVOL 内。
	ForeignPath bool
}

type adGPLink struct {
	DN, Links string
}

type adTemplate struct {
	Name, DN                               string
	NameFlags, EnrollmentFlags, Signatures uint32
	EKU                                    []string
	ACL                                    []adACE
}

type adEnrollmentService struct {
	Name, DN, DNSHostName string
	CertificateTemplates  []string
	ACL                   []adACE
	Endpoints             []string
	LocalIIS              bool
	WindowsAuthEnabled    *bool
	ExtendedProtection    string
	// Host 仅远程读取的 IIS 配置填写。
	Host      string
	ProbeURLs []string
	// ConfigNotes 记录 web.config 覆盖与锁定情况。
	ConfigNotes []string
	// CES 表示 WCF 注册服务应用，ServiceModelEPA 是其 extendedProtectionPolicy。
	CES             bool
	ServiceModelEPA string
}

type adCA struct {
	Name, Path, Host string
	EditFlags        uint32
}

func parseADTriage(data []byte, now time.Time) ([]model.PersistenceItem, []model.SourceStatus) {
	var snap adSnapshot
	var statuses []model.SourceStatus
	record := func(source string, state model.SourceState, count int, detail string) {
		statuses = append(statuses, model.SourceStatus{
			Dimension: model.DimPersistence, Part: Part, Source: source, Status: state, Count: count, Detail: detail,
		})
	}
	if json.Unmarshal(data, &snap) != nil {
		record(adHost, model.SourceMissingDep, 0, "PowerShell 未返回可解析的域控采集结果（组件不可用、执行失败或超时）")
		return nil, statuses
	}
	expected := map[string]string{"host": adHost}
	if snap.DC != nil && *snap.DC {
		expected = map[string]string{
			"host": adHost, "directory": adDirectory, "groups": adGroups, "krbtgt": adKrbtgt,
			"holder": adHolder, "domainACL": adDomainACL, "dsrm": adDSRM, "trusts": adTrusts,
			"sysvol": adSYSVOL, "templates": adTemplates, "services": adServices, "editFlags": adEditFlags, "web": adWeb,
			"gpos": adGPOs, "gpLinks": adGPLinks, "gpoRemote": adGPORemote, "gpoAccess": adGPOAccess,
			"remoteCA": adRemoteCA, "remoteWeb": adRemoteWeb,
		}
	}
	states := map[string]model.SourceState{
		"read": model.SourceRead, "absent": model.SourceNotFound, "denied": model.SourceNoPermission,
		"limited": model.SourceHitLimit, "unavailable": model.SourceMissingDep,
	}
	gpoInventoryRead := false
	for _, source := range snap.Sources {
		if name, ok := expected[source.Key]; ok {
			if state, ok := states[source.State]; ok {
				if source.Key == "host" && snap.DC != nil && !*snap.DC && state == model.SourceNotFound {
					source.Detail = "本机非域控制器，跳过域控专项排查"
				}
				record(name, state, source.Count, source.Detail)
				if source.Key == "gpos" {
					gpoInventoryRead = state == model.SourceRead
				}
				delete(expected, source.Key)
			}
		}
	}
	for key, name := range expected {
		if key == "host" && snap.DC != nil && !*snap.DC {
			record(name, model.SourceNotFound, 0, "本机非域控制器，跳过域控专项排查")
		} else {
			record(name, model.SourceMissingDep, 0, "未返回此来源的采集状态")
		}
	}
	if snap.DC == nil || !*snap.DC {
		return nil, statuses
	}

	var items []model.PersistenceItem
	add := func(check, name, location, principal string, score int, reason string) {
		items = append(items, finding("域控安全/"+check, name, location, principal, score, reason))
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
		if adWriteACE(ace) &&
			!adDefaultACL(ace.SID, snap.DomainSID, snap.ForestSID, false) &&
			!adDefaultHolderACE(ace, snap.DomainSID) {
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
	items = append(items, adGPOFindings(snap, gpoInventoryRead, now)...)
	for _, template := range snap.Templates {
		if template.NameFlags&1 != 0 && template.EnrollmentFlags&2 == 0 && template.Signatures == 0 &&
			adClientAuth(template.EKU) && adLowPrivilegeEnroll(template.ACL, snap.DomainSID, snap.ForestSID) {
			add("ADCS", template.Name, template.DN, "", 65, "ESC1 配置特征：允许低权限主体注册客户端认证证书并自定义主题，无审批或授权签名")
		}
		for _, sid := range adLowPrivilegeWriters(template.ACL, snap.DomainSID, snap.ForestSID) {
			add("ADCS", template.Name, template.DN, sid, 65, "ESC4 配置特征：低权限主体的 ACE 授予证书模板写入或权限修改权")
		}
	}
	for _, ca := range snap.CAs {
		if ca.EditFlags&0x40000 != 0 {
			reason := "ESC6 配置特征：CA 允许请求通过属性指定 SAN"
			if ca.Host != "" {
				reason += "；CA 主机：" + ca.Host
			}
			add("ADCS", ca.Name, ca.Path, "", 65, reason)
		}
	}
	for _, service := range snap.Services {
		for _, sid := range adLowPrivilegeWriters(service.ACL, snap.DomainSID, snap.ForestSID) {
			reason := "低权限主体的 ACE 授予 CA 目录注册对象写入或权限修改权（不等同于 CA 服务管理权限）"
			if service.DNSHostName != "" {
				reason += "；CA 主机：" + service.DNSHostName
			}
			add("ADCS", service.Name, service.DN, sid, 65, reason)
		}
		if service.WindowsAuthEnabled != nil && !*service.WindowsAuthEnabled {
			continue
		}
		if service.CES && service.WindowsAuthEnabled != nil && !strings.EqualFold(service.ServiceModelEPA, "Always") {
			add("ADCS", service.Name, service.DN, "", 35, "CES/CEP 应用的 web.config 未将 WCF extendedProtectionPolicy 设为 Always（仅配置 IIS 扩展保护不足）")
		}
		var httpsHost string
		hasHTTP := false
		epa := strings.ToLower(strings.TrimSpace(service.ExtendedProtection))
		epaMissing := epa == "" || epa == "none"
		for _, endpoint := range service.Endpoints {
			u, err := url.Parse(endpoint)
			if err != nil || u.Hostname() == "" {
				continue
			}
			switch strings.ToLower(u.Scheme) {
			case "https":
				httpsHost = u.Host
			case "http":
				hasHTTP = true
				if !service.LocalIIS {
					add("ADCS", service.Name, service.DN, "", 65, "ESC8 配置特征：目录公布 HTTP 注册端点（"+u.Host+"）；未验证服务器认证及扩展保护")
					continue
				}
				if epa == "require" {
					continue
				}
				reason := "ESC8 配置特征：IIS HTTP 注册端点（" + u.Host + "）；扩展保护未强制执行"
				if epaMissing {
					reason = "ESC8 配置特征：IIS HTTP 注册端点（" + u.Host + "）；未配置扩展保护（EPA）"
				}
				if service.WindowsAuthEnabled == nil {
					reason += "；Windows 身份验证状态未知"
				}
				for _, note := range service.ConfigNotes {
					reason += "；" + note
				}
				add("ADCS", service.Name, service.DN, "", 65, reason)
			}
		}
		if service.LocalIIS && !hasHTTP && httpsHost != "" && service.WindowsAuthEnabled != nil && *service.WindowsAuthEnabled && epa != "require" {
			add("ADCS", service.Name, service.DN, "", 35, "IIS HTTPS 注册端点（"+httpsHost+"）启用了 Windows 身份验证，但未强制执行扩展保护（EPA）")
		}
	}
	return items, statuses
}

var adLinkPattern = regexp.MustCompile(`(?i)\[LDAP://(CN=\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\},CN=Policies,CN=System,[^;\]]+);([0-9]+)\]`)
var adSiteScopePattern = regexp.MustCompile(`(?i)^CN=(?:\\.|[^,\\])+,CN=Sites,CN=Configuration,DC=`)

func adGPOFindings(snap adSnapshot, inventoryRead bool, now time.Time) []model.PersistenceItem {
	var items []model.PersistenceItem
	add := func(name, location, principal string, score int, reason string) {
		items = append(items, finding("域控安全/SYSVOL/GPO", name, location, principal, score, reason))
	}
	domain := strings.ToLower(snap.DomainDN)
	localSuffix := ",cn=policies,cn=system," + domain
	principals := make(map[string]adPrincipal, len(snap.Principals))
	for _, p := range snap.Principals {
		principals[p.SID] = p
	}
	known := make(map[string]bool, len(snap.GPOs))
	for _, gpo := range snap.GPOs {
		known[strings.ToLower(gpo.DN)] = true
	}
	criticalLinks := make(map[string][]string)
	for _, link := range snap.GPLinks {
		scope := strings.ToLower(link.DN)
		critical := scope == domain || scope == "ou=domain controllers,"+domain || adSiteScopePattern.MatchString(link.DN)
		for _, match := range adLinkPattern.FindAllStringSubmatch(link.Links, -1) {
			target := strings.ToLower(match[1])
			local := strings.HasSuffix(target, localSuffix)
			if domain == "" || !local && !known[target] {
				continue
			}
			if local && !known[target] && inventoryRead {
				add("悬空 GPO 链接", link.DN, "", 35, "链接目标在本域已读取的 GPO 清单中不存在："+match[1])
			}
			flags, err := strconv.ParseUint(match[2], 10, 32)
			if err == nil && flags&1 == 0 && critical {
				criticalLinks[target] = append(criticalLinks[target], link.DN)
			}
		}
	}
	for _, missing := range snap.MissingGPOs {
		add("悬空 GPO 链接", missing, "", 35, "跨域链接目标在所属域中不存在")
	}
	for _, gpo := range snap.GPOs {
		critical := criticalLinks[strings.ToLower(gpo.DN)]
		reason := "非默认主体的 ACE 授予 GPO 目录对象写入或权限修改权"
		score := 35
		if len(critical) != 0 {
			score = 65
			reason += "；生效链接范围：" + strings.Join(critical, "、")
		}
		domainSID := snap.DomainSID
		if gpo.DomainSID != "" {
			domainSID = gpo.DomainSID
		}
		for _, grant := range adEffectiveWriters(gpo, principals, domainSID, snap.ForestSID) {
			add(gpo.Name, gpo.DN, grant.SID, score, reason+"；"+grant.describe(principals))
		}
		if gpo.ForeignPath {
			add(gpo.Name, gpo.DN, "", 65, "gPCFileSysPath 指向所属域 SYSVOL 之外（未访问该路径）："+gpo.SYSVOL)
		}
		age := now.Sub(time.Unix(gpo.ChangedUnix, 0))
		if len(critical) != 0 && gpo.ChangedUnix > 0 && age >= 0 && age <= 30*24*time.Hour {
			add(gpo.Name, gpo.DN, "", 35, "链接到域根、域控制器 OU 或站点的 GPO 目录对象在最近 30 天内修改；核对变更记录")
		}
	}
	return items
}

func adWriteACE(ace adACE) bool {
	return ace.Allow && ace.Rights&(0x40000000|0x10000000|0x40000|0x80000|0x20) != 0
}

func adLowPrivilegeWriters(acl []adACE, domain, forest string) []string {
	const (
		descriptionAttribute = "bf967950-0de6-11d0-a285-00aa003049e2"
		certEnrollRight      = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
		certAutoEnrollRight  = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
	)
	var writers []string
	seen := make(map[string]bool)
	for _, ace := range acl {
		if strings.EqualFold(ace.ObjectType, descriptionAttribute) ||
			strings.EqualFold(ace.ObjectType, certEnrollRight) ||
			strings.EqualFold(ace.ObjectType, certAutoEnrollRight) {
			ace.Rights &^= 0x20
		}
		if !adWriteACE(ace) || seen[ace.SID] {
			continue
		}
		if ace.SID == "S-1-1-0" || ace.SID == "S-1-5-11" || adSID(ace.SID, domain, "513") || adSID(ace.SID, forest, "513") {
			writers = append(writers, ace.SID)
			seen[ace.SID] = true
		}
	}
	return writers
}

func collectADSnapshot(src model.SourceScope, data []byte, now time.Time) []model.PersistenceItem {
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
		(replication && (sid == "S-1-5-9" || adSID(sid, forest, "498") || adSID(sid, domain, "516") || adSID(sid, domain, "521")))
}

func adDefaultHolderACE(ace adACE, domain string) bool {
	if ace.Rights&(0x40000000|0x10000000|0x40000|0x80000) != 0 {
		return false
	}
	obj := strings.ToLower(ace.ObjectType)
	switch {
	case adSID(ace.SID, domain, "517"):
		return obj == "bf967a7f-0de6-11d0-a285-00aa003049e2"
	case ace.SID == "S-1-5-32-561":
		return obj == "6db69a1c-9422-11d1-aebd-0000f80367c1" ||
			obj == "5805bc62-bdc9-4428-a5e2-856a0f4c185e"
	case ace.SID == "S-1-5-10":
		return obj == "91e647de-d96f-4b70-9557-d63ff4f3ccd8" ||
			obj == "77b5b886-944a-11d1-aebd-0000f80367c1" ||
			obj == "e45795b2-9455-11d1-aebd-0000f80367c1" ||
			obj == "e45795b3-9455-11d1-aebd-0000f80367c1"
	}
	return false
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
	tokens := [][]string{{everyone, authenticated}}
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
