package collector

import (
	"slices"
	"strings"
)

// adPrincipal 是 ACL 中出现的主体及其令牌与实际成员。
type adPrincipal struct {
	SID, Name string
	Token     []string
	Members   []adMember
	// MoreMembers 表示成员超过采集上限。
	MoreMembers bool
	Resolved    bool
}

type adMember struct {
	Name, SID string
	Token     []string
	Resolved  bool
}

const (
	adGenericAll   = 0x10000000
	adGenericWrite = 0x40000000
	adWriteDACL    = 0x40000
	adOwnerRights  = "S-1-3-4"

	adObjectInherit    = 0x1
	adContainerInherit = 0x2
	adInheritOnly      = 0x8
)

// 目录对象与 NTFS 目录的通用权限映射不同。
type adRightsModel struct {
	genericAll, genericWrite, write uint32
}

var (
	adDirectoryRights = adRightsModel{genericAll: 0x000F01FF, genericWrite: 0x00020028, write: 0x20 | 0x40000 | 0x80000}
	adFileRights      = adRightsModel{genericAll: 0x001F01FF, genericWrite: 0x00120116, write: 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000}
)

func (m adRightsModel) expand(rights uint32) uint32 {
	if rights&adGenericAll != 0 {
		rights |= m.genericAll
	}
	if rights&adGenericWrite != 0 {
		rights |= m.genericWrite
	}
	return rights
}

// effective 按 DACL 顺序计算令牌实际得到的写权限：排在前面的拒绝 ACE 抵消后面的允许，
// 对象级拒绝只抵消同一对象类型及其属性集内的属性；所有者在没有 OWNER RIGHTS ACE 时隐含 WRITE_DAC。
func (m adRightsModel) effective(acl []adACE, owner string, token map[string]bool) uint32 {
	owns := owner != "" && token[owner]
	ownerRights := slices.ContainsFunc(acl, func(a adACE) bool { return a.SID == adOwnerRights })
	denied := make(map[string]uint32)
	var granted uint32
	for _, ace := range acl {
		if !token[ace.SID] && !(owns && ace.SID == adOwnerRights) {
			continue
		}
		object := strings.ToLower(ace.ObjectType)
		if object == adAllObjectTypes {
			object = ""
		}
		bits := m.expand(ace.Rights) & m.write
		if !ace.Allow {
			denied[object] |= bits
			continue
		}
		granted |= bits &^ denied[""] &^ denied[object] &^ denied[strings.ToLower(ace.PropertySet)]
	}
	if owns && !ownerRights {
		granted |= adWriteDACL
	}
	return granted
}

// effectiveFolder 分别计算文件夹本身、子文件夹与子文件继承到的 ACL 后取并集：
// 只作用于某一类对象的拒绝不能抵消另一类对象上的允许。
func (m adRightsModel) effectiveFolder(acl []adACE, owner string, token map[string]bool) uint32 {
	scope := func(applies func(flags uint8) bool) []adACE {
		var out []adACE
		for _, ace := range acl {
			if applies(ace.Flags) {
				out = append(out, ace)
			}
		}
		return out
	}
	return m.effective(scope(func(f uint8) bool { return f&adInheritOnly == 0 }), owner, token) |
		m.effective(scope(func(f uint8) bool { return f&adContainerInherit != 0 }), "", token) |
		m.effective(scope(func(f uint8) bool { return f&adObjectInherit != 0 }), "", token)
}

func adToken(sid string, principals map[string]adPrincipal) map[string]bool {
	token := map[string]bool{sid: true, "S-1-1-0": true}
	if sid != "S-1-1-0" && sid != "S-1-5-7" {
		token["S-1-5-11"] = true
	}
	for _, group := range principals[sid].Token {
		token[group] = true
	}
	return token
}

type adGrant struct {
	SID               string
	Directory, SYSVOL uint32
	// Members 与 Blocked 是组内实际获得、以及被拒绝 ACE 挡住上述写权限的成员。
	Members, Blocked []string
}

// adEffectiveWriters 返回对 GPO 目录对象或其 SYSVOL 目录实际可写的非默认主体。
func adEffectiveWriters(gpo adGPO, principals map[string]adPrincipal, domain, forest string) []adGrant {
	var sids []string
	add := func(sid string) {
		if sid != "" && sid != "S-1-3-0" && sid != adOwnerRights && !adDefaultACL(sid, domain, forest, false) && !slices.Contains(sids, sid) {
			sids = append(sids, sid)
		}
	}
	for _, ace := range gpo.ACL {
		if ace.Allow && adDirectoryRights.expand(ace.Rights)&adDirectoryRights.write != 0 {
			add(ace.SID)
		}
	}
	add(gpo.Owner)
	for _, ace := range gpo.SYSVOLACL {
		if ace.Allow && adFileRights.expand(ace.Rights)&adFileRights.write != 0 {
			add(ace.SID)
		}
	}
	add(gpo.SYSVOLOwner)
	var grants []adGrant
	for _, sid := range sids {
		grant := adGrant{SID: sid}
		grant.Directory, grant.SYSVOL = adGPORights(gpo, adToken(sid, principals))
		if grant.Directory == 0 && grant.SYSVOL == 0 {
			continue
		}
		for _, member := range principals[sid].Members {
			token := adToken(member.SID, map[string]adPrincipal{member.SID: {Token: member.Token}})
			token[sid] = true
			directory, sysvol := adGPORights(gpo, token)
			// 令牌未解析的成员不能判定为被挡住。
			if member.Resolved && (grant.Directory == 0 || directory == 0) && (grant.SYSVOL == 0 || sysvol == 0) {
				grant.Blocked = append(grant.Blocked, member.Name)
			} else {
				grant.Members = append(grant.Members, member.Name)
			}
		}
		grants = append(grants, grant)
	}
	return grants
}

func adGPORights(gpo adGPO, token map[string]bool) (directory, sysvol uint32) {
	return adDirectoryRights.effective(gpo.ACL, gpo.Owner, token),
		adFileRights.effectiveFolder(gpo.SYSVOLACL, gpo.SYSVOLOwner, token)
}

func (g adGrant) describe(principals map[string]adPrincipal) string {
	var parts []string
	if g.Directory != 0 {
		parts = append(parts, "目录对象可写")
	}
	if g.SYSVOL != 0 {
		parts = append(parts, "SYSVOL 文件可写")
	}
	p, ok := principals[g.SID]
	label := "有效权限："
	allBlocked := len(g.Blocked) > 0 && len(g.Members) == 0 && !p.MoreMembers
	if allBlocked {
		label = "授予组的权限："
	}
	text := label + strings.Join(parts, "、")
	if p.Name != "" {
		text = "主体：" + p.Name + "；" + text
	}
	switch {
	case g.SID == "S-1-1-0" || g.SID == "S-1-5-11" || g.SID == "S-1-5-7":
	case !ok || !p.Resolved:
		text += "；主体组成员关系未解析，嵌套组上的拒绝 ACE 未计入"
	default:
		if names := g.Members; len(names) > 0 {
			if p.MoreMembers {
				names = append(slices.Clip(names), "...")
			}
			text += "；组内成员：" + strings.Join(names, "、")
		}
		if len(g.Blocked) > 0 {
			text += "；被拒绝 ACE 挡住的成员：" + strings.Join(g.Blocked, "、")
		}
		if allBlocked {
			text += "（当前成员均无法写入，新增成员仍会获得该权限）"
		}
		if slices.ContainsFunc(p.Members, func(m adMember) bool { return !m.Resolved }) {
			text += "；部分成员的令牌未解析，针对其的拒绝 ACE 未计入"
		}
	}
	return text
}
