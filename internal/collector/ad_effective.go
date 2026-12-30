package collector

import (
	"slices"
	"strings"
)

// adPrincipal 是 ACL 中出现的主体及其令牌与实际成员。
type adPrincipal struct {
	SID, Name string
	Token     []string
	Members   []string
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
// 对象级拒绝只抵消同一对象类型；所有者在没有 OWNER RIGHTS ACE 时隐含 WRITE_DAC。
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
		granted |= bits &^ denied[""] &^ denied[object]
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
		token := adToken(sid, principals)
		grant := adGrant{SID: sid,
			Directory: adDirectoryRights.effective(gpo.ACL, gpo.Owner, token),
			SYSVOL:    adFileRights.effectiveFolder(gpo.SYSVOLACL, gpo.SYSVOLOwner, token),
		}
		if grant.Directory != 0 || grant.SYSVOL != 0 {
			grants = append(grants, grant)
		}
	}
	return grants
}

func (g adGrant) describe(principals map[string]adPrincipal) string {
	var parts []string
	if g.Directory != 0 {
		parts = append(parts, "目录对象可写")
	}
	if g.SYSVOL != 0 {
		parts = append(parts, "SYSVOL 文件可写")
	}
	text := "有效权限：" + strings.Join(parts, "、")
	p, ok := principals[g.SID]
	if p.Name != "" {
		text = "主体：" + p.Name + "；" + text
	}
	switch {
	case g.SID == "S-1-1-0" || g.SID == "S-1-5-11" || g.SID == "S-1-5-7":
	case !ok || !p.Resolved:
		text += "；主体组成员关系未解析，嵌套组上的拒绝 ACE 未计入"
	case len(p.Members) > 0:
		text += "；组内成员：" + strings.Join(p.Members, "、")
	}
	return text
}
