package cloud

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"guardian/model"
)

type cloudIngress struct {
	source   netip.Prefix
	protocol int
	from, to int
	priority int
	allow    bool
}

type cloudWorkload struct {
	id, vpc, subnet string
	ipv4, ipv6      bool
	groups          []string
}

type cloudDefaultRoute struct {
	known, public bool
	gateway       string
}

type cloudNetworkPath struct {
	ipv4, ipv6 cloudDefaultRoute
	acl        []cloudIngress
	aclKnown   bool
}

type cloudNetworkInventory struct {
	provider  string
	workloads []cloudWorkload
	groups    map[string][]cloudIngress
	paths     map[string]cloudNetworkPath
}

func cloudIngressOrder(rules []cloudIngress) {
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if a.priority == b.priority {
			return !a.allow && b.allow
		}
		return a.priority < b.priority
	})
}

// cloudInternetPort reports whether some address remains permitted in the
// wildcard family after first-match group and ACL decisions.
func cloudInternetPort(prefix netip.Prefix, protocol, port int, groups, acl []cloudIngress) bool {
	check := func(rules []cloudIngress) (bool, bool) {
		for _, r := range rules {
			if r.source.Addr().BitLen() != prefix.Addr().BitLen() ||
				r.protocol != -1 && r.protocol != protocol || port < r.from || port > r.to {
				continue
			}
			if r.source.Bits() <= prefix.Bits() && r.source.Contains(prefix.Addr()) {
				return r.allow, true
			}
			if prefix.Contains(r.source.Addr()) {
				return false, false
			}
		}
		return false, true
	}
	ge, gk := check(groups)
	ae, ak := check(acl)
	if gk && !ge || ak && !ae {
		return false
	}
	if gk && ak {
		return true
	}
	bits := prefix.Bits()
	next := prefix.Addr().AsSlice()
	next[bits/8] |= byte(0x80 >> (bits % 8))
	right, _ := netip.AddrFromSlice(next)
	return cloudInternetPort(netip.PrefixFrom(prefix.Addr(), bits+1), protocol, port, groups, acl) ||
		cloudInternetPort(netip.PrefixFrom(right, bits+1), protocol, port, groups, acl)
}

func cloudExposedPorts(world netip.Prefix, groups, acl []cloudIngress) []string {
	protocols := make(map[int]bool)
	for _, g := range groups {
		if g.allow && g.source.Addr().BitLen() == world.Addr().BitLen() && g.source.Bits() <= 1 {
			protocols[g.protocol] = true
		}
	}
	if len(protocols) == 0 {
		return nil
	}
	if protocols[-1] {
		delete(protocols, -1)
		for p := 0; p <= 255; p++ {
			protocols[p] = true
		}
	}
	var protos []int
	for p := range protocols {
		protos = append(protos, p)
	}
	sort.Ints(protos)
	var spans []string
	unrestricted := 0
	for _, p := range protos {
		cuts := []int{0, 65536}
		for _, rules := range [][]cloudIngress{groups, acl} {
			for _, r := range rules {
				if r.source.Addr().BitLen() == world.Addr().BitLen() && (r.protocol == -1 || r.protocol == p) {
					cuts = append(cuts, r.from, r.to+1)
				}
			}
		}
		sort.Ints(cuts)
		name := fmt.Sprintf("IP/%d", p)
		switch p {
		case 6:
			name = "TCP"
		case 17:
			name = "UDP"
		case 1:
			name = "ICMP"
		case 58:
			name = "ICMPv6"
		}
		start, end := -1, -1
		var portSpans []string
		flush := func() {
			if start < 0 {
				return
			}
			switch {
			case start == 0 && end == 65535:
				portSpans = append(portSpans, name)
				unrestricted++
			case start == end:
				portSpans = append(portSpans, fmt.Sprintf("%s/%d", name, start))
			default:
				portSpans = append(portSpans, fmt.Sprintf("%s/%d-%d", name, start, end))
			}
		}
		for i := 1; i < len(cuts); i++ {
			lo, hi := cuts[i-1], cuts[i]-1
			if lo > hi {
				continue
			}
			if cloudGlobalIngress(world, p, lo, groups) && cloudInternetPort(world, p, lo, groups, acl) {
				if start < 0 {
					start = lo
				}
				end = hi
			} else {
				flush()
				start = -1
			}
		}
		flush()
		spans = append(spans, portSpans...)
	}
	if unrestricted == 256 {
		return []string{"所有协议/端口"}
	}
	if unrestricted > 0 && len(spans) > 20 {
		return []string{fmt.Sprintf("%d 个 IP 协议/端口范围（包括 %s）", len(spans), strings.Join(spans[:8], ", "))}
	}
	return spans
}

func cloudGlobalIngress(world netip.Prefix, protocol, port int, groups []cloudIngress) bool {
	var first, second bool
	for _, r := range groups {
		if !r.allow || r.source.Addr().BitLen() != world.Addr().BitLen() ||
			r.protocol != -1 && r.protocol != protocol || port < r.from || port > r.to {
			continue
		}
		switch r.source.Bits() {
		case 0:
			return true
		case 1:
			first = first || r.source.Contains(world.Addr())
			second = second || !r.source.Contains(world.Addr())
		}
	}
	return first && second
}

func (n cloudNetworkInventory) evaluate(scope model.SourceScope) []model.EventLogItem {
	var findings []model.EventLogItem
	for _, w := range n.workloads {
		if !w.ipv4 && !w.ipv6 || len(w.groups) == 0 {
			continue
		}
		var rules []cloudIngress
		var missing bool
		for _, id := range w.groups {
			g, ok := n.groups[id]
			missing = missing || !ok
			rules = append(rules, g...)
		}
		cloudIngressOrder(rules)
		path := n.paths[w.subnet]
		label := n.provider + " " + w.id
		if missing {
			scope.MissingDep(label, "部分已附加安全组不可读，暴露状态未核实")
			continue
		}
		for _, family := range []struct {
			present bool
			world   string
			route   cloudDefaultRoute
		}{{w.ipv4, "0.0.0.0/0", path.ipv4}, {w.ipv6, "::/0", path.ipv6}} {
			if !family.present || family.route.known && !family.route.public {
				continue
			}
			world := netip.MustParsePrefix(family.world)
			hasWildcard := false
			for _, r := range rules {
				hasWildcard = hasWildcard || r.allow && r.source.Addr().BitLen() == world.Addr().BitLen() && r.source.Bits() <= 1
			}
			if !hasWildcard {
				continue
			}
			if !family.route.known || !path.aclKnown {
				scope.MissingDep(label+" "+family.world, "公共路由或入站网络 ACL 不可读，暴露状态未核实")
				continue
			}
			spans := cloudExposedPorts(world, rules, path.acl)
			if len(spans) == 0 {
				continue
			}
			reason := fmt.Sprintf("公网 %s 经 %s / 子网 %s 到达；已附加安全组 %s；%s", family.world,
				family.route.gateway, w.subnet, strings.Join(w.groups, ", "), strings.Join(spans, ", "))
			findings = append(findings, cloudLiveFinding(n.provider, "实时安全组公网暴露", w.id, reason, 90))
		}
	}
	return findings
}

type cloudPAB struct {
	Known                                                                       bool `xml:"-"`
	BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets bool
}

func (p cloudPAB) effective(q cloudPAB) cloudPAB {
	return cloudPAB{
		Known:                 p.Known && q.Known,
		BlockPublicAcls:       p.Known && p.BlockPublicAcls || q.Known && q.BlockPublicAcls,
		IgnorePublicAcls:      p.Known && p.IgnorePublicAcls || q.Known && q.IgnorePublicAcls,
		BlockPublicPolicy:     p.Known && p.BlockPublicPolicy || q.Known && q.BlockPublicPolicy,
		RestrictPublicBuckets: p.Known && p.RestrictPublicBuckets || q.Known && q.RestrictPublicBuckets,
	}
}

type cloudBucketExposure struct {
	provider, name               string
	account, bucket              cloudPAB
	ownershipKnown, aclsDisabled bool
	publicACL, policyUnreadable  bool
	policy                       []cloudBucketStatement
	awsPartition                 string
	publicObjects                []string
}

func cloudLivePolicy(data []byte) ([]cloudBucketStatement, error) {
	var doc struct{ Statement json.RawMessage }
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var statements []cloudBucketStatement
	if len(doc.Statement) == 0 || string(doc.Statement) == "null" {
		return nil, fmt.Errorf("missing policy Statement")
	}
	if err := json.Unmarshal(doc.Statement, &statements); err != nil {
		var one cloudBucketStatement
		if err := json.Unmarshal(doc.Statement, &one); err != nil {
			return nil, err
		}
		statements = []cloudBucketStatement{one}
	}
	return statements, nil
}

func (b cloudBucketExposure) evaluate() []model.EventLogItem {
	effective := b.account.effective(b.bucket)
	publicPolicy, effectivePolicy := false, false
	for _, stmt := range b.policy {
		if !strings.EqualFold(stmt.Effect, "Allow") || cloudAuditRestrictedPrincipal(stmt.Condition) ||
			!cloudAuditPublic(stmt.Principal, "storage", true, 0) {
			continue
		}
		publicPolicy = true
		effectivePolicy = effectivePolicy || !cloudBucketDenyCovers(stmt, b.policy)
	}
	if effective.RestrictPublicBuckets && publicPolicy && b.awsPartition != "" {
		return nil
	}
	var findings []model.EventLogItem
	add := func(reason string, rulesKnown bool) {
		score := 90
		category := "实时对象存储公开授权"
		if !rulesKnown {
			score = 70
			category = "实时对象存储疑似公开授权"
			if b.policyUnreadable {
				reason += "；存储桶策略不可读，实际公开状态未核实"
			} else {
				reason += "；部分阻断设置不可读，实际公开状态未核实"
			}
		}
		findings = append(findings, cloudLiveFinding(b.provider, category, b.name, reason, score))
	}
	if !b.aclsDisabled && !effective.IgnorePublicAcls {
		rulesKnown := effective.Known && b.ownershipKnown && !b.policyUnreadable
		if b.publicACL {
			add("存储桶 ACL 授权给公开主体", rulesKnown)
		}
		for _, object := range b.publicObjects {
			if b.awsPartition != "" {
				resource, _ := json.Marshal("arn:" + b.awsPartition + ":s3:::" + b.name + "/" + object)
				if cloudBucketDenyCovers(cloudBucketStatement{Action: json.RawMessage(`"s3:GetObject"`), Resource: resource}, b.policy) {
					continue
				}
			}
			add(fmt.Sprintf("样本对象 %q 的 ACL 授权给公开主体", object), rulesKnown)
		}
	}
	if !effective.RestrictPublicBuckets && effectivePolicy {
		add("存储桶策略向公开主体授权，未找到覆盖该授权的外部拒绝规则", effective.Known)
	}
	return findings
}

func cloudLiveFinding(provider, category, id, reason string, score int) model.EventLogItem {
	finding := cloudPostureFinding(provider, category, id, reason, score)
	finding.RiskReasons = []string{finding.Detail}
	return finding
}
