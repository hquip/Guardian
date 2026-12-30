package cloud

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

var cloudPostureID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func cloudPostureFinding(channel, category, id, reason string, score int) model.EventLogItem {
	detail := reason
	if cloudPostureID.MatchString(id) && !shared.IsCloudAccessKey(id) {
		detail = id + "；" + reason
	}
	return model.EventLogItem{Channel: channel, Category: category, Detail: detail,
		RiskLevel: shared.LevelFromScore(score), RiskScore: score, RiskReasons: []string{reason}}
}

func (r *cloudAuditResult) postureObjects(raw json.RawMessage, visit func(cloudAuditObject)) {
	var objects []cloudAuditObject
	if json.Unmarshal(raw, &objects) != nil {
		r.invalid = true
		return
	}
	for _, object := range objects {
		if !r.countRecord() {
			return
		}
		if object == nil {
			r.invalid = true
			continue
		}
		visit(object)
	}
}

func (r *cloudAuditResult) readPosture(o cloudAuditObject) bool {
	var supported bool
	if groups := o.field("SecurityGroups"); groups != nil {
		supported = true
		r.postureObjects(groups, func(group cloudAuditObject) {
			if ingress := group.field("IpPermissions"); ingress != nil {
				r.readPostureIngress(ingress, "AWS VPC", group.text("GroupId"))
			}
		})
	}
	for _, provider := range []struct {
		platform, envelope, rules string
	}{
		{"Aliyun ECS", "Permissions", "Permission"},
		{"Tencent VPC", "SecurityGroupPolicySet", "Ingress"},
		{"Huawei VPC", "", "securityGroupRules"},
	} {
		parent := o
		if provider.envelope != "" {
			parent = o.object(provider.envelope)
		}
		if raw := parent.field(provider.rules); raw != nil {
			supported = true
			r.readPostureIngress(raw, provider.platform, o.text("SecurityGroupId"))
		}
	}
	if buckets := o.field("Buckets"); buckets != nil {
		supported = true
		r.postureObjects(buckets, r.readPostureBucket)
	} else if bucket := o.field("BucketInfo"); bucket != nil {
		supported = true
		if !r.countRecord() {
			return true
		}
		var info cloudAuditObject
		if json.Unmarshal(bucket, &info) != nil || info == nil {
			r.invalid = true
		} else {
			if nested := info.object("Bucket"); nested != nil {
				info = nested
			}
			r.readPostureBucket(info)
		}
	} else if o.field("Grants", "AccessControlList", "AccessControlPolicy", "ACL", "Policy",
		"PublicAccessBlockConfiguration", "Statement") != nil {
		supported = true
		if r.countRecord() {
			r.readPostureBucket(o)
		}
	}
	return supported
}

func (r *cloudAuditResult) readPostureIngress(raw json.RawMessage, channel, group string) {
	var rules []cloudAuditObject
	if json.Unmarshal(raw, &rules) != nil {
		r.invalid = true
		return
	}
	type ingressRule struct {
		rule     cloudAuditObject
		priority int
		ordered  bool
		deny     bool
	}
	ordered := make([]ingressRule, 0, len(rules))
	for i, rule := range rules {
		priority, err := strconv.Atoi(rule.text("Priority"))
		hasOrder := channel != "AWS VPC" && err == nil && priority >= 0
		if channel == "Tencent VPC" {
			hasOrder = true
			if index, err := strconv.Atoi(rule.text("PolicyIndex")); err == nil && index >= 0 {
				priority = index
			} else {
				priority = i
			}
		}
		action := strings.ToLower(rule.text("Action", "Policy"))
		ordered = append(ordered, ingressRule{rule, priority, hasOrder, action == "drop" || action == "deny" || action == "reject"})
	}
	denyWinsTies := channel == "Aliyun ECS" || channel == "Huawei VPC"
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.ordered != b.ordered {
			return a.ordered
		}
		if a.priority == b.priority {
			return denyWinsTies && a.ordered && a.deny && !b.deny
		}
		return a.priority < b.priority
	})
	type ingressDenies struct {
		any   uint8
		ports [len(cloudPostureSensitivePorts)]uint8
	}
	deniedByGroup := make(map[string]ingressDenies)
	for _, entry := range ordered {
		if !r.countRecord() {
			return
		}
		rule := entry.rule
		if rule == nil {
			r.invalid = true
			continue
		}
		switch strings.ToLower(rule.text("Direction")) {
		case "egress", "out", "outbound":
			continue
		}
		mask := cloudPostureTraffic(rule)
		if mask == 0 {
			continue
		}
		id := group
		if ruleGroup := rule.text("SecurityGroupId"); id == "" || channel == "Huawei VPC" && ruleGroup != "" {
			id = ruleGroup
		}
		var denyGroup string
		if channel == "Huawei VPC" {
			denyGroup = id
		}
		denied := deniedByGroup[denyGroup]
		spans := cloudPosturePorts(rule)
		if entry.deny {
			if entry.ordered && len(spans) != 0 && (channel != "Huawei VPC" || denyGroup != "") {
				denied.any |= mask
				for i, port := range cloudPostureSensitivePorts {
					if cloudPostureHasPort(spans, port) {
						denied.ports[i] |= mask
					}
				}
				deniedByGroup[denyGroup] = denied
			}
			continue
		}
		var ports string
		for _, span := range spans {
			if span[0] <= 1 && span[1] == 65535 && (!entry.ordered || mask&^denied.any != 0) {
				ports = "全部端口"
				break
			}
		}
		if ports == "" {
			for i, port := range cloudPostureSensitivePorts {
				if cloudPostureHasPort(spans, port) && (!entry.ordered || mask&^denied.ports[i] != 0) {
					ports = "敏感端口 " + strconv.Itoa(port)
					break
				}
			}
		}
		if ports == "" {
			continue
		}
		r.addFinding(cloudPostureFinding(channel, "安全组配置暴露", id, "安全组入站规则允许全球地址访问"+ports, 85))
	}
}

var cloudPostureSensitivePorts = [...]int{22, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017}

func cloudPostureHasPort(spans [][2]int, port int) bool {
	for _, span := range spans {
		if span[0] <= port && port <= span[1] {
			return true
		}
	}
	return false
}

func cloudPostureTraffic(rule cloudAuditObject) uint8 {
	var protocols uint8
	switch strings.ToLower(rule.text("IpProtocol", "Protocol")) {
	case "tcp", "6":
		protocols = 1
	case "udp", "17":
		protocols = 2
	case "-1", "all", "any", "tcp_udp":
		protocols = 3
	case "":
		if rule.field("RemoteIpPrefix") != nil {
			protocols = 3
		}
	}
	var mask uint8
	add := func(value string) {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Bits() == 0 {
			if prefix.Addr().Is4() {
				mask |= protocols
			} else {
				mask |= protocols << 2
			}
		}
	}
	for _, key := range []string{"SourceCidrIp", "Ipv6SourceCidrIp", "CidrBlock", "Ipv6CidrBlock", "RemoteIpPrefix"} {
		add(rule.text(key))
	}
	for _, key := range []string{"IpRanges", "Ipv6Ranges"} {
		var ranges []cloudAuditObject
		if json.Unmarshal(rule.field(key), &ranges) == nil {
			for _, cidr := range ranges {
				add(cidr.text("CidrIp", "CidrIpv6"))
			}
		}
	}
	return mask
}

func cloudPosturePorts(rule cloudAuditObject) [][2]int {
	all := [][2]int{{0, 65535}}
	protocol := strings.ToLower(rule.text("IpProtocol", "Protocol"))
	switch protocol {
	case "-1", "all", "any":
		return all
	}
	port := rule.text("Multiport", "PortRange", "Port")
	if port == "" {
		first, last := rule.text("FromPort", "PortRangeMin"), rule.text("ToPort", "PortRangeMax")
		if first == "" || last == "" {
			if first == "" && last == "" && rule.field("RemoteIpPrefix") != nil {
				return all
			}
			return nil
		}
		port = first + "/" + last
	}
	if strings.EqualFold(port, "all") || port == "-1/-1" {
		return all
	}
	var spans [][2]int
	for _, span := range strings.Split(port, ",") {
		first, last, paired := strings.Cut(strings.TrimSpace(span), "/")
		if !paired {
			first, last, paired = strings.Cut(first, "-")
		}
		if !paired {
			last = first
		}
		lo, errLo := strconv.Atoi(strings.TrimSpace(first))
		hi, errHi := strconv.Atoi(strings.TrimSpace(last))
		if errLo != nil || errHi != nil || lo < 0 || hi > 65535 || hi < lo {
			continue
		}
		spans = append(spans, [2]int{lo, hi})
	}
	return spans
}

type cloudBucketStatement struct {
	Effect           string
	Principal        any
	Condition        any
	Action, Resource json.RawMessage
}

func (r *cloudAuditResult) readPostureBucket(o cloudAuditObject) {
	id := o.text("BucketName", "Bucket", "Name")
	add := func(category, reason string, score int) {
		item := cloudPostureFinding("OSS/S3", category, id, reason, score)
		if id == "" && r.sourceBase != "" {
			item.Detail = "快照文件 " + strconv.QuoteToGraphic(r.sourceBase) + "；" + item.Detail
		}
		r.addFinding(item)
	}
	block := o.object("PublicAccessBlockConfiguration")
	acl := cloudPostureACL(o)
	policy := o.object("Policy")
	if policy == nil {
		_ = json.Unmarshal([]byte(o.text("Policy")), &policy)
	}
	if policy == nil {
		policy = o
	}
	var statements []cloudBucketStatement
	raw := policy.field("Statement")
	if json.Unmarshal(raw, &statements) != nil {
		var one cloudBucketStatement
		if json.Unmarshal(raw, &one) == nil {
			statements = []cloudBucketStatement{one}
		}
	}
	var publicPolicy bool
	for _, stmt := range statements {
		if strings.EqualFold(stmt.Effect, "Allow") && !cloudAuditRestrictedPrincipal(stmt.Condition) &&
			cloudAuditPublic(stmt.Principal, "storage", true, 0) && !cloudBucketDenyCovers(stmt, statements) {
			publicPolicy = true
			break
		}
	}
	if acl && string(block.field("IgnorePublicAcls")) != "true" {
		add("对象存储公开授权", "快照中存在公开或面向所有认证用户的 ACL 授权", 90)
	}
	if publicPolicy && string(block.field("RestrictPublicBuckets")) != "true" {
		add("对象存储公开授权", "快照中存在不受约束的公开存储桶策略", 90)
	}
	for _, key := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
		if string(block.field(key)) == "false" {
			add("对象存储公开访问防护", "快照中未启用全部公开访问阻止设置", 65)
			break
		}
	}
}

func cloudBucketDenyCovers(allow cloudBucketStatement, statements []cloudBucketStatement) bool {
	for _, deny := range statements {
		if !strings.EqualFold(deny.Effect, "Deny") {
			continue
		}
		principal := deny.Principal
		if principals, ok := principal.(map[string]any); ok {
			principal = principals["AWS"]
		}
		wildcard := principal == "*"
		if values, ok := principal.([]any); ok {
			for _, value := range values {
				wildcard = wildcard || value == "*"
			}
		}
		if !wildcard || !cloudBucketExternalDeny(deny.Condition) {
			continue
		}
		if cloudBucketScopeCovers(deny.Action, allow.Action, true) &&
			cloudBucketScopeCovers(deny.Resource, allow.Resource, false) {
			return true
		}
	}
	return false
}

func cloudBucketExternalDeny(condition any) bool {
	if condition == nil {
		return true
	}
	conditions, ok := condition.(map[string]any)
	if !ok || len(conditions) != 1 {
		return false
	}
	for operator, value := range conditions {
		fields, ok := value.(map[string]any)
		if !ok || len(fields) != 1 {
			return false
		}
		operator = strings.TrimSuffix(strings.ToLower(operator), "ifexists")
		for key, raw := range fields {
			switch strings.ToLower(key) {
			case "aws:principalorgid", "aws:principalaccount", "aws:principalarn", "aws:sourceaccount", "aws:sourcearn", "aws:sourcevpc", "aws:sourcevpce":
				switch operator {
				case "stringnotequals", "stringnotlike", "arnnotequals", "arnnotlike":
					if !cloudAuditFixedCondition(raw, false) {
						return false
					}
					values, ok := raw.([]any)
					if !ok {
						values = []any{raw}
					}
					for _, value := range values {
						if s, ok := value.(string); ok && strings.EqualFold(strings.TrimSpace(s), "anonymous") {
							return false
						}
					}
					return true
				}
			case "aws:sourceip":
				return operator == "notipaddress" && cloudAuditFixedCondition(raw, true)
			}
		}
	}
	return false
}

func cloudBucketScopeCovers(denied, allowed json.RawMessage, fold bool) bool {
	values := func(raw json.RawMessage) []string {
		var list []string
		if json.Unmarshal(raw, &list) == nil {
			return list
		}
		var single string
		if json.Unmarshal(raw, &single) == nil {
			return []string{single}
		}
		return nil
	}
	allows, denies := values(allowed), values(denied)
	for _, a := range allows {
		if fold {
			a = strings.ToLower(a)
		}
		matched := false
		for _, d := range denies {
			if fold {
				d = strings.ToLower(d)
			}
			if d == a || d == "*" || strings.HasSuffix(d, "*") &&
				!strings.ContainsAny(strings.TrimSuffix(d, "*"), "*?") && strings.HasPrefix(a, strings.TrimSuffix(d, "*")) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return len(allows) > 0
}

func cloudPostureACL(o cloudAuditObject) bool {
	var publicACL func(json.RawMessage, int) bool
	publicACL = func(raw json.RawMessage, depth int) bool {
		if depth > 8 || len(raw) == 0 {
			return false
		}
		var value string
		if json.Unmarshal(raw, &value) == nil {
			switch strings.ToLower(strings.TrimSpace(value)) {
			case "public-read", "public-read-write", "allusers", "authenticatedusers",
				"http://acs.amazonaws.com/groups/global/allusers", "http://acs.amazonaws.com/groups/global/authenticatedusers",
				"https://acs.amazonaws.com/groups/global/allusers", "https://acs.amazonaws.com/groups/global/authenticatedusers":
				return true
			}
			return false
		}
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) == nil {
			for _, entry := range entries {
				if publicACL(entry, depth+1) {
					return true
				}
			}
			return false
		}
		var entry cloudAuditObject
		if json.Unmarshal(raw, &entry) == nil {
			for _, key := range []string{"AccessControlPolicy", "AccessControlList", "ACL", "Grants", "Grant", "Grantee", "URI"} {
				if publicACL(entry.field(key), depth+1) {
					return true
				}
			}
		}
		return false
	}
	for _, key := range []string{"AccessControlPolicy", "AccessControlList", "ACL", "Grants"} {
		if publicACL(o.field(key), 0) {
			return true
		}
	}
	return false
}
