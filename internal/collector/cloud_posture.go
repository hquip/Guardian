package collector

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var cloudPostureID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

func cloudPostureFinding(channel, category, id, reason string, score int) EventLogItem {
	detail := reason
	if cloudPostureID.MatchString(id) && !cloudAKPattern.MatchString(id) {
		detail = id + "；" + reason
	}
	return EventLogItem{Channel: channel, Category: category, Detail: detail,
		RiskLevel: levelFromScore(score), RiskScore: score, RiskReasons: []string{reason}}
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
	r.postureObjects(raw, func(rule cloudAuditObject) {
		switch strings.ToLower(rule.text("Direction")) {
		case "egress", "out", "outbound":
			return
		}
		switch strings.ToLower(rule.text("Action", "Policy")) {
		case "drop", "deny", "reject":
			return
		}
		if !cloudPostureWorld(rule) {
			return
		}
		ports := cloudPosturePorts(rule)
		if ports == "" {
			return
		}
		id := group
		if id == "" {
			id = rule.text("SecurityGroupId")
		}
		r.addFinding(cloudPostureFinding(channel, "安全组配置暴露", id, "安全组入站规则允许全球地址访问"+ports, 85))
	})
}

func cloudPostureWorld(rule cloudAuditObject) bool {
	public := func(value string) bool {
		prefix, err := netip.ParsePrefix(value)
		return err == nil && prefix.Bits() == 0
	}
	if public(rule.text("SourceCidrIp")) || public(rule.text("Ipv6SourceCidrIp")) ||
		public(rule.text("CidrBlock")) || public(rule.text("Ipv6CidrBlock")) || public(rule.text("RemoteIpPrefix")) {
		return true
	}
	for _, key := range []string{"IpRanges", "Ipv6Ranges"} {
		var ranges []cloudAuditObject
		if json.Unmarshal(rule.field(key), &ranges) == nil {
			for _, cidr := range ranges {
				if public(cidr.text("CidrIp", "CidrIpv6")) {
					return true
				}
			}
		}
	}
	return false
}

func cloudPosturePorts(rule cloudAuditObject) string {
	protocol := strings.ToLower(rule.text("IpProtocol", "Protocol"))
	switch protocol {
	case "-1", "all", "any":
		return "全部端口"
	case "tcp", "udp", "6", "17", "tcp_udp":
	case "":
		if rule.field("RemoteIpPrefix") != nil {
			return "全部端口"
		}
	default:
		return ""
	}
	port := rule.text("Multiport", "PortRange", "Port")
	if port == "" {
		first, last := rule.text("FromPort", "PortRangeMin"), rule.text("ToPort", "PortRangeMax")
		if first == "" || last == "" {
			if first == "" && last == "" && rule.field("RemoteIpPrefix") != nil {
				return "全部端口"
			}
			return ""
		}
		port = first + "/" + last
	}
	if strings.EqualFold(port, "all") || port == "-1/-1" {
		return "全部端口"
	}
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
		if lo <= 1 && hi == 65535 {
			return "全部端口"
		}
		for _, sensitive := range []int{22, 1433, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017} {
			if lo <= sensitive && sensitive <= hi {
				return "敏感端口 " + strconv.Itoa(sensitive)
			}
		}
	}
	return ""
}

func (r *cloudAuditResult) readPostureBucket(o cloudAuditObject) {
	id := o.text("BucketName", "Bucket", "Name")
	block := o.object("PublicAccessBlockConfiguration")
	acl := cloudPostureACL(o)
	policy := o.object("Policy")
	if policy == nil {
		_ = json.Unmarshal([]byte(o.text("Policy")), &policy)
	}
	if policy == nil {
		policy = o
	}
	type bucketStatement struct {
		Effect    string
		Principal any
		Condition any
	}
	var statements []bucketStatement
	raw := policy.field("Statement")
	if json.Unmarshal(raw, &statements) != nil {
		var one bucketStatement
		if json.Unmarshal(raw, &one) == nil {
			statements = []bucketStatement{one}
		}
	}
	var publicPolicy bool
	for _, stmt := range statements {
		if strings.EqualFold(stmt.Effect, "Allow") && !cloudAuditRestrictedPrincipal(stmt.Condition) &&
			cloudAuditPublic(stmt.Principal, "storage", true, 0) {
			publicPolicy = true
			break
		}
	}
	if acl && string(block.field("IgnorePublicAcls")) != "true" {
		r.addFinding(cloudPostureFinding("OSS/S3", "对象存储公开授权", id, "快照中存在公开或面向所有认证用户的 ACL 授权", 90))
	}
	if publicPolicy && string(block.field("RestrictPublicBuckets")) != "true" {
		r.addFinding(cloudPostureFinding("OSS/S3", "对象存储公开授权", id, "快照中存在不受约束的公开存储桶策略", 90))
	}
	for _, key := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
		if string(block.field(key)) == "false" {
			r.addFinding(cloudPostureFinding("OSS/S3", "对象存储公开访问防护", id, "快照中未启用全部公开访问阻止设置", 65))
			break
		}
	}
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
