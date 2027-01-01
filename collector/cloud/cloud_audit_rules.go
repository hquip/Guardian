package cloud

import (
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type cloudAuditRule struct {
	event, reason, technique string
	score                    int
	exposure                 string
}

const (
	cloudAuditGCP   = "GCP Cloud Audit Logs"
	cloudAuditAzure = "Azure Activity Logs"
)

type cloudAuditRuleSet map[string]cloudAuditRule

func (m cloudAuditRuleSet) add(names, reason, technique string, score int, exposure string) {
	for _, event := range strings.Fields(names) {
		m[strings.ToLower(event)] = cloudAuditRule{event, reason, technique, score, exposure}
	}
}

var cloudAuditRules = func() cloudAuditRuleSet {
	m := cloudAuditRuleSet{}
	m.add("CreateUser", "创建云账号", "T1136.003", 65, "")
	m.add("CreateAccessKey CreateLoginProfile UpdateLoginProfile DeleteVirtualMFADevice DeactivateMFADevice",
		"变更云身份凭据或 MFA", "T1098.001", 75, "")
	m.add("AttachPolicyToUser AttachUserPolicy AttachRolePolicy PutUserPolicy AddUserToGroup CreateRole UpdateAssumeRolePolicy CreatePolicy CreatePolicyVersion",
		"变更云账号、角色或权限策略", "T1098.003", 70, "")
	m.add("AuthorizeSecurityGroup AuthorizeSecurityGroupIngress AuthorizeSecurityGroupEgress ModifySecurityGroupPolicies CreateSecurityGroupPolicies",
		"变更云安全组规则", "T1562.007", 60, "network")
	m.add("CreateInstance RunInstances", "创建云计算实例", "T1578.002", 60, "")
	m.add("InvokeCommand RunCommand SendCommand", "在云实例执行命令", "T1651", 75, "")
	m.add("PutBucketAcl PutBucketPolicy DeletePublicAccessBlock PutPublicAccessBlock SetBucketAcl",
		"变更对象存储访问控制", "T1530", 65, "storage")
	m.add("StopLogging DeleteTrail UpdateTrail StopAudit DeleteAudit", "变更或停止云控制面审计", "T1562.008", 85, "")
	return m
}()

var cloudAuditGCPRules = func() cloudAuditRuleSet {
	m := cloudAuditRuleSet{}
	m.add("CreateServiceAccount", "创建云服务账号", "T1136.003", 65, "")
	m.add("CreateServiceAccountKey", "创建服务账号密钥", "T1098.001", 75, "")
	m.add("SetIamPolicy", "变更云 IAM 策略", "T1098.003", 70, "")
	m.add("UpdateSink DeleteSink", "变更或删除审计日志接收器", "T1562.008", 85, "")
	m.add("firewalls.insert firewalls.patch firewalls.update", "变更云防火墙规则", "T1562.007", 50, "network")
	m.add("storage.buckets.setIamPolicy", "变更对象存储 IAM 策略", "T1530", 65, "storage")
	m.add("compute.instances.setMetadata compute.projects.setCommonInstanceMetadata", "变更计算元数据（可能涉及 SSH 密钥，需核实）", "T1098.004", 40, "")
	return m
}()

var cloudAuditAzureRules = func() cloudAuditRuleSet {
	m := cloudAuditRuleSet{}
	m.add("Microsoft.Authorization/roleAssignments/write", "变更云角色分配", "T1098.003", 70, "")
	m.add("Microsoft.Insights/diagnosticSettings/delete", "删除云诊断设置", "T1562.008", 85, "")
	m.add("Microsoft.Network/networkSecurityGroups/securityRules/write", "变更网络安全组规则", "T1562.007", 50, "")
	m.add("Microsoft.Storage/storageAccounts/listKeys/action", "读取存储账户访问密钥", "T1552.001", 75, "")
	m.add("Microsoft.Compute/virtualMachines/runCommand/action", "在云实例执行命令", "T1651", 75, "")
	m.add("Microsoft.Automation/automationAccounts/runbooks/write", "创建或变更自动化 Runbook", "T1651", 75, "")
	m.add("servicePrincipals/addPassword Microsoft.Graph/servicePrincipals/addPassword", "为服务主体添加密码", "T1098.001", 75, "")
	return m
}()

func cloudAuditGCPRule(name string, payload cloudAuditObject) (cloudAuditRule, bool) {
	method := strings.ToLower(name)
	method = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(method, "v1."), "beta."), "alpha.")
	if strings.HasPrefix(method, "compute.firewalls.") {
		method = strings.TrimPrefix(method, "compute.")
	}
	rule, ok := cloudAuditGCPRules[method]
	if !ok {
		rule, ok = cloudAuditGCPRules[method[strings.LastIndexByte(method, '.')+1:]]
	}
	if ok && rule.technique == "T1098.004" {
		request := payload.object("request")
		items := request.field("items")
		if metadata := request.object("metadata", "metadataResource"); metadata != nil {
			items = metadata.field("items")
		}
		var entries []cloudAuditObject
		if json.Unmarshal(items, &entries) == nil {
			for _, entry := range entries {
				switch strings.ToLower(entry.text("key")) {
				case "ssh-keys", "sshkeys":
					rule.reason = "变更计算元数据中的 SSH 密钥"
					rule.score = 75
					return rule, true
				}
			}
		}
	}
	return rule, ok
}

type cloudAuditObject map[string]json.RawMessage

func (o cloudAuditObject) field(keys ...string) json.RawMessage {
	for _, key := range keys {
		if raw := o[key]; len(raw) > 0 && string(raw) != "null" {
			return raw
		}
		for k, raw := range o {
			if strings.EqualFold(strings.ReplaceAll(k, "_", ""), key) && len(raw) > 0 && string(raw) != "null" {
				return raw
			}
		}
	}
	return nil
}

func (o cloudAuditObject) text(keys ...string) string {
	for _, key := range keys {
		raw := o.field(key)
		if len(raw) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return strings.TrimSpace(s)
		}
		var n json.Number
		if json.Unmarshal(raw, &n) == nil && n != "" {
			return string(n)
		}
	}
	return ""
}

func (o cloudAuditObject) object(keys ...string) cloudAuditObject {
	var out cloudAuditObject
	_ = json.Unmarshal(o.field(keys...), &out)
	return out
}

func cloudAuditTime(s string) time.Time {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch len(s) {
		case 10:
			return time.Unix(n, 0)
		case 13:
			return time.UnixMilli(n)
		}
	}
	t, _ := shared.ParseFlexTime(s)
	return t
}

var cloudAuditPrincipal = regexp.MustCompile(`^[\pL\pN_.@:/+=,#-]{1,256}$`)
var cloudAuditErrorCode = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,79}$`)

func (o cloudAuditObject) principal() string {
	u := o.object("userIdentity", "user", "identity")
	for _, value := range []string{
		u.text("userName", "name", "principalName", "arn", "principalId", "accountId", "id", "type"),
		o.text("userName", "principal", "principalId", "operator", "user"),
	} {
		if v := cloudAuditSafeIdentifier(value); v != "" {
			return v
		}
	}
	return "-"
}

func cloudAuditSafeIdentifier(value string) string {
	if !cloudAuditPrincipal.MatchString(value) {
		return ""
	}
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '/' || r == ',' })
	for _, part := range parts {
		if shared.IsCloudAccessKey(part) {
			return ""
		}
	}
	return value
}

func (o cloudAuditObject) finding(rule cloudAuditRule, provider string, timestamp time.Time) model.EventLogItem {
	if provider == "" {
		service := strings.ToLower(o.text("eventSource"))
		switch {
		case strings.HasSuffix(service, ".amazonaws.com") || strings.HasSuffix(service, ".amazonaws.com.cn"):
			provider = "AWS CloudTrail"
		case len(o.field("traceName")) != 0:
			provider = "Huawei CTS"
		case len(o["EventName"]) != 0 || strings.HasSuffix(service, ".tencentcloudapi.com"):
			provider = "Tencent CloudAudit"
		default:
			provider = "Aliyun ActionTrail"
		}
	}
	principal := o.principal()
	sourceIP := o.text("sourceIPAddress", "sourceIp", "clientIp", "remoteIp")
	code := o.text("errorCode")
	requestFields := o
	var resource string
	var pending bool
	switch provider {
	case cloudAuditGCP:
		payload := o.object("protoPayload")
		principal = cloudAuditSafeIdentifier(payload.object("authenticationInfo").text("principalEmail"))
		sourceIP = payload.object("requestMetadata").text("callerIp")
		resource = payload.text("resourceName")
		if resource == "" {
			resource = o.object("resource").text("type")
		}
		if rawCode := payload.object("status").text("code"); rawCode != "" && rawCode != "0" {
			if grpcCode, err := strconv.ParseUint(rawCode, 10, 8); err == nil && grpcCode >= 1 && grpcCode <= 16 {
				code = "gRPC:" + strconv.FormatUint(grpcCode, 10)
			} else {
				code = "-"
			}
		}
		requestFields = payload
	case cloudAuditAzure:
		principal = cloudAuditSafeIdentifier(o.text("caller"))
		sourceIP = o.text("callerIpAddress", "callerIp", "clientIpAddress")
		if sourceIP == "" {
			sourceIP = o.object("httpRequest").text("clientIpAddress")
		}
		resource = o.text("resourceId")
		if resource == "" {
			resource = o.object("authorization").text("scope")
		}
		status := o.object("status").text("value")
		if status == "" {
			status = o.text("resultType", "status")
		}
		switch strings.ToLower(status) {
		case "failure", "failed", "denied", "forbidden", "unauthorized", "canceled", "cancelled":
			code = status
		case "start", "started", "accept", "accepted", "inprogress", "in progress":
			pending = true
		}
	}
	var risk shared.RiskAccumulator
	var outcome string
	if code != "" {
		outcome = "；结果: 尝试失败/被拒绝"
		if cloudAuditErrorCode.MatchString(code) && !shared.IsCloudAccessKey(code) {
			outcome += " (" + code + ")"
		}
		risk.Add(rule.score-25, "尝试失败/被拒绝："+rule.reason+"（"+rule.technique+"）")
	} else if pending {
		outcome = "；结果: 操作尚未确认完成"
		risk.Add(min(rule.score, shared.RiskHighMin-1), "操作尚未确认完成："+rule.reason+"（"+rule.technique+"）")
	} else {
		risk.Add(rule.score, rule.reason+"（"+rule.technique+"）")
		for _, key := range []string{"requestParameters", "request", "requestParams", "requestParam", "requestBody"} {
			if request := requestFields.field(key); len(request) != 0 {
				var value any
				if json.Unmarshal(request, &value) == nil && cloudAuditPublic(value, rule.exposure, false, 0) {
					if rule.exposure == "network" {
						risk.Add(25, "安全组规则包含 0.0.0.0/0 或 ::/0")
					} else {
						risk.Add(25, "对象存储请求包含公开访问授权")
					}
					break
				}
			}
		}
	}
	ip := "-"
	if addr := net.ParseIP(sourceIP); addr != nil {
		ip = addr.String()
	}
	if principal == "" {
		principal = "-"
	}
	target := ""
	if id := cloudAuditSafeIdentifier(resource); id != "" {
		target = "；资源: " + id
	}
	result := model.EventLogItem{
		Channel:  provider,
		Category: rule.event,
		Detail:   "事件: " + rule.event + "；主体: " + principal + "；来源 IP: " + ip + target + outcome,
	}
	if !timestamp.IsZero() {
		result.Time = timestamp.UTC().Format(time.RFC3339Nano)
	}
	result.RiskLevel, result.RiskScore, result.RiskReasons = risk.Result()
	return result
}

func cloudAuditRestrictedPrincipal(value any) bool {
	conditions, _ := value.(map[string]any)
	for operator, fields := range conditions {
		operator = strings.ToLower(operator)
		keys, _ := fields.(map[string]any)
		for key, raw := range keys {
			switch strings.ToLower(key) {
			case "aws:principalorgid", "aws:sourceaccount", "aws:sourcearn", "aws:sourcevpc", "aws:sourcevpce", "acs:sourcevpc":
				switch operator {
				case "stringequals", "stringlike", "arnequals", "arnlike":
					if cloudAuditFixedCondition(raw, false) {
						return true
					}
				}
			case "aws:sourceip", "acs:sourceip":
				if operator == "ipaddress" && cloudAuditFixedCondition(raw, true) {
					return true
				}
			}
		}
	}
	return false
}

func cloudAuditFixedCondition(raw any, ip bool) bool {
	values, ok := raw.([]any)
	if !ok {
		values = []any{raw}
	}
	for _, value := range values {
		s, ok := value.(string)
		s = strings.TrimSpace(s)
		if !ok || s == "" || strings.ContainsAny(s, "*?") || strings.Contains(s, "${") {
			return false
		}
		if ip && net.ParseIP(s) == nil {
			_, subnet, err := net.ParseCIDR(s)
			if err != nil {
				return false
			}
			ones, bits := subnet.Mask.Size()
			if bits == 32 && ones < 8 || bits == 128 && ones < 32 {
				return false
			}
		}
	}
	return len(values) != 0
}

func cloudAuditPublic(value any, exposure string, wildcardAllowed bool, depth int) bool {
	if exposure == "" || depth > 16 {
		return false
	}
	switch x := value.(type) {
	case map[string]any:
		restrictedPrincipal := false
		if exposure == "storage" {
			for k, v := range x {
				if effect, ok := v.(string); ok && strings.EqualFold(k, "effect") && strings.EqualFold(effect, "deny") {
					return false
				}
				if strings.EqualFold(k, "condition") && cloudAuditRestrictedPrincipal(v) {
					restrictedPrincipal = true
				}
			}
		}
		for k, v := range x {
			switch strings.ToLower(k) {
			case "principal":
				if restrictedPrincipal {
					continue
				}
				fallthrough
			case "grantee", "acl", "x-amz-acl", "x-oss-object-acl", "x-cos-acl", "x-obs-acl":
				if cloudAuditPublic(v, exposure, true, depth+1) {
					return true
				}
			case "notprincipal", "condition":
				continue
			default:
				if cloudAuditPublic(v, exposure, wildcardAllowed, depth+1) {
					return true
				}
			}
		}
	case []any:
		for _, v := range x {
			if cloudAuditPublic(v, exposure, wildcardAllowed, depth+1) {
				return true
			}
		}
	case string:
		x = strings.TrimSpace(x)
		lower := strings.ToLower(x)
		if exposure == "network" {
			if lower == "0.0.0.0/0" || lower == "::/0" {
				return true
			}
		} else {
			if lower == "public-read" || lower == "public-read-write" || lower == "allusers" ||
				strings.HasSuffix(lower, "/allusers") || wildcardAllowed && lower == "*" {
				return true
			}
		}
		if strings.HasPrefix(x, "{") || strings.HasPrefix(x, "[") {
			var nested any
			if json.Unmarshal([]byte(x), &nested) == nil {
				return cloudAuditPublic(nested, exposure, wildcardAllowed, depth+1)
			}
		}
	}
	return false
}
