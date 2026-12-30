package cloud

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	officeM365     = "M365 / Entra ID"
	officeFeishu   = "飞书 (Feishu)"
	officeDingTalk = "钉钉 (DingTalk)"
	officeWeCom    = "企业微信 (WeCom)"
)

type officeOutcome uint8

const (
	officeUnknown officeOutcome = iota
	officeSuccess
	officeFailure
	officeInterrupted
)

type officeEvent struct {
	provider, tenant, account, country string
	action                             string
	at                                 time.Time
	ip                                 netip.Addr
	signIn, download                   bool
	passwordFailure                    bool
	outcome                            officeOutcome
}

func officeKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '_', '.', '/', '(', ')':
			return -1
		default:
			return r
		}
	}, strings.ToLower(strings.TrimSpace(s)))
}

func officeProvider(s string) string {
	switch officeKey(s) {
	case "m365", "m365entraid", "microsoft365", "office365", "microsoftgraph", "entraid", "entra", "azuread", "purview", "exchange", "exchangeonline", "sharepoint", "onedrive":
		return officeM365
	case "飞书", "飞书feishu", "feishu", "lark":
		return officeFeishu
	case "钉钉", "钉钉dingtalk", "dingtalk":
		return officeDingTalk
	case "企业微信", "企业微信wecom", "wecom", "wechatwork", "workweixin", "wework":
		return officeWeCom
	}
	return ""
}

func officeEventName(o cloudAuditObject) string {
	return o.text("activityDisplayName", "operation", "operations", "eventName", "eventType", "action", "actionType", "opType", "event", "eventKey", "operationType", "logType")
}

func officeGraphSignIn(o cloudAuditObject) bool {
	return o.field("createdDateTime") != nil && (o.field("userPrincipalName") != nil ||
		o.field("userName") != nil && o.field("ipAddress", "errorCode", "clientAppUsed") != nil)
}

func officeIdentifier(s string) string {
	if !cloudAuditPrincipal.MatchString(s) {
		return ""
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '/' || r == ',' }) {
		if shared.IsCloudAccessKey(part) {
			return ""
		}
	}
	return strings.Clone(s)
}

func officeTargetTenant(o cloudAuditObject) string {
	return officeIdentifier(o.text("tenantId", "resourceTenantId", "Resource tenant ID", "organizationId",
		"tenantKey", "operatorTenant", "corpId"))
}

func officeTenant(o cloudAuditObject, exportTenant string) string {
	if tenant := officeTargetTenant(o); tenant != "" {
		return tenant
	}
	if exportTenant != "" {
		return exportTenant
	}
	return officeIdentifier(o.text("homeTenantId", "Home tenant ID"))
}

func officeWeComNumeric(o cloudAuditObject) bool {
	return o.field("operType") != nil && o.field("userid") != nil && o.field("time") != nil
}

func officeWeComAction(o cloudAuditObject) string {
	if detail := o.text("detailType"); detail != "" {
		switch detail {
		case "4":
			return "changepassword"
		case "5":
			return "addadmin"
		case "7", "34", "35", "36", "37":
			return "changeadminrole"
		case "23":
			return "loginsuccess"
		case "26", "42", "45":
			return "installthirdapp"
		case "30":
			return "exportaddressbook"
		case "59":
			return "grantappauth"
		}
	} else {
		switch o.text("operType") {
		case "4", "13":
			return "loginsuccess"
		}
	}
	return "wecomoperation"
}

func parseOfficeEvent(o cloudAuditObject, ctx officeExportContext) (officeEvent, bool) {
	hint := ctx.provider
	action := officeKey(officeEventName(o))
	graphSignIn := action == "" && officeGraphSignIn(o)
	if action == "" && officeWeComNumeric(o) {
		action, hint = officeWeComAction(o), officeWeCom
	}
	if action == "" && !graphSignIn {
		return officeEvent{}, false
	}
	provider := officeProvider(o.text("provider", "platform", "vendor", "workload"))
	if provider == "" {
		switch {
		case graphSignIn || o.field("activityDisplayName", "creationTime", "userPrincipalName") != nil:
			provider = officeM365
		case hint != "":
			provider = hint
		case o.field("corpId") != nil && o.field("staffId", "dingId") != nil:
			provider = officeDingTalk
		case o.field("gmtCreate") != nil && o.field("bizId", "operateModule") != nil:
			provider = officeDingTalk
		case o.field("wecomUserId", "wwUserId", "operatorUserid") != nil:
			provider = officeWeCom
		case o.field("openId", "tenantKey", "operatorTenant") != nil:
			provider = officeFeishu
		default:
			provider = officeRules[action].provider
		}
	}
	if provider == "" {
		return officeEvent{}, false
	}
	var actor cloudAuditObject
	for _, key := range []string{"operator", "actor", "user", "initiatedBy"} {
		if actor = o.object(key); actor != nil {
			break
		}
	}
	if user := actor.object("user"); user != nil {
		actor = user
	}
	account := o.text("userPrincipalName", "account", "userName", "userId", "userIds", "operatorId", "operatorUserid", "operatorValue",
		"staffId", "empId", "openId", "wecomUserId", "wwUserId", "userKey", "actorId", "operator", "user", "dingTalkId")
	if account == "" {
		account = actor.text("userPrincipalName", "account", "userId", "userName", "openId", "staffId", "id")
	}
	ipText := o.text("ipAddress", "clientIP", "actorIpAddress", "sourceIP", "sourceIPAddress", "remoteIP", "loginIP", "operatorIP", "ip")
	if ipText == "" {
		ipText = actor.text("ipAddress", "ip")
	}
	if ipText == "" && provider == officeFeishu {
		context := o.object("auditContext")
		for _, device := range []string{"webContext", "pcContext", "iosContext", "androidContext", "appContext", "mobileContext"} {
			if ipText = context.object(device).text("ip"); ipText != "" {
				break
			}
		}
	}
	ip, err := netip.ParseAddr(ipText)
	if err != nil {
		if addr, err := netip.ParseAddrPort(ipText); err == nil {
			ip = addr.Addr()
		}
	}
	ip = ip.Unmap().WithZone("")
	country := o.text("countryOrRegion", "countryCode", "country", "loginCountry")
	if country == "" {
		country = o.object("location", "geo", "geoLocation").text("countryOrRegion", "countryCode", "country")
	}
	if country == "" && provider == officeM365 {
		loc := strings.Split(o.text("location"), ",")
		if last := strings.TrimSpace(loc[len(loc)-1]); len(loc) >= 3 && len(last) == 2 {
			country = last
		}
	}
	if len(country) > 128 {
		country = ""
	}
	country = strings.Clone(strings.ToUpper(country))
	switch country {
	case "-", "UNKNOWN", "N/A", "UNSPECIFIED":
		country = ""
	}
	timeText := o.text("createdDateTime", "activityDateTime", "creationTime", "creationDate", "eventTime", "logTime", "operationTime", "actionTime", "occurTime", "loginTime", "timestamp", "time", "createTime", "gmtCreate")
	timestamp := cloudAuditTime(timeText)
	if timestamp.IsZero() && provider == officeM365 && timeText != "" {
		for _, layout := range []string{"1/2/2006 3:04:05 PM", "1/2/2006 15:04:05"} {
			if t, err := time.Parse(layout, timeText); err == nil {
				timestamp = t
				break
			}
		}
	}
	signIn, inferred := officeSignIn(action)
	code := officeErrorCode(o)
	outcome := officeEventOutcome(o, code)
	if inferred == officeFailure && outcome != officeInterrupted || outcome == officeUnknown {
		outcome = inferred
	}
	if provider == officeFeishu && signIn && outcome == officeUnknown {
		outcome = officeFeishuOutcome(o)
	}
	if provider == officeDingTalk {
		switch action {
		case "2", "12", "下载文件", "导出文档":
			action = "dingdrivedownload"
		case "5", "创建外链分享":
			action = "fileexternalshare"
		}
	}
	return officeEvent{
		provider: provider, tenant: officeTenant(o, ctx.tenant),
		account: officeIdentifier(account), country: country, action: action, at: timestamp, ip: ip,
		signIn: signIn || graphSignIn, outcome: outcome,
		passwordFailure: outcome == officeFailure && (provider != officeM365 || officePasswordError(code)),
		download:        officeDownloads[action] && outcome != officeFailure && outcome != officeInterrupted,
	}, true
}

func officeSignIn(action string) (bool, officeOutcome) {
	switch action {
	case "login", "signin", "userlogin", "usersignin", "accountlogin", "loginlog":
		return true, officeUnknown
	case "userloggedin", "loginsuccess", "signinsuccess", "userloginsuccess":
		return true, officeSuccess
	case "userloginfailed", "loginfail", "loginfailed", "loginfailure", "signinfail", "signinfailed", "signinfailure", "accountloginfailed":
		return true, officeFailure
	}
	return false, officeUnknown
}

func officeErrorCode(o cloudAuditObject) string {
	for _, obj := range []cloudAuditObject{o.object("status"), o.object("result"), o} {
		if code := obj.text("errorCode", "errCode", "resultCode", "errorNumber", "signInErrorCode"); code != "" {
			return strings.TrimPrefix(strings.ToLower(code), "aadsts")
		}
	}
	return ""
}

func officePasswordError(code string) bool {
	switch code {
	case "", "0", "50056", "50064", "50126":
		return true
	default:
		n, err := strconv.ParseInt(code, 10, 64)
		return err != nil || n > 0 && n < 10000
	}
}

func officeEventOutcome(o cloudAuditObject, code string) officeOutcome {
	switch code {
	case "50072", "50074", "50076", "50078", "50079", "500121", "50140", "50158", "interrupt", "interrupted", "mfa":
		return officeInterrupted
	}
	for _, s := range []string{
		o.text("resultStatus", "result", "status", "outcome", "loginStatus", "loginResult"),
		o.object("status", "result").text("status", "result", "outcome"),
		o.text("success", "isSuccess"),
		string(o.field("success", "isSuccess")),
	} {
		switch officeKey(s) {
		case "interrupt", "interrupted", "mfa", "mfarequired", "challenge", "challengerequired":
			return officeInterrupted
		case "success", "succeeded", "successful", "ok", "true", "0", "成功":
			if code == "" {
				return officeSuccess
			}
		case "fail", "failed", "failure", "denied", "blocked", "false", "失败", "拒绝":
			if code == "" {
				return officeFailure
			}
		}
	}
	if code != "" {
		if n, err := strconv.ParseInt(code, 10, 64); err == nil && n == 0 {
			return officeSuccess
		}
		return officeFailure
	}
	return officeUnknown
}

func officeFeishuOutcome(o cloudAuditObject) officeOutcome {
	var drawers []cloudAuditObject
	_ = json.Unmarshal(o.object("commonDrawers").field("commonDrawInfoList"), &drawers)
	for _, item := range drawers {
		switch officeKey(item.text("infoKey")) {
		case "ccmopstatus", "loginstatus", "loginresult":
			return officeEventOutcome(cloudAuditObject{"result": item.field("infoVal")}, "")
		}
	}
	return officeUnknown
}

type officeRule struct {
	name, provider, reason, technique string
	score                             int
}

var officeRules = func() map[string]officeRule {
	rules := make(map[string]officeRule)
	add := func(provider string, score int, technique, reason, names string) {
		for _, name := range strings.Split(names, "|") {
			rules[officeKey(name)] = officeRule{name, provider, reason, technique, score}
		}
	}
	add(officeM365, 70, "T1556.006", "多因素认证或安全信息变更",
		"Disable Strong Authentication|Delete authentication method|Admin deleted security info|User deleted security info|Require re-register multifactor authentication|Reset strong authentication")
	add("", 70, "T1556.006", "多因素认证或安全信息变更",
		"disable_mfa|delete_mfa|unbind_mfa|reset_mfa|disable_2fa|delete_security_info|unbind_security_info|reset_security_info|disable_security_info")
	add(officeM365, 45, "T1098.001", "重置或更改密码", "Reset user password|Change user password")
	add("", 45, "T1098.001", "重置或更改密码", "reset_password|change_password")
	add(officeM365, 70, "T1098.001", "添加或变更应用凭据",
		"Add service principal credentials|Update application - Certificates and secrets management")
	add("", 70, "T1098.001", "添加或变更应用凭据", "modify_app_secret|create_app_secret")
	add(officeWeCom, 65, "T1098.001", "读取企业应用密钥", "get_corp_secret")
	add(officeM365, 55, "T1528", "OAuth 应用授权或安装",
		"Consent to application|Add OAuth2PermissionGrant|Add delegated permission grant|Add application")
	add(officeM365, 60, "T1098.003", "分配应用服务主体角色", "Add app role assignment to service principal")
	add(officeFeishu, 55, "T1528", "应用授权、安装或创建机器人",
		"app_authorize|oauth_authorize|install_app|grant_app_permission|add_app_permission")
	add(officeDingTalk, 55, "T1528", "应用授权、安装或创建机器人",
		"oauth_grant|app_auth|install_microapp|add_app_scope|create_custom_robot|add_webhook")
	add(officeWeCom, 55, "T1528", "应用授权、安装或创建机器人",
		"install_third_app|auth_third_app|grant_app_auth|add_group_robot")
	add("", 55, "T1528", "创建 Webhook", "create_webhook")
	add(officeM365, 70, "T1114.003", "邮箱规则、转发或委托变更",
		"New-InboxRule|Set-InboxRule|Set-Mailbox|Add-MailboxPermission|Add-MailboxFolderPermission|New-TransportRule")
	add(officeFeishu, 70, "T1114.003", "邮箱规则或转发变更", "mail_forward_rule|set_mail_forward")
	add(officeDingTalk, 70, "T1114.003", "邮箱规则或转发变更", "mail_auto_forward|set_inbox_rule")
	add(officeWeCom, 70, "T1114.003", "邮箱规则或转发变更", "exmail_set_forward|exmail_inbox_rule")
	add(officeM365, 70, "T1098.003", "新增管理员或变更角色", "Add member to role|Add-RoleGroupMember")
	add(officeM365, 50, "T1098.003", "新增账号，建议核实授权", "Add user")
	add(officeFeishu, 70, "T1098.003", "新增管理员或变更角色", "grant_admin_role|update_role_member")
	add(officeDingTalk, 70, "T1098.003", "新增管理员或变更角色", "add_sub_admin|grant_admin|change_main_admin")
	add(officeWeCom, 70, "T1098.003", "新增管理员或变更角色", "set_super_admin|change_admin_role")
	add("", 70, "T1098.003", "新增管理员或变更角色", "add_admin")
	add(officeM365, 70, "T1530", "创建匿名链接或对外分享", "AnonymousLinkCreated|SharingSet")
	add(officeFeishu, 70, "T1530", "对外分享文件", "set_external_share|share_to_external")
	add(officeDingTalk, 70, "T1530", "对外分享文件", "file_external_share")
	add(officeWeCom, 70, "T1530", "对外分享文件", "wedrive_share_external")
	add(officeFeishu, 70, "T1213", "导出通讯录或审计数据", "export_contacts|export_audit_log")
	add(officeDingTalk, 70, "T1213", "导出通讯录", "export_org_contacts")
	add(officeWeCom, 70, "T1213", "导出通讯录或会话数据", "export_address_book|export_member_list|export_chat_archive")
	add(officeM365, 75, "T1562.008", "变更条件访问策略", "Delete conditional access policy|Update conditional access policy")
	add(officeFeishu, 75, "T1562.008", "变更安全策略或关闭审计", "modify_security_policy|disable_audit_log")
	add(officeDingTalk, 75, "T1562.008", "关闭水印", "disable_watermark")
	add(officeWeCom, 75, "T1562.008", "关闭审计", "disable_audit")
	add("", 75, "T1562.008", "变更 IP 白名单", "modify_ip_whitelist")
	add(officeM365, 20, "", "会话吊销：遏制操作记录", "Revoke-UserAllRefreshTokens|Update StsRefreshTokenValidFrom|SignInSessionsRevoked")
	add("", 20, "", "会话吊销：遏制操作记录", "revoke_session|force_logout|kick_out_user")
	add(officeM365, 0, "", "", "FileDownloaded|FileSyncDownloadedFull|UserLoggedIn|UserLoginFailed")
	add(officeFeishu, 0, "", "", "doc_download|drive_file_download")
	add(officeDingTalk, 0, "", "", "dingdrive_download|space_file_download")
	add(officeWeCom, 0, "", "", "wedrive_download")
	return rules
}()

var officeDownloads = map[string]bool{
	"filedownloaded": true, "filesyncdownloadedfull": true, "docdownload": true,
	"drivefiledownload": true, "dingdrivedownload": true, "spacefiledownload": true, "wedrivedownload": true,
	"spacedownloadfile": true, "spacedownloadhistory": true,
}

var officeBroadScopes = map[string]bool{
	"mail.read": true, "mail.readwrite": true, "mail.send": true, "files.read.all": true,
	"directory.readwrite.all": true, "rolemanagement.readwrite.directory": true, "offline_access": true,
	"contact:user": true, "drive:drive": true, "im:message": true, "all_permissions": true,
}

func officeFieldMatches(o cloudAuditObject, keys []string, matches func(string) bool) bool {
	selected := func(key string) bool {
		for _, k := range keys {
			if officeKey(key) == k {
				return true
			}
		}
		return false
	}
	var visit func(any, bool, int) bool
	visit = func(value any, active bool, depth int) bool {
		if depth > 12 {
			return false
		}
		switch v := value.(type) {
		case string:
			if active && matches(v) {
				return true
			}
			v = strings.TrimSpace(v)
			if len(v) > 0 && (v[0] == '{' || v[0] == '[' || v[0] == '"') {
				var nested any
				return json.Unmarshal([]byte(v), &nested) == nil && visit(nested, active, depth+1)
			}
		case bool:
			return active && matches(strconv.FormatBool(v))
		case []any:
			for _, child := range v {
				if visit(child, active, depth+1) {
					return true
				}
			}
		case map[string]any:
			named := false
			for key, child := range v {
				if s, ok := child.(string); ok && (officeKey(key) == "name" || officeKey(key) == "displayname") && selected(s) {
					named = true
				}
			}
			for key, child := range v {
				k := officeKey(key)
				if visit(child, selected(key) || (active || named) && (k == "value" || k == "newvalue"), depth+1) {
					return true
				}
			}
		}
		return false
	}
	for k, raw := range o {
		switch officeKey(k) {
		case "parameters", "modifiedproperties", "targetresources", "additionaldetails", "eventdetail", "details", "request", "requestparameters", "permissiongrant":
		default:
			if !selected(k) {
				continue
			}
		}
		var value any
		if json.Unmarshal(raw, &value) == nil && visit(value, selected(k), 0) {
			return true
		}
	}
	return false
}

func officeHasBroadScope(o cloudAuditObject) bool {
	return officeFieldMatches(o, []string{"scope", "scopes", "permissions", "permissionscope", "grantedscope", "grantedscopes", "consentactionpermissions", "approlevalue"}, func(s string) bool {
		for _, token := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == ':')
		}) {
			if officeBroadScopes[token] {
				return true
			}
		}
		return false
	})
}

func (e officeEvent) finding(category string, score int, technique, reason, evidence string) model.EventLogItem {
	var risk shared.RiskAccumulator
	if technique != "" {
		reason += "（" + technique + "）"
	}
	risk.Add(score, reason)
	item := model.EventLogItem{Channel: e.provider, Category: category, Detail: category}
	if e.account != "" {
		item.Detail += "；主体: " + e.account
	}
	if e.ip.IsValid() {
		item.Detail += "；来源 IP: " + e.ip.String()
	}
	if evidence != "" {
		item.Detail += "；" + evidence
	}
	if !e.at.IsZero() {
		item.Time = e.at.UTC().Format(time.RFC3339Nano)
	}
	item.RiskLevel, item.RiskScore, item.RiskReasons = risk.Result()
	return item
}

func applyOfficeRules(o cloudAuditObject, e officeEvent, emit func(model.EventLogItem)) {
	if rule := officeRules[e.action]; rule.score != 0 {
		switch e.action {
		case "setmailbox":
			if !officeFieldMatches(o, []string{"forwardingaddress", "forwardingsmtpaddress", "forwardto", "redirectto"}, func(s string) bool {
				switch strings.ToLower(strings.TrimSpace(s)) {
				case "", "null", "none", "false":
					return false
				}
				return true
			}) {
				return
			}
		case "sharingset":
			if !officeFieldMatches(o, []string{"external", "isexternal", "isexternalsharing", "targetuserorgrouptype", "sharingtype", "userscope"}, func(s string) bool {
				switch officeKey(s) {
				case "true", "external", "guest", "anonymous":
					return true
				}
				return false
			}) {
				return
			}
		}
		score, reason, evidence := rule.score, rule.reason, ""
		if (rule.technique == "T1528" || e.action == "addapproleassignmenttoserviceprincipal") && officeHasBroadScope(o) {
			score += 20
			reason += "；包含高权限或广泛授权范围"
		}
		if e.outcome == officeFailure && score > 20 {
			score -= 25
			evidence = "尝试失败或被拒绝"
		}
		emit(e.finding(rule.name, score, rule.technique, reason, evidence))
	}
	if !e.signIn {
		return
	}
	state := officeKey(o.text("riskState"))
	during, aggregate := officeKey(o.text("riskLevelDuringSignIn")), officeKey(o.text("riskLevelAggregated"))
	switch {
	case state == "confirmedcompromised" || during == "high" || aggregate == "high":
		emit(e.finding("风险登录", 80, "T1078.004", "身份平台报告高风险或账号已受损", ""))
	case state == "atrisk" || during == "medium" || aggregate == "medium":
		emit(e.finding("风险登录", 60, "T1078.004", "身份平台报告登录风险", ""))
	}
	switch officeKey(o.text("clientAppUsed", "clientApp", "authProtocol", "protocol")) {
	case "pop", "pop3", "imap", "imap4", "smtp", "authenticatedsmtp", "exchangeactivesync":
		score := 60
		if e.outcome == officeFailure {
			score = 35
		}
		emit(e.finding("旧式身份验证", score, "T1078.004", "登录使用旧式身份验证客户端或协议", ""))
	}
	switch officeKey(o.text("conditionalAccessStatus", "conditionalAccessResult")) {
	case "failure", "failed", "blocked":
		emit(e.finding("条件访问失败", 45, "T1078.004", "登录未通过条件访问策略", ""))
	case "bypass", "bypassed":
		emit(e.finding("条件访问绕过", 75, "T1078.004", "日志报告条件访问被绕过", ""))
	}
}

type officeIPKey struct {
	provider, tenant string
	ip               netip.Addr
}

type officeAccountKey struct {
	provider, tenant, account string
}

type officeLoginKey struct {
	account officeAccountKey
	ip      netip.Addr
}

func (a *officeAudit) correlate() {
	sort.SliceStable(a.activity, func(i, j int) bool { return a.activity[i].at.Before(a.activity[j].at) })
	type sourceFailures struct {
		count    int
		accounts map[string]bool
		last     officeEvent
	}
	type accountFailures struct {
		count     int
		dated     int
		last      officeEvent
		followed  officeEvent
		prior     int
		priorLast officeEvent
	}
	type downloads struct {
		times []time.Time
		start int
		found bool
	}
	sources := make(map[officeIPKey]*sourceFailures)
	logins := make(map[officeLoginKey]*accountFailures)
	lastCountry := make(map[officeAccountKey]officeEvent)
	travelReported := make(map[officeAccountKey]bool)
	files := make(map[officeAccountKey]*downloads)
	var sourceOrder []officeIPKey
	var loginOrder []officeLoginKey
	for _, e := range a.activity {
		if shared.ScanAborted() {
			return
		}
		if e.account == "" {
			continue
		}
		account := e.account
		if e.provider == officeM365 {
			account = strings.ToLower(account)
		}
		ak := officeAccountKey{e.provider, e.tenant, account}
		if e.signIn && e.ip.IsValid() {
			lk := officeLoginKey{ak, e.ip}
			if e.passwordFailure {
				ik := officeIPKey{e.provider, e.tenant, e.ip}
				s := sources[ik]
				if s == nil {
					s = &sourceFailures{accounts: make(map[string]bool)}
					sources[ik] = s
					sourceOrder = append(sourceOrder, ik)
				}
				s.count++
				s.accounts[account] = true
				s.last = e
				l := logins[lk]
				if l == nil {
					l = &accountFailures{}
					logins[lk] = l
					loginOrder = append(loginOrder, lk)
				}
				if !e.at.IsZero() {
					if e.at.After(l.last.at) {
						l.prior, l.priorLast = l.dated, l.last
					}
					l.dated++
				}
				l.count++
				l.last = e
			} else if l := logins[lk]; e.outcome == officeSuccess && !e.at.IsZero() && l != nil && l.followed.at.IsZero() &&
				(l.dated >= 10 && e.at.After(l.last.at) ||
					l.prior >= 10 && !l.priorLast.at.IsZero() && e.at.After(l.priorLast.at)) {
				l.followed = e
			}
		}
		if e.at.IsZero() {
			continue
		}
		if e.signIn && e.outcome == officeSuccess && e.country != "" && !travelReported[ak] {
			prev := lastCountry[ak]
			if prev.country != "" && prev.country != e.country && e.at.Sub(prev.at) <= 2*time.Hour {
				a.add(e.finding("短时跨国登录", 75, "T1078.004", "同一账号在 2 小时内从不同国家或地区成功登录", "请核实 VPN、代理或地理定位误差"))
				travelReported[ak] = true
			}
			lastCountry[ak] = e
		}
		if e.download {
			d := files[ak]
			if d == nil {
				d = &downloads{}
				files[ak] = d
			}
			if !d.found {
				d.times = append(d.times, e.at)
				for e.at.Sub(d.times[d.start]) > time.Hour {
					d.start++
				}
				if len(d.times)-d.start >= 20 {
					a.add(e.finding("批量文件下载", 75, "T1530", "同一账号在 1 小时内下载至少 20 次", ""))
					d.found = true
				}
			}
		}
	}
	for _, key := range sourceOrder {
		if shared.ScanAborted() {
			return
		}
		s := sources[key]
		if s.count >= 5 && len(s.accounts) >= 3 {
			s.last.account = ""
			a.add(s.last.finding("密码喷洒", 75, "T1110.003", "同一 IP 针对多个账号登录失败",
				fmt.Sprintf("%d 次失败，涉及 %d 个账号", s.count, len(s.accounts))))
		}
	}
	for _, key := range loginOrder {
		if shared.ScanAborted() {
			return
		}
		l := logins[key]
		switch {
		case !l.followed.at.IsZero():
			a.add(l.followed.finding("账号暴力破解", 85, "T1110.001", "同一 IP 对同一账号多次登录失败后成功登录", ""))
		case l.count >= 10:
			a.add(l.last.finding("账号暴力破解", 65, "T1110.001", "同一 IP 对同一账号多次登录失败", fmt.Sprintf("%d 次失败", l.count)))
		}
	}
}
