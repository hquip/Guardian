package cloud

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func officeCSV(t *testing.T, dir, name string, rows ...[]string) string {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf")
	if err := csv.NewWriter(&buf).WriteAll(rows); err != nil {
		t.Fatal(err)
	}
	return putCloudAuditTestFile(t, dir, name, buf.String())
}

func trackedOfficeAudit(path string, days int) ([]model.EventLogItem, []model.SourceStatus) {
	st := model.NewSourceTracker()
	var items []model.EventLogItem
	shared.WithSourceTracker(st, func() { items = CollectOfficeAudit(path, days) })
	return items, st.List()
}

func TestOfficeAuditProviderExports(t *testing.T) {
	dir := t.TempDir()
	gzip := putCloudAuditTestFile(t, dir, "entra.json.gz", `{"value":[
		{"userPrincipalName":"operator@example.test","createdDateTime":"2025-01-10T10:11:12Z","ipAddress":"192.0.2.9","riskLevelAggregated":"high","status":{"errorCode":0}},
		{"activityDisplayName":"Consent to application","activityDateTime":"2025-01-10T10:11:12Z","initiatedBy":{"user":{"userPrincipalName":"admin@example.test"}},
		 "targetResources":[{"modifiedProperties":[{"displayName":"ConsentAction.Permissions","newValue":"[{Scope: Mail.Read offline_access}]"}]}]},
		{"activityDisplayName":"Delete authentication method"},
		{"activityDisplayName":"Add member to role"},
		{"activityDisplayName":"Update conditional access policy"},
		{"activityDisplayName":"Add service principal credentials","request":{"secret":"NeverPrintThisExampleSecret"}}
	]}`)
	purviewJSON := putCloudAuditTestFile(t, dir, "purview.json", `[{"CreationDate":"01/10/2025 10:11:12 AM","AuditData":"{\"Operation\":\"New-InboxRule\",\"UserId\":\"mail@example.test\"}"},
		{"AuditData":{"Operation":"SharingSet","TargetUserOrGroupType":"Guest","Workload":"SharePoint"}}]`)
	purviewCSV := officeCSV(t, dir, "purview.csv", []string{"CreationDate", "Operation", "AuditData"},
		[]string{"2025-01-10T10:11:12Z", "Set-Mailbox", `{"UserId":"mail@example.test","Parameters":[{"Name":"ForwardingSmtpAddress","Value":"audit@example.test"}]}`})
	feishu := putCloudAuditTestFile(t, dir, "feishu.jsonl", `{"data":{"items":[{"event_name":"grant_app_permission","scopes":["im:message"],"operator":{"open_id":"ou_example"}}]}}
{"event":"mail_forward_rule"}
{"events":[{"action":"disable_mfa"}]}`)
	ding := putCloudAuditTestFile(t, dir, "dingtalk.json", `{"result":{"list":[{"action":"create_custom_robot"},{"operation":"export_org_contacts"},{"action":"disable_watermark"},{"action":"modify_app_secret"}]}}`)
	wecom := putCloudAuditTestFile(t, dir, "wecom.json", `{"record_list":[{"operation":"set_super_admin"},{"operation":"get_corp_secret"},{"event_name":"force_logout"}]}`)
	wecomCSV := officeCSV(t, dir, "wecom.csv", []string{"event_type", "provider", "operator_userid"},
		[]string{"export_address_book", "WeCom", "administrator"}, []string{"grant_app_auth", "WeCom", "administrator"})

	items, statuses := trackedOfficeAudit(dir, 0)
	want := map[string]struct {
		channel string
		score   int
	}{
		"风险登录": {officeM365, 80}, "Consent to application": {officeM365, 75},
		"Delete authentication method": {officeM365, 70}, "Add member to role": {officeM365, 70},
		"Update conditional access policy": {officeM365, 75}, "Add service principal credentials": {officeM365, 70},
		"New-InboxRule": {officeM365, 70}, "SharingSet": {officeM365, 70}, "Set-Mailbox": {officeM365, 70},
		"grant_app_permission": {officeFeishu, 75}, "mail_forward_rule": {officeFeishu, 70}, "disable_mfa": {officeFeishu, 70},
		"create_custom_robot": {officeDingTalk, 55}, "export_org_contacts": {officeDingTalk, 70},
		"disable_watermark": {officeDingTalk, 75}, "modify_app_secret": {officeDingTalk, 70},
		"set_super_admin": {officeWeCom, 70}, "get_corp_secret": {officeWeCom, 65}, "force_logout": {officeWeCom, 20},
		"export_address_book": {officeWeCom, 70}, "grant_app_auth": {officeWeCom, 55},
	}
	for _, item := range items {
		expected, ok := want[item.Category]
		if !ok || item.Channel != expected.channel || item.RiskScore != expected.score {
			t.Fatalf("unexpected office finding: %+v", item)
		}
		if item.Category == "force_logout" {
			if item.RiskLevel != model.RiskLow {
				t.Errorf("revocation should be low risk: %+v", item)
			}
		} else if !strings.Contains(strings.Join(item.RiskReasons, " "), "T1") {
			t.Errorf("missing technique: %+v", item)
		}
		if item.Category == "New-InboxRule" && (item.Time != "2025-01-10T10:11:12Z" || !strings.Contains(item.Detail, "mail@example.test")) {
			t.Errorf("missing merged Purview evidence: %+v", item)
		}
		delete(want, item.Category)
	}
	if len(want) != 0 {
		t.Fatalf("missing office findings: %v", want)
	}
	data, _ := json.Marshal(items)
	if bytes.Contains(data, []byte("NeverPrintThisExampleSecret")) || bytes.Contains(data, []byte("audit@example.test")) {
		t.Fatal("raw request payload leaked")
	}
	reads := make(map[string]bool)
	for _, s := range statuses {
		if s.Dimension == model.DimLogAudit && s.Part == PartOfficeAudit && s.Status == model.SourceRead {
			reads[s.Source] = true
		}
	}
	for _, path := range []string{dir, gzip, purviewJSON, purviewCSV, feishu, ding, wecom, wecomCSV} {
		if !reads[path] {
			t.Errorf("missing read status for %s: %+v", path, statuses)
		}
	}
}

func TestOfficeAuditSignInSignals(t *testing.T) {
	path := officeCSV(t, t.TempDir(), "entra.csv", []string{"Date (UTC)", "Username", "IP address", "Sign-in error code", "Client app", "Conditional Access", "Risk state"},
		[]string{"2025-01-10T10:11:12Z", "user@example.test", "192.0.2.9", "50053", "IMAP4", "Failure", "atRisk"},
		[]string{"2025-01-10T10:12:12Z", "user@example.test", "192.0.2.9", "0", "Browser", "bypassed", "none"})
	findings := CollectOfficeAudit(path, 0)
	want := map[string]int{"风险登录": 60, "旧式身份验证": 35, "条件访问失败": 45, "条件访问绕过": 75}
	for _, f := range findings {
		if want[f.Category] != f.RiskScore || f.Channel != officeM365 {
			t.Fatalf("unexpected sign-in finding: %+v", f)
		}
		delete(want, f.Category)
	}
	if len(want) != 0 {
		t.Errorf("missing sign-in findings: %v", want)
	}
}

func TestOfficeAuditBehaviorAcrossExports(t *testing.T) {
	var first, second []string
	start := time.Now().UTC().Add(-3 * time.Hour).Truncate(time.Second)
	login := func(offset time.Duration, tenant, user, ip, country string, errorCode int) string {
		return fmt.Sprintf(`{"userPrincipalName":%q,"tenantId":%q,"createdDateTime":%q,"ipAddress":%q,"location":{"countryOrRegion":%q},"status":{"errorCode":%d}}`,
			user, tenant, start.Add(offset).Format(time.RFC3339), ip, country, errorCode)
	}
	first = append(first, login(0, "tenant", "visitor", "192.0.2.2", "US", 0))
	for i := range 5 {
		event := login(time.Duration(i)*time.Minute, "tenant", fmt.Sprintf("spray%d", i%3), "192.0.2.3", "", 50126)
		if i < 3 {
			first = append(first, event)
		} else {
			second = append(second, event)
		}
	}
	for i := range 10 {
		first = append(first, login(time.Duration(i)*time.Minute, "tenant", "TARGET", "192.0.2.4", "", 50126))
		first = append(first, login(time.Duration(i)*time.Minute, "tenant", "failure-only", "192.0.2.5", "", 50126))
	}
	second = append(second, login(10*time.Minute, "tenant", "target", "192.0.2.4", "US", 0),
		login(9*time.Minute, "tenant", "failure-only", "192.0.2.5", "US", 0),
		login(2*time.Hour, "tenant", "visitor", "192.0.2.8", "JP", 0))
	for i := range 20 {
		second = append(second, fmt.Sprintf(`{"event":"doc_download","user_id":"download-user","event_time":%q}`, start.Add(time.Duration(i)*3*time.Minute).Format(time.RFC3339)))
	}
	// Neither isolated tenant reaches the spray threshold.
	for i := range 6 {
		second = append(second, fmt.Sprintf(`{"tenantId":"isolated%d","value":[%s]}`,
			i%2, login(0, "", fmt.Sprintf("isolated-user%d", i), "192.0.2.10", "", 50126)))
	}
	dir := t.TempDir()
	putCloudAuditTestFile(t, dir, "a.jsonl", strings.Join(second, "\n"))
	putCloudAuditTestFile(t, dir, "b.jsonl", strings.Join(first, "\n"))
	want := map[string]string{
		"密码喷洒-75": "T1110.003", "账号暴力破解-65": "T1110.001", "账号暴力破解-85": "T1110.001",
		"短时跨国登录-75": "T1078.004", "批量文件下载-75": "T1530",
	}
	for _, f := range CollectOfficeAudit(dir, 1) {
		key := fmt.Sprintf("%s-%d", f.Category, f.RiskScore)
		if technique := want[key]; technique == "" || !strings.Contains(strings.Join(f.RiskReasons, " "), technique) ||
			f.RiskLevel != model.RiskHigh || strings.Contains(f.Detail, "192.0.2.10") {
			t.Fatalf("unexpected behavioral finding: %+v", f)
		}
		delete(want, key)
	}
	if len(want) != 0 {
		t.Errorf("missing behavioral findings: %v", want)
	}
}

func TestOfficeAuditCleanAndCutoff(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	putCloudAuditTestFile(t, dir, "normal.json", fmt.Sprintf(`{"value":[
		{"userPrincipalName":"normal","createdDateTime":%q,"clientAppUsed":"Browser","location":{"countryOrRegion":"US"},"status":{"errorCode":0}},
		{"userPrincipalName":"normal","createdDateTime":%q,"clientAppUsed":"Browser","location":{"countryOrRegion":"us"},"status":{"errorCode":0}},
		{"activityDisplayName":"List groups"},
		{"operation":"Set-Mailbox","Parameters":[{"Name":"DisplayName","Value":"normal"}]},
		{"operation":"SharingSet","TargetUserOrGroupType":"Member"},
		{"userPrincipalName":"normal","createdDateTime":%q,"riskLevelDuringSignIn":"high"}
	]}`, now.Format(time.RFC3339), now.Format(time.RFC3339), now.AddDate(0, 0, -5).Format(time.RFC3339)))
	putCloudAuditTestFile(t, dir, "empty.json", `{"record_list":[]}`)
	officeCSV(t, dir, "empty.csv", []string{"Operation", "AuditData"})
	items, statuses := trackedOfficeAudit(dir, 1)
	if len(items) != 0 || len(statuses) != 4 {
		t.Fatalf("clean logs should only report sources: %+v %+v", items, statuses)
	}
	for _, s := range statuses {
		if s.Status != model.SourceRead {
			t.Errorf("valid clean/empty export not reported as read: %+v", s)
		}
	}
}

func TestOfficeAuditInvalidSources(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ name, body string }{
		{"bad.json", `{"value":[{"activityDisplayName":"List groups"},null]}`},
		{"bad.jsonl", "{\"provider\":\"Feishu\",\"action\":\"app_list\"}\ninvalid"},
		{"bad.csv", "Operation,AuditData\nSet-Mailbox,{bad\n"},
		{"unknown.json", `{"foo":"bar"}`},
		{"blank.json", " "},
		{"unsupported.log", "{}"},
		{"missing.json", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if tc.body != "" {
				path = putCloudAuditTestFile(t, dir, tc.name, tc.body)
			}
			items, statuses := trackedOfficeAudit(path, 0)
			if len(items) != 0 || len(statuses) != 1 || statuses[0].Source != path || statuses[0].Status != model.SourceNotFound {
				t.Fatalf("invalid export should not look clean: %+v %+v", items, statuses)
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		path := putCloudAuditTestFile(t, dir, "unreadable.json", `{"value":[]}`)
		if err := os.Chmod(path, 0); err != nil {
			t.Skipf("cannot change file permissions: %v", err)
		}
		if f, err := os.Open(path); err == nil {
			f.Close()
			t.Skip("file permissions do not prevent reading in this environment")
		}
		items, statuses := trackedOfficeAudit(path, 0)
		if len(items) != 0 || len(statuses) != 1 || statuses[0].Status != model.SourceNoPermission {
			t.Fatalf("unreadable export should not look clean: %+v %+v", items, statuses)
		}
	})
}

func TestOfficeAuditFindingLimit(t *testing.T) {
	path := putCloudAuditTestFile(t, t.TempDir(), "limited.jsonl", strings.Repeat(`{"activityDisplayName":"Delete conditional access policy"}`+"\n", cloudAuditMaxFindings+1))
	items, statuses := trackedOfficeAudit(path, 0)
	if len(items) != cloudAuditMaxFindings || len(statuses) != 1 || statuses[0].Status != model.SourceHitLimit {
		t.Fatalf("finding limit: %d findings, statuses: %+v", len(items), statuses)
	}
}

func TestOfficeAuditPurviewFailedSignIns(t *testing.T) {
	dir := t.TempDir()
	rows := [][]string{{"CreationDate", "Operations", "AuditData"}}
	for i := range 5 {
		rows = append(rows, []string{"2025-06-10T10:11:12Z", "UserLoginFailed",
			fmt.Sprintf(`{"Operation":"UserLoginFailed","ResultStatus":"Success","ErrorNumber":"50126","ClientIP":"192.0.2.7","UserId":"acct%d"}`, i%3)})
	}
	rows = append(rows, []string{"2025-06-10T10:12:12Z", "New-InboxRule", ""})
	items, statuses := trackedOfficeAudit(officeCSV(t, dir, "ual.csv", rows...), 0)
	scores := make(map[string]int)
	for _, item := range items {
		scores[item.Category] = item.RiskScore
	}
	if len(items) != 2 || scores["密码喷洒"] != 75 || scores["New-InboxRule"] != 70 ||
		len(statuses) != 1 || statuses[0].Count != 6 || statuses[0].Status != model.SourceRead {
		t.Fatalf("unexpected UAL result: %+v %+v", items, statuses)
	}
	record := cloudAuditObject{"action": json.RawMessage(`"login_fail"`), "resultStatus": json.RawMessage(`"Success"`)}
	event, ok := parseOfficeEvent(record, officeExportContext{provider: officeDingTalk})
	if !ok || !event.signIn || event.outcome != officeFailure || !event.passwordFailure {
		t.Errorf("failure event name must take precedence: %+v", event)
	}
}

func TestOfficeAuditInteractiveChallengesDoNotCountAsPasswordFailures(t *testing.T) {
	var rows []string
	for i, code := range []string{"50072", "50074", "50076", "50078", "50079", "500121", "50140", "50158", "interrupt", "mfa", "65001", "50058"} {
		for _, user := range []string{"one", "two", "three"} {
			rows = append(rows, fmt.Sprintf(`{"userPrincipalName":%q,"createdDateTime":"2025-06-10T10:%02d:00Z","ipAddress":"192.0.2.7","status":{"errorCode":%q}}`, user, i, code))
		}
	}
	rows = append(rows, `{"userPrincipalName":"one","createdDateTime":"2025-06-10T10:30:00Z","ipAddress":"192.0.2.7","status":{"errorCode":0}}`)
	path := putCloudAuditTestFile(t, t.TempDir(), "challenge.jsonl", strings.Join(rows, "\n"))
	if items := CollectOfficeAudit(path, 0); len(items) != 0 {
		t.Fatalf("non-password errors generated password findings: %+v", items)
	}
}

func TestOfficeAuditDeduplicatesOverlappingExports(t *testing.T) {
	const timestamp = "2025-06-10T10:00:00Z"
	dir := t.TempDir()
	for _, file := range []string{"a.jsonl", "b.jsonl"} {
		var rows []string
		for i, alias := range []string{"Id", "event_id", "eventId", "audit_id", "RecordId"} {
			rows = append(rows, fmt.Sprintf(`{"%s":"login-%d","provider":"M365","event":"UserLoginFailed","ErrorNumber":"50126",
				"userId":"same","ipAddress":"192.0.2.7","time":%q}`, alias, i, timestamp))
		}
		for i := range 10 {
			rows = append(rows, fmt.Sprintf(`{"unique_id":"download-%d","event_id":"shared-event-type","event_name":"space_download_file","operator_value":"same","operator_tenant":"org","event_time":%q}`, i, timestamp))
		}
		rows = append(rows, `{"Id":"policy","activityDisplayName":"Delete conditional access policy"}`,
			`{"RecordId":"policy","provider":"DingTalk","event":"disable_watermark"}`)
		for i := range rows {
			rows[i] = strings.ReplaceAll(rows[i], "\n", "")
		}
		putCloudAuditTestFile(t, dir, file, strings.Join(rows, "\n"))
	}
	items := CollectOfficeAudit(dir, 0)
	if len(items) != 2 || items[0].Category != "Delete conditional access policy" || items[1].Category != "disable_watermark" {
		t.Fatalf("overlapping exports duplicated findings or correlation: %+v", items)
	}
}

func TestOfficeAuditEntraTenantFallbacks(t *testing.T) {
	dir := t.TempDir()
	var rows []string
	csvRows := [][]string{{"Date (UTC)", "Username", "IP address", "Sign-in error code", "Resource tenant ID", "Home tenant ID"}}
	for i := range 6 {
		resource := fmt.Sprintf("resource-%d", i%2)
		home := fmt.Sprintf("home-%d", i%2)
		user := fmt.Sprintf("user-%d", i)
		rows = append(rows, fmt.Sprintf(`{"userPrincipalName":%q,"createdDateTime":"2025-06-10T10:00:00Z","ipAddress":"192.0.2.7","resourceTenantId":%q,"homeTenantId":"shared-home","status":{"errorCode":50126}}`, user, resource))
		rows = append(rows, fmt.Sprintf(`{"userPrincipalName":%q,"createdDateTime":"2025-06-10T10:00:00Z","ipAddress":"192.0.2.8","homeTenantId":%q,"status":{"errorCode":50126}}`, user, home))
		csvRows = append(csvRows, []string{"2025-06-10T10:00:00Z", user, "192.0.2.9", "50126", resource, "shared-home"})
	}
	putCloudAuditTestFile(t, dir, "entra.jsonl", strings.Join(rows, "\n"))
	officeCSV(t, dir, "entra.csv", csvRows...)
	items := CollectOfficeAudit(dir, 0)
	if len(items) != 0 {
		t.Fatalf("separate Entra tenants must not share a password-spray bucket: %+v", items)
	}
}

func TestOfficeAuditAppRoleValue(t *testing.T) {
	path := putCloudAuditTestFile(t, t.TempDir(), "roles.json", `{"value":[
		{"activityDisplayName":"Add app role assignment to service principal","targetResources":[{"modifiedProperties":[{"displayName":"AppRole.Value","newValue":"\"Mail.Read\""}]}]},
		{"activityDisplayName":"Add app role assignment to service principal","modifiedProperties":[{"Name":"AppRole.Value","NewValue":"Files.Read.All"}]},
		{"activityDisplayName":"Add app role assignment to service principal","modifiedProperties":[{"Name":"AppRole.Value","NewValue":"Files.Read.Selected"}]}
	]}`)
	items := CollectOfficeAudit(path, 0)
	if len(items) != 3 || items[0].RiskScore != 80 || items[1].RiskScore != 80 || items[2].RiskScore != 60 ||
		!strings.Contains(strings.Join(items[0].RiskReasons, " "), "广泛授权范围") {
		t.Fatalf("AppRole.Value should boost only broad permissions: %+v", items)
	}
}

func TestOfficeAuditVendorPayloadShapes(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		records    int
	}{
		// https://open.feishu.cn/document/server-docs/security_and_compliance-v1/audit_log/audit_data_get.md
		{"feishu", `{"code":0,"data":{"has_more":false,"items":[{"event_id":"7254062411181719572","unique_id":"7254062413199179796",
			"event_name":"space_edit_doc","event_module":1,"operator_value":"operator","operator_tenant":"tenant","event_time":1688968015,
			"audit_context":{"web_context":{"IP":"192.0.2.7"}}}]}}`, 1},
		// https://open.dingtalk.com/document/orgapp/query-file-operation-logs-of-a-project.md
		{"ding-project", `{"errcode":0,"result":{"log_list":[{"action":"查看文件","bizId":21,"dingTalkId":123,"empId":"123","gmtCreate":1604371898000},
			{"action":"分享","bizId":33,"dingTalkId":123,"empId":"123","gmtCreate":1604386447000,"receiverName":"钉钉项空间"}]}}`, 2},
		// https://open.dingtalk.com/document/app/queries-file-audit-logs.md
		{"ding-drive", `{"list":[{"action":0,"actionView":"企业群","status":0,"platform":11,"userId":"123","gmtCreate":1577601221260,"bizId":"11258620701"}]}`, 1},
		// https://developer.work.weixin.qq.com/document/path/100179 and /100178
		{"wecom-admin", `{"errcode":0,"record_list":[{"time":1724256000,"userid":"admin","oper_type":1,"detail_type":2,"ip":"192.0.2.7"}]}`, 1},
		{"wecom-member", `{"errcode":0,"record_list":[{"time":1724256000,"userid":"user","oper_type":1,"ip":"192.0.2.*"}]}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := putCloudAuditTestFile(t, t.TempDir(), tc.name+".json", tc.body)
			items, statuses := trackedOfficeAudit(path, 0)
			if len(items) != 0 || len(statuses) != 1 || statuses[0].Status != model.SourceRead || statuses[0].Count != tc.records {
				t.Fatalf("routine documented event should be read with no findings: %+v %+v", items, statuses)
			}
		})
	}
}

func TestOfficeAuditVendorSensitiveOperations(t *testing.T) {
	dir := t.TempDir()
	var downloads []string
	for i := range 20 {
		downloads = append(downloads, fmt.Sprintf(`{"event_id":"same-type","unique_id":"operation-%d","event_module":1,"event_name":"space_download_file","operator_value":"operator","operator_tenant":"tenant","event_time":%d,"audit_context":{"web_context":{"IP":"192.0.2.7"}}}`, i, 1688968015+i))
	}
	putCloudAuditTestFile(t, dir, "feishu.json", `{"code":0,"data":{"items":[`+strings.Join(downloads, ",")+`]}}`)
	putCloudAuditTestFile(t, dir, "ding.json", `{"list":[{"action":5,"actionView":"创建外链分享","status":0,"userId":"operator","bizId":"123","gmtCreate":1577601221260}]}`)
	putCloudAuditTestFile(t, dir, "wecom.json", `{"errcode":0,"record_list":[
		{"time":1724256000,"userid":"admin","oper_type":2,"detail_type":5,"ip":"192.0.2.7"},
		{"time":1724256400,"userid":"admin","oper_type":11,"detail_type":30,"ip":"192.0.2.7"},
		{"time":1724256600,"userid":"admin","oper_type":8,"detail_type":59,"ip":"192.0.2.7"}
	]}`)
	want := map[string]string{"批量文件下载": officeFeishu, "file_external_share": officeDingTalk,
		"add_admin": officeWeCom, "export_address_book": officeWeCom, "grant_app_auth": officeWeCom}
	for _, item := range CollectOfficeAudit(dir, 0) {
		if want[item.Category] != item.Channel || !strings.Contains(item.Detail, "主体: ") {
			t.Fatalf("unexpected vendor event: %+v", item)
		}
		if item.Category == "批量文件下载" && !strings.Contains(item.Detail, "192.0.2.7") {
			t.Errorf("missing Feishu audit_context IP: %+v", item)
		}
		delete(want, item.Category)
	}
	if len(want) != 0 {
		t.Errorf("missing vendor-rule hits: %v", want)
	}
}

func TestOfficeAuditDuplicateUpdatedRisk(t *testing.T) {
	const timestamp = "2025-06-10T10:00:00Z"
	dir := t.TempDir()
	const prefix = `"userPrincipalName":"same","createdDateTime":"` + timestamp + `","ipAddress":"192.0.2.7","status":{"errorCode":50126}`
	login := func(id, fields string) string { return `{"id":"` + id + `",` + prefix + fields + `}` }
	initial := []string{
		login("became-high", `,"riskLevelDuringSignIn":"medium","clientAppUsed":"IMAP4"`),
		login("became-risky", ""),
	}
	for i := range 7 {
		initial = append(initial, login(fmt.Sprintf("ordinary-%d", i), ""))
	}
	putCloudAuditTestFile(t, dir, "a.jsonl", strings.Join(initial, "\n"))
	putCloudAuditTestFile(t, dir, "b.jsonl", strings.Join([]string{
		login("became-high", `,"riskState":"confirmedCompromised"`),
		login("became-risky", `,"riskLevelDuringSignIn":"medium"`),
		login("became-high", `,"riskLevelDuringSignIn":"medium"`),
	}, "\n"))
	items := CollectOfficeAudit(dir, 0)
	if len(items) != 3 ||
		items[0].Category != "风险登录" || items[0].RiskScore != 80 ||
		items[1].Category != "旧式身份验证" ||
		items[2].Category != "风险登录" || items[2].RiskScore != 60 {
		t.Fatalf("risk updates should preserve other findings without duplicating correlation: %+v", items)
	}
}

func TestOfficeAuditGuestTenantPrecedence(t *testing.T) {
	dir := t.TempDir()
	login := func(user int, ip, fields string) string {
		return fmt.Sprintf(`{"userPrincipalName":"guest%d","createdDateTime":"2025-06-10T10:00:00Z","ipAddress":%q,"status":{"errorCode":50126},"homeTenantId":"shared-home"%s}`,
			user, ip, fields)
	}
	for batch := range 2 {
		var rows []string
		for user := range 3 {
			rows = append(rows, login(user, "192.0.2.7", ""))
			rows = append(rows, login(user, "192.0.2.8", fmt.Sprintf(`,"resourceTenantId":"resource-%d"`, batch)))
			rows = append(rows, login(user, "192.0.2.9", `,"resourceTenantId":"shared-target"`))
		}
		putCloudAuditTestFile(t, dir, fmt.Sprintf("export-%d.json", batch),
			fmt.Sprintf(`{"tenantId":"export-%d","value":[%s]}`, batch, strings.Join(rows, ",")))
	}
	items := CollectOfficeAudit(dir, 0)
	if len(items) != 1 || items[0].Category != "密码喷洒" || !strings.Contains(items[0].Detail, "192.0.2.9") {
		t.Fatalf("row target tenant should override export tenant, and export tenant should override home tenant: %+v", items)
	}
}

func TestOfficeAuditEntraBlocksDoNotCountAsPasswordFailures(t *testing.T) {
	var rows []string
	for i := range 12 {
		rows = append(rows, fmt.Sprintf(`{"userPrincipalName":"acct%d","createdDateTime":"2025-06-10T10:00:00Z","ipAddress":"192.0.2.7","status":{"errorCode":50053}}`, i%3))
		rows = append(rows, `{"userPrincipalName":"same","createdDateTime":"2025-06-10T10:00:00Z","ipAddress":"192.0.2.8","status":{"errorCode":50053}}`)
	}
	rows = append(rows, `{"userPrincipalName":"same","createdDateTime":"2025-06-10T10:10:00Z","ipAddress":"192.0.2.8","status":{"errorCode":0}}`)
	path := putCloudAuditTestFile(t, t.TempDir(), "blocked.jsonl", strings.Join(rows, "\n"))
	if items := CollectOfficeAudit(path, 0); len(items) != 0 {
		t.Fatalf("IP and smart-lockout blocks generated password findings: %+v", items)
	}
}

func TestOfficeAuditPurviewCSVActorFallback(t *testing.T) {
	path := officeCSV(t, t.TempDir(), "actor.csv",
		[]string{"CreationDate", "Operations", "UserIds", "AuditData"},
		[]string{"2025-06-10T10:11:12Z", "New-InboxRule", "admin@example.test", ""})
	items := CollectOfficeAudit(path, 0)
	if len(items) != 1 || items[0].Category != "New-InboxRule" || !strings.Contains(items[0].Detail, "主体: admin@example.test") {
		t.Fatalf("Purview CSV actor missing: %+v", items)
	}
}
