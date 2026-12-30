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
