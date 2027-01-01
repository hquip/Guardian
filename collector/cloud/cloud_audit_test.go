package cloud

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestCloudAuditBulkObjectReads(t *testing.T) {
	for _, tc := range []struct {
		name, ip, errorCode string
		distinct, want      int
	}{
		{"bulk", "8.8.8.8", "", 100, 1},
		{"retries", "8.8.8.8", "", 5, 0},
		{"denied", "8.8.8.8", "AccessDenied", 100, 0},
		{"private", "10.1.2.3", "", 100, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data strings.Builder
			for i := range 120 {
				fmt.Fprintf(&data, `{"eventName":"GetObject","eventTime":"2026-01-01T00:00:00Z","eventSource":"s3.amazonaws.com","errorCode":%q,"sourceIPAddress":%q,"userIdentity":{"userName":"local-fixture"},"requestParameters":{"bucketName":"example","key":"sample-%d"}}`+"\n", tc.errorCode, tc.ip, i%tc.distinct)
			}
			log := putCloudAuditTestFile(t, t.TempDir(), "reads.jsonl", data.String())
			got := CollectAudit(log, 0)
			if len(got) != tc.want || tc.want == 1 && got[0].Category != shared.CloudBulkReadCategory {
				t.Fatalf("bulk evidence: %+v", got)
			}
		})
	}
}

func TestCloudAuditBulkObjectReadsSeparateAccounts(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprintf("split=%t", split), func(t *testing.T) {
			var records strings.Builder
			for i := range 100 {
				account := "111111111111"
				if split && i%2 == 0 {
					account = "222222222222"
				}
				fmt.Fprintf(&records, `{"eventName":"GetObject","eventTime":"2026-01-01T00:00:00Z","eventSource":"s3.amazonaws.com","sourceIPAddress":"8.8.8.8","userIdentity":{"accountId":%q,"userName":"reader"},"requestParameters":{"bucketName":"example","key":"sample-%d"}}`+"\n", account, i)
			}
			log := putCloudAuditTestFile(t, t.TempDir(), "reads.jsonl", records.String())
			got := CollectAudit(log, 0)
			if split && len(got) != 0 || !split && (len(got) != 1 || got[0].Category != shared.CloudBulkReadCategory) {
				t.Fatalf("unexpected account grouping: %+v", got)
			}
		})
	}
}

func putCloudAuditTestFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	var data = []byte(body)
	if strings.HasSuffix(name, ".gz") {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		data = compressed.Bytes()
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCloudAuditProviderExports(t *testing.T) {
	dir := t.TempDir()
	aws := putCloudAuditTestFile(t, dir, "aws.json.gz", `{"Records":[
		{"eventName":"CreateAccessKey","eventTime":"2025-01-10T10:11:12Z","sourceIPAddress":"192.0.2.9",
		 "userIdentity":{"userName":"incident-operator","accessKeyId":"AKIA0123456789ABCDXY"},
		 "responseElements":{"accessKey":{"secretAccessKey":"SyntheticAuditNeverReported"}}},
		{"eventName":"AuthorizeSecurityGroupIngress","requestParameters":{"ipPermissions":{"items":[{"ipv6Ranges":{"items":[{"cidrIpv6":"::/0"}]}}]}}},
		{"eventName":"AuthorizeSecurityGroupEgress","requestParameters":{"cidrIp":"192.0.2.0/24"}},
		{"eventName":"PutBucketPolicy","requestParameters":{"bucketPolicy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"}}]}"}},
		{"eventName":"PutBucketAcl","requestParameters":{"accessControlPolicy":{"grant":{"grantee":{"uri":"http://acs.amazonaws.com/groups/global/AllUsers"}}}}},
		{"eventName":"ListBuckets"}
	]}`)
	ali := putCloudAuditTestFile(t, dir, "actiontrail.jsonl", strings.Join([]string{
		`{"eventName":"AttachPolicyToUser","eventTime":"2025-01-10T02:11:12-08:00","sourceIpAddress":"2001:db8::1","userIdentity":{"userName":"ram-operator"}}`,
		`{"Events":[{"eventName":"AuthorizeSecurityGroup","requestParameters":{"SourceCidrIp":"0.0.0.0/0"}}]}`,
		`[{"eventName":"CreateInstance"},{"eventName":"ListInstances"}]`,
	}, "\n"))
	tencent := putCloudAuditTestFile(t, dir, "tencent.json", `{"Response":{"EventSet":[
		{"EventName":"RunCommand","EventTime":"2025-01-10 10:11:12","SourceIp":"192.0.2.10","Username":"tencent-operator"},
		{"Events":[{"EventName":"StopAudit","SecretId":"AKIDabcdefghijklmn"}]}
	]}}`)
	huawei := putCloudAuditTestFile(t, dir, "cts.json", `{"traces":[
		{"trace_name":"setBucketAcl","time":1736503872000,"source_ip":"192.0.2.11","user":{"name":"cts-operator"},
		 "request":"{\"x-obs-acl\":\"public-read-write\"}"},
		{"trace_name":"deleteTrail","time":1736503872000}
	]}`)
	putCloudAuditTestFile(t, dir, "ignore.txt", "not an audit file")

	st := model.NewSourceTracker()
	var items []model.EventLogItem
	shared.WithSourceTracker(st, func() { items = CollectAudit(dir, 0) })
	wants := map[string]struct {
		channel string
		score   int
		detail  string
	}{
		"CreateAccessKey":               {"AWS CloudTrail", 75, "incident-operator；来源 IP: 192.0.2.9"},
		"AuthorizeSecurityGroupIngress": {"AWS CloudTrail", 85, ""},
		"AuthorizeSecurityGroupEgress":  {"AWS CloudTrail", 60, ""},
		"PutBucketPolicy":               {"AWS CloudTrail", 90, ""},
		"PutBucketAcl":                  {"AWS CloudTrail", 90, ""},
		"AttachPolicyToUser":            {"Aliyun ActionTrail", 70, "ram-operator；来源 IP: 2001:db8::1"},
		"AuthorizeSecurityGroup":        {"Aliyun ActionTrail", 85, ""},
		"CreateInstance":                {"Aliyun ActionTrail", 60, ""},
		"RunCommand":                    {"Tencent CloudAudit", 75, "tencent-operator；来源 IP: 192.0.2.10"},
		"StopAudit":                     {"Tencent CloudAudit", 85, ""},
		"SetBucketAcl":                  {"Huawei CTS", 90, "cts-operator；来源 IP: 192.0.2.11"},
		"DeleteTrail":                   {"Huawei CTS", 85, ""},
	}
	for _, item := range items {
		want, ok := wants[item.Category]
		if !ok || item.Channel != want.channel || item.RiskScore != want.score || !strings.Contains(item.Detail, want.detail) ||
			!strings.Contains(strings.Join(item.RiskReasons, " "), "T1") {
			t.Fatalf("unexpected cloud audit event: %+v", item)
		}
		if want.detail != "" && item.Time != "2025-01-10T10:11:12Z" {
			t.Errorf("%s timestamp = %s", item.Category, item.Time)
		}
		delete(wants, item.Category)
	}
	if len(wants) > 0 {
		t.Fatalf("missing audit findings: %v", wants)
	}
	data, _ := json.Marshal(items)
	for _, credential := range []string{"SyntheticAuditNeverReported", "AKIA0123456789ABCDXY", "AKIDabcdefghijklmn"} {
		if bytes.Contains(data, []byte(credential)) {
			t.Fatal("raw credential leaked from a cloud audit log")
		}
	}
	wantCounts := map[string]int{dir: 4, aws: 5, ali: 3, tencent: 2, huawei: 2}
	for _, status := range st.List() {
		want, ok := wantCounts[status.Source]
		if !ok || status.Part != PartAudit || status.Dimension != model.DimLogAudit || status.Status != model.SourceRead || status.Count != want {
			t.Fatalf("unexpected audit status: %+v", status)
		}
		delete(wantCounts, status.Source)
	}
	if len(wantCounts) != 0 {
		t.Fatalf("missing audit statuses: %v", wantCounts)
	}
}

func TestCloudAuditEmptyWrapperDoesNotShadowRecords(t *testing.T) {
	for _, tc := range []struct {
		name, events string
		want         int
	}{
		{"empty", `[]`, 1},
		{"nonempty without findings", `[{"eventName":"ListBuckets"}]`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := putCloudAuditTestFile(t, t.TempDir(), "cloudtrail.json",
				`{"Events":`+tc.events+`,"Records":[{"eventName":"CreateUser"}]}`)
			st := model.NewSourceTracker()
			var items []model.EventLogItem
			shared.WithSourceTracker(st, func() { items = CollectAudit(path, 0) })
			if len(items) != tc.want {
				t.Fatalf("got %d findings, want %d", len(items), tc.want)
			}
			if tc.want > 0 && (items[0].Category != "CreateUser" || items[0].Channel != "AWS CloudTrail") {
				t.Fatalf("unexpected finding: %+v", items[0])
			}
			if statuses := st.List(); len(statuses) != 1 || statuses[0].Status != model.SourceRead || statuses[0].Count != tc.want {
				t.Fatalf("unexpected import status: %+v", statuses)
			}
		})
	}
}

func TestCloudAuditGCPAndAzureExports(t *testing.T) {
	const (
		gcpKey    = `{"timestamp":"2025-01-10T10:11:12.123Z","protoPayload":{"methodName":"google.iam.admin.v1.CreateServiceAccountKey","authenticationInfo":{"principalEmail":"operator@example.com"},"requestMetadata":{"callerIp":"192.0.2.9"},"resourceName":"projects/example/serviceAccounts/operator","status":{"code":0},"response":{"privateKeyData":"SyntheticGCPAuditSecret"}}}`
		gcpRead   = `{"protoPayload":{"methodName":"google.iam.admin.v1.ListServiceAccountKeys"}}`
		azureRun  = `{"eventTimestamp":"2025-01-10T02:11:12.123-08:00","operationName":{"value":"Microsoft.Compute/virtualMachines/runCommand/action"},"caller":"operator@example.com","httpRequest":{"clientIpAddress":"192.0.2.9"},"resourceId":"/subscriptions/example/virtualMachines/example","status":{"value":"Succeeded"}}`
		azureRead = `{"operationName":"Microsoft.Compute/virtualMachines/read","resultType":"Success"}`
	)
	for _, tc := range []struct {
		file, body, channel, category, target string
	}{
		{"gcp-single.json", gcpKey, cloudAuditGCP, "CreateServiceAccountKey", "projects/example/serviceAccounts/operator"},
		{"gcp-array.json", "[" + gcpRead + "," + gcpKey + "]", cloudAuditGCP, "CreateServiceAccountKey", "projects/example/serviceAccounts/operator"},
		{"gcp-entries.json", `{"entries":[` + gcpKey + "]}", cloudAuditGCP, "CreateServiceAccountKey", "projects/example/serviceAccounts/operator"},
		{"azure-single.json", azureRun, cloudAuditAzure, "Microsoft.Compute/virtualMachines/runCommand/action", "/subscriptions/example/virtualMachines/example"},
		{"azure-records.jsonl", `{"records":[` + azureRead + "," + azureRun + "]}", cloudAuditAzure, "Microsoft.Compute/virtualMachines/runCommand/action", "/subscriptions/example/virtualMachines/example"},
		{"azure-value.json", `{"value":[` + azureRun + "]}", cloudAuditAzure, "Microsoft.Compute/virtualMachines/runCommand/action", "/subscriptions/example/virtualMachines/example"},
		{"azure-array.jsonl", "[" + azureRun + "]\n" + azureRead, cloudAuditAzure, "Microsoft.Compute/virtualMachines/runCommand/action", "/subscriptions/example/virtualMachines/example"},
		{"clean.jsonl", gcpRead + "\n" + azureRead, "", "", ""},
		{"empty.jsonl", "{\"entries\":[]}\n{\"value\":[]}\n{\"records\":[]}", "", "", ""},
		{"invalid.jsonl", "{\"entries\":42}\n{\"value\":[{\"operationName\":{}}]}", "", "", ""},
	} {
		t.Run(tc.file, func(t *testing.T) {
			path := putCloudAuditTestFile(t, t.TempDir(), tc.file, tc.body)
			st := model.NewSourceTracker()
			var items []model.EventLogItem
			shared.WithSourceTracker(st, func() { items = CollectAudit(path, 0) })
			wantStatus := model.SourceRead
			if tc.file == "invalid.jsonl" {
				wantStatus = model.SourceNotFound
			}
			if statuses := st.List(); len(statuses) != 1 || statuses[0].Status != wantStatus {
				t.Fatalf("unexpected import status: %+v", statuses)
			}
			if tc.category == "" {
				if len(items) != 0 {
					t.Fatalf("unexpected findings: %+v", items)
				}
				return
			}
			if len(items) != 1 {
				t.Fatalf("unexpected findings: %+v", items)
			}
			item := items[0]
			if item.Channel != tc.channel || item.Category != tc.category || item.RiskLevel != model.RiskHigh ||
				item.Time != "2025-01-10T10:11:12.123Z" ||
				!strings.Contains(item.Detail, "operator@example.com；来源 IP: 192.0.2.9；资源: "+tc.target) ||
				strings.Contains(item.Detail, "SyntheticGCPAuditSecret") {
				t.Fatalf("unexpected finding: %+v", item)
			}
		})
	}
}

func TestCloudAuditGCPAndAzureRules(t *testing.T) {
	for _, tc := range []struct {
		name, body, detail string
		score              int
	}{
		{"gcp-iam", `{"protoPayload":{"methodName":"google.iam.v1.IAMPolicy.SetIamPolicy"}}`, "", 70},
		{"gcp-logging-update", `{"protoPayload":{"methodName":"google.logging.v2.ConfigServiceV2.UpdateSink"}}`, "", 85},
		{"gcp-logging-delete", `{"protoPayload":{"methodName":"google.logging.v2.ConfigServiceV2.DeleteSink"}}`, "", 85},
		{"gcp-firewall", `{"protoPayload":{"methodName":"v1.compute.firewalls.insert","request":{"sourceRanges":["0.0.0.0/0"]}}}`, "", 75},
		{"gcp-firewall-private", `{"protoPayload":{"methodName":"beta.compute.firewalls.patch","request":{"sourceRanges":["192.0.2.0/24"]}}}`, "", 50},
		{"gcp-ssh", `{"protoPayload":{"methodName":"v1.compute.instances.setMetadata","request":{"items":[{"key":"ssh-keys","value":"SyntheticSSHKeyNotReported"}]}}}`, "", 75},
		{"gcp-redacted-metadata", `{"resource":{"type":"gce_instance"},"protoPayload":{"methodName":"v1.compute.instances.setMetadata"}}`, "资源: gce_instance", 40},
		{"gcp-storage", `{"protoPayload":{"methodName":"storage.buckets.setIamPolicy","request":{"policy":{"bindings":[{"members":["allUsers"]}]}}}}`, "", 90},
		{"gcp-denied", `{"protoPayload":{"methodName":"google.iam.admin.v1.CreateServiceAccountKey","status":{"code":7,"message":"SyntheticErrorNotReported"}}}`, "尝试失败/被拒绝", 50},
		{"azure-iam", `{"operationName":"MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE","time":"2025-01-10T10:11:12Z","callerIpAddress":"2001:db8::1","resultType":"Success"}`, "来源 IP: 2001:db8::1", 70},
		{"azure-diagnostic", `{"operationName":"Microsoft.Insights/diagnosticSettings/delete","resultType":"Success"}`, "", 85},
		{"azure-network", `{"operationName":"Microsoft.Network/networkSecurityGroups/securityRules/write"}`, "", 50},
		{"azure-storage", `{"operationName":"Microsoft.Storage/storageAccounts/listKeys/action"}`, "", 75},
		{"azure-service-principal", `{"operationName":"servicePrincipals/addPassword"}`, "", 75},
		{"azure-denied", `{"operationName":"Microsoft.Storage/storageAccounts/listKeys/action","resultType":"Failed"}`, "尝试失败/被拒绝", 50},
		{"azure-started", `{"operationName":"Microsoft.Compute/virtualMachines/runCommand/action","status":{"value":"Started"}}`, "操作尚未确认完成", 59},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := putCloudAuditTestFile(t, t.TempDir(), "audit.json", tc.body)
			items := CollectAudit(path, 0)
			if len(items) != 1 || items[0].RiskScore != tc.score || !strings.Contains(items[0].Detail, tc.detail) ||
				strings.Contains(items[0].Detail, "NotReported") {
				t.Fatalf("unexpected findings: %+v", items)
			}
		})
	}
}

func TestCloudAuditFailedCallsDistinguishedFromCompletedChanges(t *testing.T) {
	path := putCloudAuditTestFile(t, t.TempDir(), "cloudtrail.json", `{"Records":[
		{"eventName":"StopLogging"},
		{"eventName":"StopLogging","errorCode":"AccessDenied","errorMessage":"SyntheticMessageNotReported"},
		{"eventName":"AuthorizeSecurityGroupIngress","errorCode":"UnauthorizedOperation",
		 "requestParameters":{"cidrIp":"0.0.0.0/0"}},
		{"eventName":"StopLogging","errorCode":"AKIA0123456789ABCDXY"}
	]}`)
	items := CollectAudit(path, 0)
	if len(items) != 4 {
		t.Fatalf("expected four audit findings, got %d", len(items))
	}
	if strings.Contains(items[0].Detail, "尝试失败/被拒绝") || items[0].RiskScore != 85 {
		t.Fatal("successful StopLogging should keep its existing severity and description")
	}
	if items[1].RiskScore >= items[0].RiskScore ||
		!strings.Contains(items[1].Detail, "尝试失败/被拒绝 (AccessDenied)") ||
		!strings.Contains(strings.Join(items[1].RiskReasons, " "), "T1562.008") {
		t.Fatal("denied StopLogging was not distinguished from the completed change")
	}
	if items[2].RiskScore >= 60 || !strings.Contains(items[2].Detail, "尝试失败/被拒绝 (UnauthorizedOperation)") {
		t.Fatal("denied security group change should not receive the exposure boost")
	}
	if !strings.Contains(items[3].Detail, "尝试失败/被拒绝") {
		t.Fatal("failure with a suppressed error code still needs the attempt label")
	}
	text, _ := json.Marshal(items)
	for _, raw := range []string{"SyntheticMessageNotReported", "AKIA0123456789ABCDXY"} {
		if bytes.Contains(text, []byte(raw)) {
			t.Fatal("unsafe error information leaked")
		}
	}
}

func TestCloudAuditPublicPolicyRequiresUnrestrictedWildcard(t *testing.T) {
	const orgLimited = `{"Effect":"Allow","Principal":{"AWS":"*"},"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-example123"}}}`
	const public = `{"Effect":"Allow","Principal":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`
	for _, test := range []struct {
		name, statements string
		wantScore        int
	}{
		{"single organization", orgLimited, 65},
		{"fixed source accounts", `{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:SourceAccount":["123456789012","234567890123"]}}}`, 65},
		{"fixed source ARN", `{"Effect":"Allow","Principal":"*","Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:iam::123456789012:role/example"}}}`, 65},
		{"fixed source network", `{"Effect":"Allow","Principal":"*","Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}`, 65},
		{"transport only", public, 90},
		{"empty condition", `{"Effect":"Allow","Principal":"*","Condition":{}}`, 90},
		{"wildcard organization", `{"Effect":"Allow","Principal":"*","Condition":{"StringLike":{"aws:PrincipalOrgID":["o-example123","*"]}}}`, 90},
		{"unrestricted network", `{"Effect":"Allow","Principal":"*","Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}}`, 90},
		{"optional organization", `{"Effect":"Allow","Principal":"*","Condition":{"StringEqualsIfExists":{"aws:PrincipalOrgID":"o-example123"}}}`, 90},
		{"separate public statement", orgLimited + "," + public, 90},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := `{"eventName":"PutBucketPolicy","requestParameters":{"bucketPolicy":{"Statement":[` + test.statements + `]}}}`
			path := putCloudAuditTestFile(t, t.TempDir(), "policy.json", input)
			got := CollectAudit(path, 0)
			if len(got) != 1 || got[0].RiskScore != test.wantScore {
				t.Fatalf("expected one finding at score %d, got %+v", test.wantScore, got)
			}
		})
	}
}

func TestCloudAuditEmptyMalformedAndLimits(t *testing.T) {
	dir := t.TempDir()
	empty := putCloudAuditTestFile(t, dir, "empty.JSON", `{"Records":[]}`)
	malformed := putCloudAuditTestFile(t, dir, "bad.jsonl",
		"{invalid with SyntheticAuditNeverReported\n"+`{"eventName":"CreateUser"}`)
	corrupt := putCloudAuditTestFile(t, dir, "corrupt.txt", "not gzip")
	if err := os.Rename(corrupt, corrupt+".json.gz"); err != nil {
		t.Fatal(err)
	}
	corrupt += ".json.gz"
	missing := filepath.Join(dir, "missing.json")
	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		for _, path := range []string{"", empty, missing, corrupt} {
			if items := CollectAudit(path, 0); len(items) != 0 {
				t.Fatalf("unexpected findings for %q", path)
			}
		}
		if items := CollectAudit(malformed, 0); len(items) != 1 || items[0].Category != "CreateUser" {
			t.Fatal("valid JSONL record after malformed input was not recovered")
		}
		scope := shared.SourceFor(model.DimLogAudit, PartAudit)
		limits := putCloudAuditTestFile(t, dir, "limit.json", `[{"eventName":"CreateUser"},{"eventName":"DeleteAudit"}]`)
		if items := readCloudAuditFile(scope, limits, time.Time{}, 1); len(items) != 1 {
			t.Fatal("finding limit not applied")
		}
	})
	want := map[string]model.SourceState{empty: model.SourceRead, missing: model.SourceNotFound, corrupt: model.SourceNotFound, malformed: model.SourceNotFound,
		filepath.Join(dir, "limit.json"): model.SourceHitLimit}
	for _, s := range st.List() {
		if s.Status != want[s.Source] || strings.Contains(s.Detail, "SyntheticAuditNeverReported") {
			t.Fatalf("unexpected source status: %+v", s)
		}
		delete(want, s.Source)
	}
	if len(want) != 0 {
		t.Fatalf("missing statuses: %v", want)
	}
}

func TestCloudAuditByteLimitKeepsCompleteRecords(t *testing.T) {
	for _, tc := range []struct{ name, prefix, separator, suffix string }{
		{"cloudtrail.json.gz", `{"Records":[`, ",", "]}"},
		{"array.json", "[", ",", "]"},
		{"actiontrail.jsonl", "", "\n", "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := tc.prefix + `{"eventName":"CreateUser"}` + tc.separator + `{"eventName":"DeleteTrail","padding":"`
			path := putCloudAuditTestFile(t, t.TempDir(), tc.name,
				prefix+strings.Repeat("x", cloudAuditMaxBytes-len(prefix)-1)+`"}`+tc.suffix)
			st := model.NewSourceTracker()
			shared.WithSourceTracker(st, func() {
				got := CollectAudit(path, 0)
				if len(got) != 1 || got[0].Category != "CreateUser" {
					t.Fatalf("expected only the complete record inside the byte limit, got %+v", got)
				}
			})
			if statuses := st.List(); len(statuses) != 1 || statuses[0].Status != model.SourceHitLimit || statuses[0].Count != 1 {
				t.Fatalf("expected a bounded import with one finding, got %+v", statuses)
			}
		})
	}
}

func TestCloudAuditFollowsRootDirectorySymlink(t *testing.T) {
	target := t.TempDir()
	putCloudAuditTestFile(t, target, "trail.json", `{"Records":[{"eventName":"CreateUser"}]}`)
	link := filepath.Join(t.TempDir(), "audit-link")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create a directory symlink: %v", err)
		}
		t.Fatal(err)
	}
	st := model.NewSourceTracker()
	shared.WithSourceTracker(st, func() {
		got := CollectAudit(link, 0)
		if len(got) != 1 || got[0].Category != "CreateUser" {
			t.Fatalf("expected a finding from the linked directory, got %+v", got)
		}
	})
	want := map[string]bool{link: true, filepath.Join(link, "trail.json"): true}
	for _, status := range st.List() {
		if !want[status.Source] || status.Status != model.SourceRead || status.Count != 1 {
			t.Fatalf("unexpected directory or file status: %+v", status)
		}
		delete(want, status.Source)
	}
	if len(want) != 0 {
		t.Fatalf("missing source statuses: %v", want)
	}
}
