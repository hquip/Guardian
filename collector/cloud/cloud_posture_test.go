package cloud

import (
	"strings"
	"testing"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func TestCloudPostureSecurityGroups(t *testing.T) {
	tests := []struct {
		provider, port, snapshot string
	}{
		{"AWS VPC", "22", `{"SecurityGroups":[{"GroupId":"sg-aws","IpPermissions":[
			{"IpProtocol":"tcp","FromPort":20,"ToPort":23,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},
			{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"Ipv6Ranges":[{"CidrIpv6":"::/0"}]},
			{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"192.0.2.0/24"}]}
		],"IpPermissionsEgress":[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}]}`},
		{"Aliyun ECS", "3306", `{"SecurityGroupId":"sg-ali","Permissions":{"Permission":[
			{"IpProtocol":"TCP","PortRange":"3306/3306","SourceCidrIp":"0.0.0.0/0","Policy":"Accept","Direction":"ingress"},
			{"IpProtocol":"ALL","PortRange":"-1/-1","SourceCidrIp":"0.0.0.0/0","Policy":"Drop"}
		]}}`},
		{"Tencent VPC", "2375", `{"Response":{"SecurityGroupPolicySet":{"Ingress":[
			{"Protocol":"TCP","Port":"21,2374-2376","Ipv6CidrBlock":"::/0","Action":"ACCEPT"},
			{"Protocol":"TCP","Port":"9000-9001","CidrBlock":"0.0.0.0/0","Action":"ACCEPT"}
		],"Egress":[{"Protocol":"ALL","Port":"ALL","CidrBlock":"0.0.0.0/0","Action":"ACCEPT"}]}}}`},
		{"Huawei VPC", "全部端口", `{"security_group_rules":[
			{"security_group_id":"sg-huawei","direction":"ingress","protocol":"tcp","port_range_min":null,"port_range_max":null,"remote_ip_prefix":"::/0"},
			{"direction":"egress","protocol":null,"remote_ip_prefix":"0.0.0.0/0"},
			{"direction":"ingress","protocol":"icmp","remote_ip_prefix":"0.0.0.0/0"}
		]}`},
	}
	for _, tc := range tests {
		t.Run(tc.provider, func(t *testing.T) {
			items, status := importPostureTest(t, tc.snapshot)
			if len(items) != 1 || items[0].Channel != tc.provider || items[0].RiskScore < 80 || !strings.Contains(items[0].Detail, tc.port) ||
				status.Status != model.SourceRead || status.Count != 1 {
				t.Fatalf("unexpected posture import: %+v, %+v", items, status)
			}
		})
	}
}

func TestCloudPostureBucketExposure(t *testing.T) {
	tests := []struct {
		name, snapshot string
		want           []string
	}{
		{"s3 grants", `{"Bucket":"test-bucket","Grants":[{"Grantee":{"URI":"http://acs.amazonaws.com/groups/global/AuthenticatedUsers"},"Permission":"READ"}]}`,
			[]string{"对象存储公开授权"}},
		{"oss acl", `{"BucketInfo":{"Bucket":{"Name":"test-bucket","AccessControlList":{"Grant":"public-read"}}}}`,
			[]string{"对象存储公开授权"}},
		{"wildcard policy", `{"Buckets":[{"Name":"test-bucket","Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"},\"Action\":\"s3:GetObject\"}]}"}]}`,
			[]string{"对象存储公开授权"}},
		{"restricted policy", `{"Policy":{"Statement":{"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-example"}}}}}`, nil},
		{"blocked acl and policy", `{"ACL":"public-read-write","Policy":{"Statement":[{"Effect":"Allow","Principal":"*"}]},
			"PublicAccessBlockConfiguration":{"IgnorePublicAcls":true,"RestrictPublicBuckets":true,"BlockPublicAcls":true,"BlockPublicPolicy":true}}`, nil},
		{"write block alone does not suppress existing grants", `{"ACL":"public-read","PublicAccessBlockConfiguration":{"BlockPublicAcls":true}}`,
			[]string{"对象存储公开授权"}},
		{"disabled public-access block", `{"PublicAccessBlockConfiguration":{"BlockPublicAcls":false,"IgnorePublicAcls":false}}`,
			[]string{"对象存储公开访问防护"}},
		{"deny and private", `{"BucketInfo":{"Bucket":{"AccessControlList":{"Grant":"private"},"Policy":{"Statement":{"Effect":"Deny","Principal":"*"}}}}}`, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items, status := importPostureTest(t, tc.snapshot)
			if len(items) != len(tc.want) || status.Status != model.SourceRead || status.Count != len(tc.want) {
				t.Fatalf("unexpected bucket import: %+v, %+v", items, status)
			}
			for i, item := range items {
				if item.Category != tc.want[i] || item.RiskScore < 65 {
					t.Fatalf("unexpected bucket finding: %+v", item)
				}
			}
		})
	}
}

func TestCloudPostureHuaweiMultiport(t *testing.T) {
	for _, tc := range []struct{ multiport, want string }{
		{"443", ""},
		{"80,443", ""},
		{"22-23,8080", "敏感端口 22"},
		{"bad-value", ""},
	} {
		t.Run(tc.multiport, func(t *testing.T) {
			items, _ := importPostureTest(t, `{"security_group_rules":[{"direction":"ingress","protocol":"tcp",
				"remote_ip_prefix":"::/0","multiport":"`+tc.multiport+`"}]}`)
			if tc.want == "" {
				if len(items) != 0 {
					t.Fatalf("unexpected findings: %+v", items)
				}
			} else if len(items) != 1 || !strings.Contains(items[0].Detail, tc.want) {
				t.Fatalf("unexpected findings: %+v", items)
			}
		})
	}
}

func TestCloudPostureBucketExplicitDeny(t *testing.T) {
	for _, tc := range []struct {
		name, action, resource, condition string
		want                              int
	}{
		{"outside organization", "s3:*", "arn:aws:s3:::example/*",
			`{"StringNotEquals":{"aws:PrincipalOrgID":"o-example"}}`, 0},
		{"outside VPC", "s3:GetObject", "*",
			`{"StringNotEqualsIfExists":{"aws:SourceVpce":"vpce-example"}}`, 0},
		{"outside allowed CIDR", "*", "*",
			`{"NotIpAddress":{"aws:SourceIp":["192.0.2.0/24"]}}`, 0},
		{"except anonymous account", "*", "*",
			`{"StringNotEquals":{"aws:PrincipalAccount":"anonymous"}}`, 1},
		{"except anonymous among other accounts", "*", "*",
			`{"StringNotEqualsIfExists":{"aws:PrincipalAccount":["111122223333","AnOnYmOuS"]}}`, 1},
		{"different action", "s3:DeleteObject", "*",
			`{"StringNotEquals":{"aws:PrincipalOrgID":"o-example"}}`, 1},
		{"different resource", "*", "arn:aws:s3:::example/limited/*",
			`{"StringNotEquals":{"aws:PrincipalOrgID":"o-example"}}`, 1},
		{"deny only the named organization", "*", "*",
			`{"StringEquals":{"aws:PrincipalOrgID":"o-example"}}`, 1},
		{"deny only outside org and outside VPC", "*", "*",
			`{"StringNotEquals":{"aws:PrincipalOrgID":"o-example","aws:SourceVpc":"vpc-example"}}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items, status := importPostureTest(t, `{"Statement":[
				{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::example/*"},
				{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"`+tc.action+`","Resource":"`+tc.resource+
				`","Condition":`+tc.condition+`}
			]}`)
			if len(items) != tc.want || status.Status != model.SourceRead {
				t.Fatalf("got %d findings and status %s; want %d findings and SourceRead", len(items), status.Status, tc.want)
			}
		})
	}
}

func TestCloudPostureUnnamedBucketSnapshotsUseBasename(t *testing.T) {
	dir := t.TempDir()
	putCloudAuditTestFile(t, dir, "bucket ACL.json", `{"Grants":[{"Grantee":{"URI":"http://acs.amazonaws.com/groups/global/AllUsers"}}]}`)
	putCloudAuditTestFile(t, dir, "bucket-policy.json", `{"Policy":{"Statement":[{"Effect":"Allow","Principal":"*"}]}}`)
	putCloudAuditTestFile(t, dir, "named-source.json", `{"BucketName":"explicit-bucket","ACL":"public-read"}`)
	items := CollectAudit(dir, 0)
	if len(items) != 3 {
		t.Fatalf("got %d findings; want 3", len(items))
	}
	details := items[0].Detail + "\n" + items[1].Detail + "\n" + items[2].Detail
	for _, want := range []string{"bucket ACL.json", "bucket-policy.json", "explicit-bucket"} {
		if !strings.Contains(details, want) {
			t.Fatalf("missing finding source %q in %s", want, details)
		}
	}
	if strings.Contains(details, dir) || strings.Contains(details, "named-source.json") {
		t.Fatalf("unexpected full path or redundant fallback: %s", details)
	}
}

func TestCloudPostureIngressPriority(t *testing.T) {
	for _, tc := range []struct {
		name, snapshot string
		want           int
	}{
		{"aliyun higher priority deny", `{"Permissions":{"Permission":[
			{"Policy":"Accept","Priority":20,"IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0"},
			{"Policy":"Drop","Priority":10,"IpProtocol":"TCP","PortRange":"20/23","SourceCidrIp":"0.0.0.0/0"}
		]}}`, 0},
		{"aliyun lower priority deny", `{"Permissions":{"Permission":[
			{"Policy":"Drop","Priority":20,"IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0"},
			{"Policy":"Accept","Priority":10,"IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0"}
		]}}`, 1},
		{"tencent index order", `{"SecurityGroupPolicySet":{"Ingress":[
			{"Action":"ACCEPT","PolicyIndex":1,"Protocol":"TCP","Port":"22","CidrBlock":"0.0.0.0/0"},
			{"Action":"DROP","PolicyIndex":0,"Protocol":"ALL","Port":"ALL","CidrBlock":"0.0.0.0/0"}
		]}}`, 0},
		{"tencent slice order", `{"SecurityGroupPolicySet":{"Ingress":[
			{"Action":"DROP","Protocol":"TCP","Port":"22","CidrBlock":"0.0.0.0/0"},
			{"Action":"ACCEPT","Protocol":"TCP","Port":"22","CidrBlock":"0.0.0.0/0"}
		]}}`, 0},
		{"huawei denies only matching family, port and protocol", `{"security_group_id":"sg-huawei","security_group_rules":[
			{"action":"deny","priority":1,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"},
			{"action":"allow","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"},
			{"action":"allow","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"0.0.0.0/0"},
			{"action":"allow","priority":10,"protocol":"udp","multiport":"22","remote_ip_prefix":"::/0"},
			{"action":"allow","priority":10,"protocol":"tcp","multiport":"3389","remote_ip_prefix":"::/0"}
		]}`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items, status := importPostureTest(t, tc.snapshot)
			if len(items) != tc.want || status.Status != model.SourceRead {
				t.Fatalf("got %d findings and status %s; want %d findings and SourceRead", len(items), status.Status, tc.want)
			}
		})
	}
}

func TestCloudPostureHuaweiDeniesStayInSecurityGroup(t *testing.T) {
	items, status := importPostureTest(t, `{"security_group_rules":[
		{"security_group_id":"sg-denied","action":"deny","priority":1,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"},
		{"security_group_id":"sg-denied","action":"allow","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"},
		{"security_group_id":"sg-exposed","action":"allow","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"}
	]}`)
	if len(items) != 1 || !strings.Contains(items[0].Detail, "sg-exposed") || status.Status != model.SourceRead {
		t.Fatalf("expected only the other group's finding, got %+v, %+v", items, status)
	}
}

func TestCloudPostureHuaweiDenyWinsPriorityTies(t *testing.T) {
	allow := `{"security_group_id":"sg-huawei","action":"allow","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"}`
	deny := `{"security_group_id":"sg-huawei","action":"deny","priority":10,"protocol":"tcp","multiport":"22","remote_ip_prefix":"::/0"}`
	for _, tc := range []struct {
		name, rules string
		want        int
	}{
		{"allow exported first", allow + "," + deny, 0},
		{"deny exported first", deny + "," + allow, 0},
		{"lower priority deny", strings.Replace(deny, `"priority":10`, `"priority":11`, 1) + "," + allow, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			items, status := importPostureTest(t, `{"security_group_rules":[`+tc.rules+`]}`)
			if len(items) != tc.want || status.Status != model.SourceRead {
				t.Fatalf("got %d findings and status %s; want %d findings and SourceRead", len(items), status.Status, tc.want)
			}
		})
	}
}

func TestCloudPostureEmptyMalformedAndFindingLimit(t *testing.T) {
	items, source := importPostureTest(t, `{"SecurityGroups":[],"Buckets":[]}`)
	if len(items) != 0 || source.Status != model.SourceRead {
		t.Fatalf("unexpected empty posture import: %+v, %+v", items, source)
	}
	items, source = importPostureTest(t, `{"SecurityGroups":"invalid"}`)
	if len(items) != 0 || source.Status != model.SourceNotFound {
		t.Fatalf("malformed posture should not be marked read: %+v, %+v", items, source)
	}
	path := putCloudAuditTestFile(t, t.TempDir(), "posture.json", `{"Buckets":[{"ACL":"public-read"},{"ACL":"public-read"}]}`)
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		items = readCloudAuditFile(shared.SourceFor(model.DimLogAudit, PartAudit), path, time.Time{}, 1)
	})
	if statuses := tracker.List(); len(items) != 1 || len(statuses) != 1 || statuses[0].Status != model.SourceHitLimit {
		t.Fatalf("posture results did not honor the finding limit: %+v, %+v", items, statuses)
	}
}

func importPostureTest(t *testing.T, snapshot string) ([]model.EventLogItem, model.SourceStatus) {
	t.Helper()
	path := putCloudAuditTestFile(t, t.TempDir(), "posture.json", snapshot)
	tracker := model.NewSourceTracker()
	var items []model.EventLogItem
	shared.WithSourceTracker(tracker, func() { items = CollectAudit(path, 0) })
	statuses := tracker.List()
	if len(statuses) != 1 || statuses[0].Source != path || statuses[0].Dimension != model.DimLogAudit || statuses[0].Part != PartAudit {
		t.Fatalf("unexpected posture source statuses: %+v", statuses)
	}
	return items, statuses[0]
}
