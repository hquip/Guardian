package cloud

import (
	"net/netip"
	"strings"
	"testing"

	"guardian/model"
)

func TestCloudNetworkExposure(t *testing.T) {
	rule := func(cidr, p string, lo, hi, priority int, allow bool) cloudIngress {
		t.Helper()
		r, ok := cloudRule(cidr, p, lo, hi, priority, allow)
		if !ok {
			t.Fatal("invalid fixture rule")
		}
		return r
	}
	ssh := rule("0.0.0.0/0", "tcp", 22, 22, 1, true)
	web := rule("0.0.0.0/0", "tcp", 443, 443, 1, true)
	permit := rule("0.0.0.0/0", "all", 0, 0, 100, true)
	deny := rule("0.0.0.0/0", "tcp", 22, 22, 50, false)
	public := cloudDefaultRoute{known: true, public: true, gateway: "igw-fixture"}
	private := cloudDefaultRoute{known: true, gateway: "nat-fixture"}
	for _, tc := range []struct {
		name      string
		w         cloudWorkload
		route     cloudDefaultRoute
		acl       []cloudIngress
		aclKnown  bool
		groups    map[string][]cloudIngress
		want, not string
		gap       bool
	}{
		{"AWS union", cloudWorkload{id: "eni-fixture", subnet: "subnet-x", ipv4: true, groups: []string{"sg-ssh", "sg-web"}}, public, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}, "sg-web": {web}}, "TCP/22, TCP/443", "", false},
		{"private address", cloudWorkload{groups: []string{"sg-ssh"}}, public, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}}, "", "", false},
		{"NAT only", cloudWorkload{ipv4: true, groups: []string{"sg-ssh"}}, private, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}}, "", "", false},
		{"ACL explicit deny", cloudWorkload{ipv4: true, groups: []string{"sg-ssh", "sg-web"}}, public, []cloudIngress{deny, permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}, "sg-web": {web}}, "TCP/443", "TCP/22", false},
		{"unattached", cloudWorkload{ipv4: true}, public, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}}, "", "", false},
		{"ordered groups deny ties", cloudWorkload{ipv4: true, groups: []string{"sg-ssh", "sg-deny"}}, public, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}, "sg-deny": {rule("0.0.0.0/0", "tcp", 22, 22, 1, false)}}, "", "", false},
		{"unknown ACL", cloudWorkload{ipv4: true, groups: []string{"sg-ssh"}}, public, nil, false, map[string][]cloudIngress{"sg-ssh": {ssh}}, "", "", true},
		{"unknown route", cloudWorkload{ipv4: true, groups: []string{"sg-ssh"}}, cloudDefaultRoute{}, []cloudIngress{permit}, true, map[string][]cloudIngress{"sg-ssh": {ssh}}, "", "", true},
		{"unknown group", cloudWorkload{ipv4: true, groups: []string{"sg-ssh"}}, public, []cloudIngress{permit}, true, nil, "", "", true},
		{"IPv6", cloudWorkload{ipv6: true, groups: []string{"sg-v6"}}, public, []cloudIngress{rule("::/0", "all", 0, 0, 1, true)}, true, map[string][]cloudIngress{"sg-v6": {rule("::/0", "tcp", 443, 443, 1, true)}}, "TCP/443", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := model.NewSourceTracker()
			inv := cloudNetworkInventory{"test", []cloudWorkload{tc.w}, tc.groups, map[string]cloudNetworkPath{tc.w.subnet: {tc.route, tc.route, tc.acl, tc.aclKnown}}}
			items := inv.evaluate(tr.Scope(model.DimLogAudit, PartLive))
			if tc.want == "" && len(items) != 0 || tc.want != "" && (len(items) != 1 || !strings.Contains(items[0].Detail, tc.want) || !strings.Contains(items[0].Detail, "igw-fixture")) {
				t.Fatalf("findings=%+v want %q", items, tc.want)
			}
			if tc.not != "" && strings.Contains(items[0].Detail, tc.not) {
				t.Fatalf("unexpected port: %+v", items)
			}
			if got := tr.List(); (len(got) > 0) != tc.gap || tc.gap && !got[0].Incomplete() {
				t.Fatalf("gaps=%+v", got)
			}
		})
	}
	t.Run("disjoint allowed prefixes", func(t *testing.T) {
		groups := []cloudIngress{rule("0.0.0.0/1", "tcp", 22, 22, 1, false), ssh}
		acl := []cloudIngress{rule("0.0.0.0/1", "tcp", 22, 22, 1, true)}
		if got := cloudExposedPorts(netip.MustParsePrefix("0.0.0.0/0"), groups, acl); len(got) != 0 {
			t.Fatalf("unexpected overlap: %v", got)
		}
	})
	for _, cidrs := range [][3]string{{"0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"}, {"::/0", "::/1", "8000::/1"}} {
		t.Run("split "+cidrs[0], func(t *testing.T) {
			world := netip.MustParsePrefix(cidrs[0])
			groups := []cloudIngress{rule(cidrs[1], "tcp", 22, 443, 1, true), rule(cidrs[2], "tcp", 443, 8443, 1, true)}
			acl := []cloudIngress{rule(cidrs[0], "all", 0, 0, 1, true)}
			if got := cloudExposedPorts(world, groups, acl); strings.Join(got, ",") != "TCP/443" {
				t.Fatalf("expected only common globally open port, got %v", got)
			}
			if got := cloudExposedPorts(world, groups[:1], acl); len(got) != 0 {
				t.Fatalf("a single half is not globally open: %v", got)
			}
			w := cloudWorkload{id: "eni-split", subnet: "subnet-x", ipv4: world.Addr().Is4(), ipv6: world.Addr().Is6(), groups: []string{"a", "b"}}
			inv := cloudNetworkInventory{"test", []cloudWorkload{w}, map[string][]cloudIngress{"a": groups[:1], "b": groups[1:]},
				map[string]cloudNetworkPath{w.subnet: {public, public, acl, true}}}
			got := inv.evaluate(model.NewSourceTracker().Scope(model.DimLogAudit, PartLive))
			if len(got) != 1 || !strings.Contains(got[0].Detail, "TCP/443") {
				t.Fatalf("split prefixes should reach inventory findings: %+v", got)
			}
		})
	}
}

const cloudFixtureAllow = `{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::fixture-bucket/*"}`
const cloudFixtureDeny = `{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::fixture-bucket/*","Condition":{"StringNotEquals":{"aws:PrincipalOrgID":"o-fixture"}}}`

func TestCloudStorageExposure(t *testing.T) {
	known := cloudPAB{Known: true}
	for _, tc := range []struct {
		name            string
		account, bucket cloudPAB
		acl, disabled   bool
		statements      string
		objects         []string
		count, score    int
	}{
		{"public policy and bucket ACL", known, known, true, false, cloudFixtureAllow, nil, 2, 90},
		{"private bucket public object", known, known, false, false, "", []string{"public.txt"}, 1, 90},
		{"historical block flags not retroactive", cloudPAB{Known: true, BlockPublicAcls: true, BlockPublicPolicy: true}, known, true, false, cloudFixtureAllow, nil, 2, 90},
		{"account blocks ACL and policy", cloudPAB{Known: true, IgnorePublicAcls: true, RestrictPublicBuckets: true}, known, true, false, cloudFixtureAllow, []string{"public.txt"}, 0, 0},
		{"combine known account and bucket controls", cloudPAB{Known: true, IgnorePublicAcls: true}, cloudPAB{Known: true, RestrictPublicBuckets: true}, true, false, cloudFixtureAllow, nil, 0, 0},
		{"known bucket blocks despite unknown account", cloudPAB{}, cloudPAB{Known: true, IgnorePublicAcls: true, RestrictPublicBuckets: true}, true, false, cloudFixtureAllow, nil, 0, 0},
		{"ownership enforced", known, known, true, true, "", []string{"public.txt"}, 0, 0},
		{"external deny", known, known, false, false, cloudFixtureAllow + "," + cloudFixtureDeny, nil, 0, 0},
		{"unknown account is not a block", cloudPAB{IgnorePublicAcls: true, RestrictPublicBuckets: true}, known, true, false, cloudFixtureAllow, nil, 2, 70},
		{"empty bucket", known, known, false, false, "", nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := cloudLivePolicy([]byte(`{"Statement":[` + tc.statements + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			b := cloudBucketExposure{name: "fixture-bucket", account: tc.account, bucket: tc.bucket, publicACL: tc.acl, aclsDisabled: tc.disabled, ownershipKnown: true, policy: p, publicObjects: tc.objects}
			got := b.evaluate()
			if len(got) != tc.count {
				t.Fatalf("findings=%+v; want %d", got, tc.count)
			}
			for _, item := range got {
				if item.RiskScore != tc.score || !strings.Contains(item.Detail, "fixture-bucket") {
					t.Fatalf("%+v", item)
				}
			}
		})
	}
	for _, bad := range []string{`{"Statement":false}`, `{}`, `{"Statement":null}`} {
		if _, err := cloudLivePolicy([]byte(bad)); err == nil {
			t.Fatalf("unexpected success: %s", bad)
		}
	}
}

func TestCloudObjectExposurePolicyDeny(t *testing.T) {
	policy, err := cloudLivePolicy([]byte(`{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::fixture-bucket/private/*"}}`))
	if err != nil {
		t.Fatal(err)
	}
	bucket := cloudBucketExposure{name: "fixture-bucket", awsPartition: "aws", policy: policy,
		account: cloudPAB{Known: true}, bucket: cloudPAB{Known: true}, ownershipKnown: true,
		publicObjects: []string{"private/test.txt", "public/test.txt"}}
	got := bucket.evaluate()
	if len(got) != 1 || !strings.Contains(got[0].Detail, "public/test.txt") {
		t.Fatalf("expected only the object not covered by the deny, got %+v", got)
	}
}

func TestCloudS3RestrictedBucketACL(t *testing.T) {
	policy, err := cloudLivePolicy([]byte(`{"Statement":[` + cloudFixtureAllow + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	bucket := cloudBucketExposure{name: "fixture-bucket", awsPartition: "aws", policy: policy, publicACL: true,
		account: cloudPAB{Known: true, RestrictPublicBuckets: true}, bucket: cloudPAB{Known: true},
		ownershipKnown: true, publicObjects: []string{"public.txt"}}
	if got := bucket.evaluate(); len(got) != 0 {
		t.Fatalf("expected public policy to activate the S3 bucket-wide restriction, got %+v", got)
	}
	bucket.policy = nil
	if got := bucket.evaluate(); len(got) != 2 || got[0].RiskScore != 90 || got[1].RiskScore != 90 {
		t.Fatalf("without a public policy, RestrictPublicBuckets alone must not suppress ACL findings: %+v", got)
	}
	bucket.policyUnreadable = true
	if got := bucket.evaluate(); len(got) != 2 || got[0].RiskScore != 70 || got[1].RiskScore != 70 {
		t.Fatalf("with an unreadable policy, ACL findings must be unverified: %+v", got)
	}
}

func TestCloudOSSPolicySourceConditions(t *testing.T) {
	for _, tc := range []struct {
		condition string
		public    bool
	}{
		{`{"StringEquals":{"acs:sOuRcEvPc":"vpc-fixture"}}`, false},
		{`{"IpAddress":{"ACS:SourceIP":["198.51.100.0/24"]}}`, false},
		{`{"StringLike":{"acs:SourceVpc":"vpc-*"}}`, true},
		{`{"NotIpAddress":{"acs:SourceIp":"198.51.100.0/24"}}`, true},
	} {
		t.Run(tc.condition, func(t *testing.T) {
			policy, err := cloudLivePolicy([]byte(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"oss:GetObject","Resource":"acs:oss:*:*:fixture-bucket/*","Condition":` + tc.condition + `}}`))
			if err != nil {
				t.Fatal(err)
			}
			bucket := cloudBucketExposure{provider: "Aliyun OSS", name: "fixture-bucket", policy: policy,
				account: cloudPAB{Known: true}, bucket: cloudPAB{Known: true}}
			if got := bucket.evaluate(); (len(got) > 0) != tc.public {
				t.Fatalf("public=%v, got %+v", tc.public, got)
			}
		})
	}
}
