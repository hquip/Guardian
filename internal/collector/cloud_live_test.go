package collector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

const cloudTestPrivateACL = "<AccessControlPolicy><AccessControlList/></AccessControlPolicy>"
const cloudTestPublicACL = "<AccessControlPolicy><AccessControlList><Grant><Grantee><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee></Grant></AccessControlList></AccessControlPolicy>"

func cloudAWSFixture(t *testing.T, mode string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fixture-key/") || r.Header.Get("X-Amz-Security-Token") != "fixture-token" {
			t.Errorf("unexpected AWS method %s or missing signed credentials", r.Method)
			http.Error(w, "bad request", 400)
			return
		}
		xml := func(text string) { fmt.Fprint(w, text) }
		apiError := func(status int, code string) { w.WriteHeader(status); xml("<Error><Code>" + code + "</Code></Error>") }
		q := r.URL.Query()
		if action := q.Get("Action"); action != "" {
			switch action {
			case "GetCallerIdentity":
				xml("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")
			case "DescribeInstances":
				xml("<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-fixture</instanceId><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>")
			case "DescribeNetworkInterfaces":
				xml("<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><networkInterfaceId>eni-fixture</networkInterfaceId><vpcId>vpc-fixture</vpcId><subnetId>subnet-fixture</subnetId><status>in-use</status><attachment><instanceId>i-fixture</instanceId></attachment><association><publicIp>198.51.100.10</publicIp></association><groupSet><item><groupId>sg-fixture</groupId></item></groupSet></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>")
			case "DescribeSecurityGroups":
				xml("<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-fixture</groupId><ipPermissions><item><ipProtocol>tcp</ipProtocol><fromPort>22</fromPort><toPort>22</toPort><ipRanges><item><cidrIp>0.0.0.0/0</cidrIp></item></ipRanges></item></ipPermissions></item></securityGroupInfo></DescribeSecurityGroupsResponse>")
			case "DescribeRouteTables":
				if mode == "unreadable" {
					apiError(503, "Unavailable")
					return
				}
				xml("<DescribeRouteTablesResponse><routeTableSet><item><vpcId>vpc-fixture</vpcId><associationSet><item><main>true</main></item></associationSet><routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-fixture</gatewayId><state>active</state></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>")
			case "DescribeNetworkAcls":
				decision := "allow"
				if mode == "closed" {
					decision = "deny"
				}
				xml("<DescribeNetworkAclsResponse><networkAclSet><item><associationSet><item><subnetId>subnet-fixture</subnetId></item></associationSet><entrySet><item><cidrBlock>0.0.0.0/0</cidrBlock><protocol>-1</protocol><ruleAction>" + decision + "</ruleAction><ruleNumber>100</ruleNumber><egress>false</egress></item></entrySet></item></networkAclSet></DescribeNetworkAclsResponse>")
			default:
				t.Errorf("unexpected AWS action %s", action)
				apiError(400, "UnexpectedAction")
			}
			return
		}
		switch r.URL.Path {
		case "/v20180820/configuration/publicAccessBlock":
			if r.Header.Get("X-Amz-Account-Id") != "123456789012" || !strings.Contains(r.Header.Get("Authorization"), "host;x-amz-account-id;") {
				t.Error("unsigned or missing S3 Control account")
			}
			switch mode {
			case "closed":
				xml("<PublicAccessBlockConfiguration><IgnorePublicAcls>true</IgnorePublicAcls><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>")
			case "unreadable-policy":
				xml("<PublicAccessBlockConfiguration><RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>")
			case "unreadable":
				apiError(403, "AccessDenied")
			default:
				apiError(404, "NoSuchPublicAccessBlockConfiguration")
			}
		case "/":
			xml("<ListAllMyBucketsResult><Buckets><Bucket><Name>fixture-bucket</Name><BucketRegion>us-east-1</BucketRegion></Bucket></Buckets></ListAllMyBucketsResult>")
		case "/fixture-bucket":
			switch {
			case q.Has("ownershipControls"):
				apiError(404, "OwnershipControlsNotFoundError")
			case q.Has("publicAccessBlock"):
				apiError(404, "NoSuchPublicAccessBlockConfiguration")
			case q.Has("policy"):
				switch mode {
				case "closed":
					xml(`{"Statement":` + cloudFixtureAllow + `}`)
				case "unreadable", "unreadable-policy":
					apiError(403, "AccessDenied")
				default:
					apiError(404, "NoSuchBucketPolicy")
				}
			case q.Has("acl"):
				if mode == "closed" || mode == "unreadable" || mode == "unreadable-policy" {
					xml(cloudTestPublicACL)
				} else {
					xml(cloudTestPrivateACL)
				}
			case q.Get("list-type") == "2":
				if mode == "closed" {
					t.Error("objects listed despite known ACL block")
				}
				xml("<ListBucketResult><IsTruncated>true</IsTruncated><EncodingType>url</EncodingType><Contents><Key>dir%2Fpublic%20%2B.txt</Key></Contents></ListBucketResult>")
			default:
				t.Error("unexpected bucket request")
				apiError(400, "UnexpectedRequest")
			}
		case "/fixture-bucket/dir/public +.txt":
			if !q.Has("acl") || !strings.Contains(r.URL.EscapedPath(), "%2B") {
				t.Error("object request lacks correct signed encoding or ACL subresource")
			}
			xml(cloudTestPublicACL)
		default:
			t.Error("unexpected AWS resource request")
			apiError(400, "UnexpectedRequest")
		}
	}))
}

func cloudTestAWSEnv(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
	t.Setenv("AWS_SESSION_TOKEN", "fixture-token")
	t.Setenv("AWS_REGION", "us-east-1")
}

func TestCloudLiveAWS(t *testing.T) {
	cloudTestAWSEnv(t)
	for _, mode := range []string{"open", "closed", "unreadable", "unreadable-policy"} {
		t.Run(mode, func(t *testing.T) {
			server := cloudAWSFixture(t, mode)
			defer server.Close()
			opt := ScanOptions{CloudLive: true, CloudProvider: "aws", CloudEndpoint: server.URL, CloudObjectSample: 1}
			tr := NewSourceTracker()
			var findings []EventLogItem
			WithSourceTracker(tr, func() { findings = CollectCloudLive(opt) })
			status := map[string]SourceState{}
			for _, source := range tr.List() {
				if source.Dimension != DimLogAudit || source.Part != partCloudLive {
					t.Fatalf("incorrect status scope: %+v", source)
				}
				status[source.Source] = source.Status
			}
			switch mode {
			case "open":
				if len(findings) != 2 || findings[0].RiskScore != 90 || !strings.Contains(findings[0].Detail, "eni-fixture") || !strings.Contains(findings[1].Detail, "dir/public +.txt") {
					t.Fatalf("incorrect open findings: %+v", findings)
				}
				if status["aws s3 fixture-bucket ListObjectsV2"] != SourceHitLimit {
					t.Fatalf("missing sample limit: %v", status)
				}
			case "closed":
				if len(findings) != 0 {
					t.Fatalf("unexpected findings: %+v", findings)
				}
				for _, source := range tr.List() {
					if source.Incomplete() {
						t.Fatalf("known closed should be readable: %+v", source)
					}
				}
			case "unreadable":
				if len(findings) != 2 || findings[0].RiskScore != 70 || findings[1].RiskScore != 70 {
					t.Fatalf("expected only unverified storage findings: %+v", findings)
				}
				if status["aws s3-control GetPublicAccessBlock"] != SourceNoPermission ||
					status["aws s3 fixture-bucket GetBucketPolicy"] != SourceNoPermission ||
					status["aws ec2 DescribeRouteTables"] != SourceMissingDep {
					t.Fatalf("missing read errors: %v", status)
				}
			case "unreadable-policy":
				if len(findings) != 3 || findings[1].RiskScore != 70 || findings[2].RiskScore != 70 {
					t.Fatalf("expected both storage findings to be unverified: %+v", findings)
				}
				if status["aws s3-control GetPublicAccessBlock"] != SourceRead ||
					status["aws s3 fixture-bucket GetBucketPolicy"] != SourceNoPermission {
					t.Fatalf("missing known restriction or policy read error: %v", status)
				}
			}
			if binary := os.Getenv("GUARDIAN_CLOUD_TEST_BINARY"); binary != "" && (mode == "open" || mode == "closed") {
				cmd := exec.Command(binary, "-cli", "-cloud-live", "-cloud-provider", "aws", "-cloud-endpoint", server.URL,
					"-skip", "process,network,persistence,accounts,filetimeline,weblog,cmdhistory,integrity,rules")
				raw, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("CLI: %v\n%s", err, raw)
				}
				output := string(raw)
				open := mode == "open"
				if strings.Contains(output, "eni-fixture") != open || strings.Contains(output, "dir/public +.txt") != open {
					t.Fatalf("wrong CLI results:\n%s", output)
				}
				for _, line := range strings.Split(output, "\n") {
					if strings.Contains(line, "eni-fixture") || strings.Contains(line, "dir/public +.txt") {
						t.Log(line)
					}
				}
				if !open {
					t.Log("CLI returned successfully: no fixture ENI or object exposure")
				}
			}
		})
	}
}

func TestCloudLiveAliyun(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture-key")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture-secret")
	t.Setenv("ALIBABA_CLOUD_REGION_ID", "cn-hangzhou")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" {
			t.Error("non-read-only request")
		}
		if action := q.Get("Action"); action != "" {
			if q.Get("Signature") == "" || q.Get("AccessKeyId") != "fixture-key" {
				t.Error("unsigned ECS request")
			}
			switch action {
			case "DescribeInstances":
				fmt.Fprint(w, `{"TotalCount":1,"Instances":{"Instance":[{"InstanceId":"i-ali-fixture","Status":"Running","PublicIpAddress":{"IpAddress":["198.51.100.20"]},"VpcAttributes":{"VpcId":"vpc-fixture","VSwitchId":"vsw-fixture"},"SecurityGroupIds":{"SecurityGroupId":["sg-fixture"]},"NetworkInterfaces":{"NetworkInterface":[{"Type":"Primary","Ipv6Sets":{"Ipv6Set":[{"Ipv6Address":"2001:db8::20"}]}},{"Type":"Secondary","NetworkInterfaceId":"eni-ali-fixture","VSwitchId":"vsw-second","SecurityGroupIds":{"SecurityGroupId":["sg-second"]},"PrivateIpSets":{"PrivateIpSet":[{"AssociatedPublicIp":{"PublicIpAddress":"198.51.100.21"}}]}}]}}]}}`)
			case "DescribeIpv6Addresses":
				fmt.Fprint(w, `{"Ipv6Addresses":{"Ipv6Address":[{"Ipv6Address":"2001:db8::20","Ipv6InternetBandwidth":{"Ipv6InternetBandwidthId":"ipv6bw-fixture","BusinessStatus":"Normal","Bandwidth":10}}]}}`)
			case "DescribeSecurityGroupAttribute":
				if q.Get("SecurityGroupId") == "sg-second" {
					fmt.Fprint(w, `{"Permissions":{"Permission":[{"SourceCidrIp":"0.0.0.0/0","IpProtocol":"TCP","PortRange":"8443/8443","Policy":"Accept","Priority":"1"}]}}`)
					return
				}
				fmt.Fprint(w, `{"Permissions":{"Permission":[{"SourceCidrIp":"0.0.0.0/0","Ipv6SourceCidrIp":"::/0","IpProtocol":"TCP","PortRange":"443/443","Policy":"Accept","Priority":"1"},{"SourceCidrIp":"0.0.0.0/0","IpProtocol":"TCP","PortRange":"443/443","Policy":"Drop","Priority":2}]}}`)
			case "DescribeVSwitchAttributes":
				fmt.Fprint(w, `{"VSwitchId":"vsw-fixture","RouteTable":{"RouteTableId":"rtb-fixture"},"NetworkAclId":"acl-fixture"}`)
			case "DescribeRouteEntryList":
				fmt.Fprint(w, `{"RouteEntrys":{"RouteEntry":[{"DestinationCidrBlock":"0.0.0.0/0","Status":"Available","NextHops":{"NextHop":[{"NextHopType":"Ipv4Gateway","NextHopId":"ipv4gw-fixture"}]}},{"DestinationCidrBlock":"::/0","Status":"Available","NextHops":{"NextHop":[{"NextHopType":"IPv6Gateway","NextHopId":"ipv6gw-fixture"}]}}]}}`)
			case "DescribeNetworkAclAttributes":
				fmt.Fprint(w, `{"NetworkAclAttribute":{"IngressAclEntries":{"IngressAclEntry":[{"SourceCidrIp":"0.0.0.0/0","Protocol":"all","Port":"-1/-1","Policy":"accept"},{"SourceCidrIp":"::/0","Protocol":"all","Port":"-1/-1","Policy":"accept"}]}}}`)
			default:
				t.Errorf("unexpected RPC action %s", action)
				w.WriteHeader(400)
			}
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "OSS4-HMAC-SHA256 Credential=fixture-key/") {
			t.Error("unsigned OSS request")
		}
		switch {
		case q.Has("publicAccessBlock"):
			fmt.Fprint(w, "<PublicAccessBlockConfiguration><BlockPublicAccess>false</BlockPublicAccess></PublicAccessBlockConfiguration>")
		case r.URL.Path == "/":
			fmt.Fprint(w, "<ListAllMyBucketsResult><Buckets><Bucket><Name>fixture-oss</Name><Location>oss-cn-hangzhou</Location></Bucket></Buckets></ListAllMyBucketsResult>")
		case q.Has("acl") && r.URL.Path == "/fixture-oss/":
			fmt.Fprint(w, "<AccessControlPolicy><AccessControlList><Grant>private</Grant></AccessControlList></AccessControlPolicy>")
		case q.Has("policy"):
			w.WriteHeader(404)
			fmt.Fprint(w, "<Error><Code>NoSuchBucketPolicy</Code></Error>")
		case q.Get("list-type") == "2":
			fmt.Fprint(w, "<ListBucketResult><Contents><Key>test.txt</Key></Contents></ListBucketResult>")
		case q.Has("acl") && r.URL.Path == "/fixture-oss/test.txt":
			fmt.Fprint(w, "<AccessControlPolicy><AccessControlList><Grant>public-read</Grant></AccessControlList></AccessControlPolicy>")
		default:
			t.Error("unexpected OSS request")
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	tr := NewSourceTracker()
	var findings []EventLogItem
	WithSourceTracker(tr, func() {
		findings = CollectCloudLive(ScanOptions{CloudLive: true, CloudProvider: "aliyun", CloudEndpoint: server.URL})
	})
	if len(findings) != 4 || !strings.Contains(findings[0].Detail, "eni-ali-fixture") ||
		!strings.Contains(findings[0].Detail, "TCP/8443") || !strings.Contains(findings[0].Detail, "vsw-second") ||
		!strings.Contains(findings[1].Detail, "TCP/443") || !strings.Contains(findings[2].Detail, "ipv6gw-fixture") ||
		!strings.Contains(findings[3].Detail, "test.txt") {
		t.Fatalf("incorrect Aliyun findings: %+v", findings)
	}
	for _, s := range tr.List() {
		if s.Incomplete() {
			t.Fatalf("unexpected source gap: %+v", s)
		}
	}
}

func TestCloudLiveDefaultsOff(t *testing.T) {
	cloudTestAWSEnv(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	r := ScanAll()
	if calls.Load() != 0 {
		t.Fatalf("ScanAll called cloud endpoint %d times", calls.Load())
	}
	for _, s := range r.Sources {
		if s.Part == partCloudLive {
			t.Fatalf("unexpected live collector source: %+v", s)
		}
	}
}
