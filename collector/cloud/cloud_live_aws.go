package cloud

import (
	"bufio"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/model"
)

func cloudAWSCredentials() cloudCredentials {
	if key, secret := cloudEnv("AWS_ACCESS_KEY_ID"), cloudEnv("AWS_SECRET_ACCESS_KEY"); key != "" || secret != "" {
		return cloudCredentials{key, secret, cloudEnv("AWS_SESSION_TOKEN")}
	}
	file := cloudEnv("AWS_SHARED_CREDENTIALS_FILE")
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return cloudCredentials{}
		}
		file = filepath.Join(home, ".aws", "credentials")
	}
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return cloudCredentials{}
	}
	f, err := os.Open(file)
	if err != nil {
		return cloudCredentials{}
	}
	defer f.Close()
	profile := cloudEnv("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
	if profile == "" {
		profile = "default"
	}
	var cred cloudCredentials
	selected := false
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			selected = strings.TrimSpace(line[1:len(line)-1]) == profile
		} else if selected {
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			switch strings.TrimSpace(key) {
			case "aws_access_key_id":
				cred.key = value
			case "aws_secret_access_key":
				cred.secret = value
			case "aws_session_token":
				cred.token = value
			}
		}
	}
	if scan.Err() != nil {
		return cloudCredentials{}
	}
	return cred
}

var cloudAWSAccount = regexp.MustCompile("^[0-9]{12}$")

func cloudAWSDomain(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "amazonaws.com.cn"
	}
	return "amazonaws.com"
}

func (c cloudLiveClient) awsXML(service, action, version, token string, out any) error {
	q := url.Values{"Action": {action}, "Version": {version}}
	if token != "" {
		q.Set("NextToken", token)
	}
	host := service + "." + c.region + "." + cloudAWSDomain(c.region)
	data, err := c.aws(service, c.region, host, "/", "", q)
	if err != nil {
		return err
	}
	if err := cloudXML(data, out); err != nil {
		return err
	}
	var envelope struct{ XMLName xml.Name }
	if err := cloudXML(data, &envelope); err != nil || envelope.XMLName.Local != action+"Response" {
		return errors.New("云 API 响应类型不匹配")
	}
	return nil
}

type cloudEC2Page[T any] struct {
	Instances []struct {
		Items []T `xml:"instancesSet>item"`
	} `xml:"reservationSet>item"`
	Interfaces []T    `xml:"networkInterfaceSet>item"`
	Groups     []T    `xml:"securityGroupInfo>item"`
	Routes     []T    `xml:"routeTableSet>item"`
	ACLs       []T    `xml:"networkAclSet>item"`
	Token      string `xml:"nextToken"`
}

func cloudEC2Inventory[T any](c cloudLiveClient, action string) ([]T, bool) {
	var items []T
	var token string
	seen := make(map[string]bool)
	source := "aws ec2 " + action
	for page := 0; page < cloudMaxPages; page++ {
		var v cloudEC2Page[T]
		if err := c.awsXML("ec2", action, "2016-11-15", token, &v); err != nil {
			c.failed(source, err)
			return items, false
		}
		for _, reservation := range v.Instances {
			items = append(items, reservation.Items...)
		}
		items = append(items, v.Interfaces...)
		items = append(items, v.Groups...)
		items = append(items, v.Routes...)
		items = append(items, v.ACLs...)
		token = v.Token
		if token == "" {
			c.scope.Read(source, len(items), "")
			return items, true
		}
		if seen[token] {
			break
		}
		seen[token] = true
	}
	c.scope.HitLimit(source, len(items), "分页未完整读取")
	return items, false
}

type cloudAWSInstance struct {
	ID    string `xml:"instanceId"`
	State string `xml:"instanceState>name"`
}
type cloudAWSENI struct {
	ID         string   `xml:"networkInterfaceId"`
	Instance   string   `xml:"attachment>instanceId"`
	VPC        string   `xml:"vpcId"`
	Subnet     string   `xml:"subnetId"`
	Status     string   `xml:"status"`
	PublicIPv4 string   `xml:"association>publicIp"`
	PublicIPs  []string `xml:"privateIpAddressesSet>item>association>publicIp"`
	IPv6       []string `xml:"ipv6AddressesSet>item>ipv6Address"`
	Groups     []string `xml:"groupSet>item>groupId"`
}
type cloudAWSGroup struct {
	ID    string `xml:"groupId"`
	Rules []struct {
		Proto string   `xml:"ipProtocol"`
		From  int      `xml:"fromPort"`
		To    int      `xml:"toPort"`
		IPv4  []string `xml:"ipRanges>item>cidrIp"`
		IPv6  []string `xml:"ipv6Ranges>item>cidrIpv6"`
	} `xml:"ipPermissions>item"`
}
type cloudAWSRouteTable struct {
	VPC    string `xml:"vpcId"`
	Routes []struct {
		IPv4       string `xml:"destinationCidrBlock"`
		IPv6       string `xml:"destinationIpv6CidrBlock"`
		Gateway    string `xml:"gatewayId"`
		NAT        string `xml:"natGatewayId"`
		EgressOnly string `xml:"egressOnlyInternetGatewayId"`
		State      string `xml:"state"`
	} `xml:"routeSet>item"`
	Associations []struct {
		Subnet string `xml:"subnetId"`
		Main   bool   `xml:"main"`
	} `xml:"associationSet>item"`
}
type cloudAWSACL struct {
	Subnets []string `xml:"associationSet>item>subnetId"`
	Rules   []struct {
		IPv4     string `xml:"cidrBlock"`
		IPv6     string `xml:"ipv6CidrBlock"`
		Protocol string `xml:"protocol"`
		Action   string `xml:"ruleAction"`
		Number   int    `xml:"ruleNumber"`
		Egress   bool   `xml:"egress"`
		From     int    `xml:"portRange>from"`
		To       int    `xml:"portRange>to"`
	} `xml:"entrySet>item"`
}

func (c cloudLiveClient) awsNetwork() []model.EventLogItem {
	instances, _ := cloudEC2Inventory[cloudAWSInstance](c, "DescribeInstances")
	enis, _ := cloudEC2Inventory[cloudAWSENI](c, "DescribeNetworkInterfaces")
	groups, _ := cloudEC2Inventory[cloudAWSGroup](c, "DescribeSecurityGroups")
	routes, routesOK := cloudEC2Inventory[cloudAWSRouteTable](c, "DescribeRouteTables")
	acls, aclsOK := cloudEC2Inventory[cloudAWSACL](c, "DescribeNetworkAcls")
	inventory := cloudNetworkInventory{provider: "AWS EC2", groups: make(map[string][]cloudIngress), paths: make(map[string]cloudNetworkPath)}
	states := make(map[string]string)
	for _, i := range instances {
		states[i.ID] = i.State
	}
	for _, e := range enis {
		if e.Status != "in-use" {
			continue
		}
		switch states[e.Instance] {
		case "stopped", "stopping", "terminated", "shutting-down":
			continue
		}
		w := cloudWorkload{id: e.ID, vpc: e.VPC, subnet: e.Subnet, groups: e.Groups, ipv4: e.PublicIPv4 != ""}
		for _, ip := range e.PublicIPs {
			w.ipv4 = w.ipv4 || ip != ""
		}
		for _, ip := range e.IPv6 {
			w.ipv6 = w.ipv6 || cloudPublicIPv6(ip)
		}
		inventory.workloads = append(inventory.workloads, w)
	}
	for _, g := range groups {
		var rules []cloudIngress
		valid := true
		for _, p := range g.Rules {
			for _, cidr := range append(p.IPv4, p.IPv6...) {
				rule, ok := cloudRule(cidr, p.Proto, p.From, p.To, 0, true)
				valid = valid && ok
				if ok {
					rules = append(rules, rule)
				}
			}
		}
		if valid {
			inventory.groups[g.ID] = rules
		}
	}
	type routePair struct{ ipv4, ipv6 cloudDefaultRoute }
	main, explicit := make(map[string]routePair), make(map[string]routePair)
	for _, table := range routes {
		pair := routePair{ipv4: cloudDefaultRoute{known: true}, ipv6: cloudDefaultRoute{known: true}}
		for _, route := range table.Routes {
			gateway := route.Gateway
			if gateway == "" {
				gateway = route.NAT + route.EgressOnly
			}
			def := cloudDefaultRoute{known: route.State != "", public: route.State == "active" && strings.HasPrefix(gateway, "igw-"), gateway: gateway}
			if route.IPv4 == "0.0.0.0/0" {
				pair.ipv4 = def
			}
			if route.IPv6 == "::/0" {
				pair.ipv6 = def
			}
		}
		for _, a := range table.Associations {
			if a.Main {
				main[table.VPC] = pair
			}
			if a.Subnet != "" {
				explicit[a.Subnet] = pair
			}
		}
	}
	for _, w := range inventory.workloads {
		path := inventory.paths[w.subnet]
		pair, ok := explicit[w.subnet]
		if !ok && routesOK {
			pair = main[w.vpc]
		}
		path.ipv4, path.ipv6 = pair.ipv4, pair.ipv6
		inventory.paths[w.subnet] = path
	}
	for _, acl := range acls {
		var rules []cloudIngress
		valid := aclsOK
		for _, entry := range acl.Rules {
			if entry.Egress {
				continue
			}
			cidr := entry.IPv4
			if cidr == "" {
				cidr = entry.IPv6
			}
			rule, ok := cloudRule(cidr, entry.Protocol, entry.From, entry.To, entry.Number, entry.Action == "allow")
			valid = valid && ok && (entry.Action == "allow" || entry.Action == "deny")
			if ok {
				rules = append(rules, rule)
			}
		}
		cloudIngressOrder(rules)
		for _, subnet := range acl.Subnets {
			path := inventory.paths[subnet]
			path.acl, path.aclKnown = rules, valid
			inventory.paths[subnet] = path
		}
	}
	return inventory.evaluate(c.scope)
}

func (c cloudLiveClient) aws(service, region, host, path, account string, q url.Values) ([]byte, error) {
	u := cloudURL(c.endpoint, host, path, q)
	return c.request(u, func(r *http.Request) {
		if account != "" {
			r.Header.Set("X-Amz-Account-Id", account)
		}
		cloudAWSSign(r, c.creds, region, service, time.Now())
	})
}

func cloudAbsent(err error, code string) bool {
	var api *cloudLiveError
	return errors.As(err, &api) && api.status == 404 && api.code == code
}

func (c cloudLiveClient) awsPAB(source, service, region, host, path, account string) cloudPAB {
	data, err := c.aws(service, region, host, path, account, nil)
	if cloudAbsent(err, "NoSuchPublicAccessBlockConfiguration") {
		c.scope.Read(source, 0, "未配置")
		return cloudPAB{Known: true}
	}
	var block struct {
		XMLName xml.Name `xml:"PublicAccessBlockConfiguration"`
		cloudPAB
	}
	if err == nil {
		err = cloudXML(data, &block)
	}
	if err != nil {
		c.failed(source, err)
		return cloudPAB{}
	}
	c.scope.Read(source, 1, "")
	block.Known = true
	return block.cloudPAB
}

func (c cloudLiveClient) collectAWS(account string) []model.EventLogItem {
	if account == "" {
		var identity struct {
			Account string `xml:"GetCallerIdentityResult>Account"`
		}
		err := c.awsXML("sts", "GetCallerIdentity", "2011-06-15", "", &identity)
		if err == nil && !cloudAWSAccount.MatchString(identity.Account) {
			err = errors.New("无法读取有效的 AWS 账号 ID")
		}
		if err != nil {
			c.failed("aws sts GetCallerIdentity", err)
		} else {
			account = identity.Account
			c.scope.Read("aws sts GetCallerIdentity", 1, "")
		}
	}
	var pab cloudPAB
	if cloudAWSAccount.MatchString(account) {
		host := account + ".s3-control." + c.region + "." + cloudAWSDomain(c.region)
		pab = c.awsPAB("aws s3-control GetPublicAccessBlock", "s3", c.region, host, "/v20180820/configuration/publicAccessBlock", account)
	} else {
		c.scope.MissingDep("aws s3-control GetPublicAccessBlock", "缺少有效账号 ID；可使用 -cloud-account 指定")
	}
	findings := c.awsNetwork()
	return append(findings, c.awsBuckets(pab)...)
}

var cloudS3Bucket = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

func (c cloudLiveClient) awsBuckets(account cloudPAB) []model.EventLogItem {
	var findings []model.EventLogItem
	var list struct {
		XMLName xml.Name `xml:"ListAllMyBucketsResult"`
		Buckets []struct {
			Name         string
			BucketRegion string
		} `xml:"Buckets>Bucket"`
		ContinuationToken string
	}
	source := "aws s3 ListBuckets"
	host := "s3." + c.region + "." + cloudAWSDomain(c.region)
	data, err := c.aws("s3", c.region, host, "/", "", url.Values{"max-buckets": {strconv.Itoa(cloudMaxBuckets)}})
	if err == nil {
		err = cloudXML(data, &list)
	}
	if err != nil {
		c.failed(source, err)
		return nil
	}
	if len(list.Buckets) > cloudMaxBuckets || list.ContinuationToken != "" {
		c.scope.HitLimit(source, min(len(list.Buckets), cloudMaxBuckets), "仅检查首批存储桶")
	} else {
		c.scope.Read(source, len(list.Buckets), "")
	}
	for _, bucket := range list.Buckets[:min(len(list.Buckets), cloudMaxBuckets)] {
		if c.ctx.Err() != nil {
			c.failed("aws s3 bucket controls", c.ctx.Err())
			break
		}
		if !cloudS3Bucket.MatchString(bucket.Name) {
			c.scope.MissingDep("aws s3 bucket controls", "无法处理无效或旧式存储桶名称")
			continue
		}
		region := bucket.BucketRegion
		if !cloudRegionName(region) {
			region = c.region
		}
		findings = append(findings, c.awsBucket(bucket.Name, region, account)...)
	}
	return findings
}

type cloudAWSBucketAPI struct {
	cloudLiveClient
	bucket, region string
}

func (b *cloudAWSBucketAPI) get(path string, q url.Values) ([]byte, error) {
	do := func() ([]byte, error) {
		host := "s3." + b.region + "." + cloudAWSDomain(b.region)
		// Path style also avoids TLS wildcard mismatches for bucket names containing dots.
		return b.aws("s3", b.region, host, "/"+b.bucket+path, "", q)
	}
	data, err := do()
	var api *cloudLiveError
	if b.endpoint == nil && errors.As(err, &api) && (api.status == 301 || api.status == 400) && cloudRegionName(api.region) && api.region != b.region {
		b.region = api.region
		return do()
	}
	return data, err
}

func (c cloudLiveClient) awsBucket(name, region string, account cloudPAB) []model.EventLogItem {
	api := cloudAWSBucketAPI{cloudLiveClient: c, bucket: name, region: region}
	partition := "aws"
	switch {
	case strings.HasPrefix(region, "cn-"):
		partition = "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		partition = "aws-us-gov"
	}
	b := cloudBucketExposure{provider: "AWS S3", name: name, account: account, awsPartition: partition}
	base := "aws s3 " + name + " "
	doXML := func(operation, key, absent string, result any) bool {
		data, err := api.get("", url.Values{key: {""}})
		if absent != "" && cloudAbsent(err, absent) {
			c.scope.Read(base+operation, 0, "未配置")
			return true
		}
		if err == nil {
			err = cloudXML(data, result)
		}
		if err != nil {
			c.failed(base+operation, err)
			return false
		}
		c.scope.Read(base+operation, 1, "")
		return true
	}
	var pab struct {
		XMLName xml.Name `xml:"PublicAccessBlockConfiguration"`
		cloudPAB
	}
	pab.Known = doXML("GetPublicAccessBlock", "publicAccessBlock", "NoSuchPublicAccessBlockConfiguration", &pab)
	b.bucket = pab.cloudPAB
	var ownership struct {
		XMLName   xml.Name `xml:"OwnershipControls"`
		Ownership string   `xml:"Rule>ObjectOwnership"`
	}
	b.ownershipKnown = doXML("GetBucketOwnershipControls", "ownershipControls", "OwnershipControlsNotFoundError", &ownership)
	b.aclsDisabled = ownership.Ownership == "BucketOwnerEnforced"
	var acl cloudStorageACL
	if doXML("GetBucketAcl", "acl", "", &acl) {
		b.publicACL = acl.public()
	}
	data, err := api.get("", url.Values{"policy": {""}})
	if cloudAbsent(err, "NoSuchBucketPolicy") {
		c.scope.Read(base+"GetBucketPolicy", 0, "未配置")
	} else {
		if err == nil {
			b.policy, err = cloudLivePolicy(data)
		}
		if err != nil {
			b.policyUnreadable = true
			c.failed(base+"GetBucketPolicy", err)
		} else {
			c.scope.Read(base+"GetBucketPolicy", len(b.policy), "")
		}
	}
	if !b.aclsDisabled && !b.account.effective(b.bucket).IgnorePublicAcls {
		b.publicObjects = api.sampleObjects()
	}
	return b.evaluate()
}

func (b *cloudAWSBucketAPI) sampleObjects() []string {
	base := "aws s3 " + b.bucket + " "
	var list struct {
		XMLName   xml.Name `xml:"ListBucketResult"`
		Objects   []string `xml:"Contents>Key"`
		Truncated bool     `xml:"IsTruncated"`
	}
	data, err := b.get("", url.Values{"list-type": {"2"}, "max-keys": {strconv.Itoa(b.sample)}, "encoding-type": {"url"}})
	if err == nil {
		err = cloudXML(data, &list)
	}
	if err != nil {
		b.failed(base+"ListObjectsV2", err)
		return nil
	}
	keys := list.Objects[:min(len(list.Objects), b.sample)]
	if list.Truncated || len(keys) < len(list.Objects) {
		b.scope.HitLimit(base+"ListObjectsV2", len(keys), "对象 ACL 仅抽样检查")
	} else {
		b.scope.Read(base+"ListObjectsV2", len(keys), "")
	}
	var public []string
	for i, key := range keys {
		source := fmt.Sprintf("%sGetObjectAcl #%d", base, i+1)
		key, err := url.PathUnescape(key)
		var acl cloudStorageACL
		if err == nil {
			data, err = b.get("/"+key, url.Values{"acl": {""}})
			if err == nil {
				err = cloudXML(data, &acl)
			}
		}
		if err != nil {
			b.failed(source, err)
			continue
		}
		b.scope.Read(source, 1, "")
		if acl.public() {
			public = append(public, key)
		}
	}
	return public
}
