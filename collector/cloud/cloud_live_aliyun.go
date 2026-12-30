package cloud

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"guardian/model"
)

type cloudStorageACL struct {
	XMLName xml.Name `xml:"AccessControlPolicy"`
	Grants  []struct {
		Name  string `xml:",chardata"`
		Group string `xml:"Grantee>URI"`
	} `xml:"AccessControlList>Grant"`
}

func (a cloudStorageACL) public() bool {
	var values []string
	for _, grant := range a.Grants {
		values = append(values, grant.Name, grant.Group)
	}
	data, _ := json.Marshal(values)
	return cloudPostureACL(cloudAuditObject{"Grants": data})
}

func (c cloudLiveClient) aliRPC(service, action, version string, q url.Values, out any) error {
	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("无法生成请求 nonce")
	}
	for key, value := range map[string]string{
		"Action": action, "Version": version, "RegionId": c.region, "Format": "JSON",
		"AccessKeyId": c.creds.key, "SignatureMethod": "HMAC-SHA1", "SignatureVersion": "1.0",
		"SignatureNonce": hex.EncodeToString(nonce[:]), "Timestamp": now,
	} {
		q.Set(key, value)
	}
	if c.creds.token != "" {
		q.Set("SecurityToken", c.creds.token)
	}
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	q.Set("Signature", base64.StdEncoding.EncodeToString(cloudMAC(sha1.New, []byte(c.creds.secret+"&"), "GET&%2F&"+escape(cloudAWSQuery(q)))))
	host := service + "." + c.region + ".aliyuncs.com"
	data, err := c.request(cloudURL(c.endpoint, host, "/", q), func(*http.Request) {})
	if err != nil {
		return err
	}
	var unexpected struct{ Code string }
	if json.Unmarshal(data, &unexpected) != nil || unexpected.Code != "" || json.Unmarshal(data, out) != nil {
		return errors.New("不符合预期的阿里云 API JSON 响应")
	}
	return nil
}

func (c cloudLiveClient) aliOSS(bucket, key, query string, values url.Values) ([]byte, error) {
	host := "oss-" + c.region + ".aliyuncs.com"
	resource, path := "/", "/"
	if bucket != "" {
		resource = "/" + bucket + "/" + key
		if c.endpoint != nil {
			path = resource
		} else {
			host = bucket + "." + host
			path = "/" + key
		}
	}
	if values == nil {
		values = make(url.Values)
	}
	if query != "" {
		values.Set(query, "")
	}
	return c.request(cloudURL(c.endpoint, host, path, values), func(r *http.Request) {
		c.signOSS(r, resource, time.Now())
	})
}

func (c cloudLiveClient) signOSS(r *http.Request, resource string, now time.Time) {
	const algorithm, unsigned = "OSS4-HMAC-SHA256", "UNSIGNED-PAYLOAD"
	ts := now.UTC().Format("20060102T150405Z")
	r.Header.Set("X-Oss-Date", ts)
	r.Header.Set("X-Oss-Content-Sha256", unsigned)
	headers := "x-oss-content-sha256:" + unsigned + "\nx-oss-date:" + ts + "\n"
	if c.creds.token != "" {
		r.Header.Set("X-Oss-Security-Token", c.creds.token)
		headers += "x-oss-security-token:" + c.creds.token + "\n"
	}
	query := strings.Split(r.URL.RawQuery, "&")
	for i := range query {
		query[i] = strings.TrimSuffix(query[i], "=")
	}
	canonical := strings.Join([]string{r.Method, cloudAWSPath(resource), strings.Join(query, "&"), headers, "", unsigned}, "\n")
	scope := ts[:8] + "/" + c.region + "/oss/aliyun_v4_request"
	message := strings.Join([]string{algorithm, ts, scope, cloudSHA256(canonical)}, "\n")
	key := cloudMAC(sha256.New, []byte("aliyun_v4"+c.creds.secret), ts[:8])
	key = cloudMAC(sha256.New, key, c.region)
	key = cloudMAC(sha256.New, key, "oss")
	key = cloudMAC(sha256.New, key, "aliyun_v4_request")
	r.Header.Set("Authorization", algorithm+" Credential="+c.creds.key+"/"+scope+",Signature="+hex.EncodeToString(cloudMAC(sha256.New, key, message)))
}

func (c cloudLiveClient) aliBlock(bucket string) cloudPAB {
	source := "aliyun oss GetPublicAccessBlock"
	if bucket != "" {
		source = "aliyun oss " + bucket + " GetBucketPublicAccessBlock"
	}
	data, err := c.aliOSS(bucket, "", "publicAccessBlock", nil)
	if cloudAbsent(err, "NoSuchPublicAccessBlockConfiguration") {
		c.scope.Read(source, 0, "未配置")
		return cloudPAB{Known: true}
	}
	var block struct {
		XMLName xml.Name `xml:"PublicAccessBlockConfiguration"`
		Block   *bool    `xml:"BlockPublicAccess"`
	}
	if err == nil {
		err = cloudXML(data, &block)
		if err == nil && block.Block == nil {
			err = errors.New("缺少 OSS BlockPublicAccess")
		}
	}
	if err != nil {
		c.failed(source, err)
		return cloudPAB{}
	}
	c.scope.Read(source, 1, "")
	return cloudPAB{Known: true, BlockPublicAcls: *block.Block, IgnorePublicAcls: *block.Block, BlockPublicPolicy: *block.Block, RestrictPublicBuckets: *block.Block}
}

func (c cloudLiveClient) aliBuckets() []model.EventLogItem {
	account := c.aliBlock("")
	source := "aliyun oss ListBuckets"
	var list struct {
		XMLName     xml.Name                          `xml:"ListAllMyBucketsResult"`
		Buckets     []struct{ Name, Location string } `xml:"Buckets>Bucket"`
		IsTruncated bool
	}
	data, err := c.aliOSS("", "", "", url.Values{"max-keys": {strconv.Itoa(cloudMaxBuckets)}})
	if err == nil {
		err = cloudXML(data, &list)
	}
	if err != nil {
		c.failed(source, err)
		return nil
	}
	buckets := list.Buckets[:min(cloudMaxBuckets, len(list.Buckets))]
	if list.IsTruncated || len(buckets) < len(list.Buckets) {
		c.scope.HitLimit(source, len(buckets), "仅检查首批存储桶")
	} else {
		c.scope.Read(source, len(buckets), "")
	}
	var findings []model.EventLogItem
	for _, entry := range buckets {
		if c.ctx.Err() != nil {
			c.failed("aliyun oss bucket controls", c.ctx.Err())
			break
		}
		if !cloudS3Bucket.MatchString(entry.Name) || strings.Contains(entry.Name, ".") {
			c.scope.MissingDep("aliyun oss bucket controls", "存储桶名称无效")
			continue
		}
		regional := c
		if location, ok := strings.CutPrefix(entry.Location, "oss-"); ok && cloudRegionName(location) {
			regional.region = location
		}
		findings = append(findings, regional.aliBucket(entry.Name, account)...)
	}
	return findings
}

func (c cloudLiveClient) aliBucket(name string, account cloudPAB) []model.EventLogItem {
	base := "aliyun oss " + name + " "
	b := cloudBucketExposure{provider: "Aliyun OSS", name: name, account: account, bucket: c.aliBlock(name), ownershipKnown: true}
	data, err := c.aliOSS(name, "", "acl", nil)
	var acl cloudStorageACL
	if err == nil {
		err = cloudXML(data, &acl)
	}
	if err != nil {
		c.failed(base+"GetBucketAcl", err)
	} else {
		c.scope.Read(base+"GetBucketAcl", 1, "")
		b.publicACL = acl.public()
	}
	data, err = c.aliOSS(name, "", "policy", nil)
	if cloudAbsent(err, "NoSuchBucketPolicy") {
		c.scope.Read(base+"GetBucketPolicy", 0, "未配置")
	} else {
		if err == nil {
			b.policy, err = cloudLivePolicy(data)
		}
		if err != nil {
			c.failed(base+"GetBucketPolicy", err)
		} else {
			c.scope.Read(base+"GetBucketPolicy", len(b.policy), "")
		}
	}
	if !b.account.effective(b.bucket).IgnorePublicAcls {
		b.publicObjects = c.aliObjects(name)
	}
	return b.evaluate()
}

func (c cloudLiveClient) aliObjects(bucket string) []string {
	base := "aliyun oss " + bucket + " "
	var list struct {
		XMLName     xml.Name `xml:"ListBucketResult"`
		Keys        []string `xml:"Contents>Key"`
		IsTruncated bool
	}
	data, err := c.aliOSS(bucket, "", "", url.Values{"list-type": {"2"}, "max-keys": {strconv.Itoa(c.sample)}, "encoding-type": {"url"}})
	if err == nil {
		err = cloudXML(data, &list)
	}
	if err != nil {
		c.failed(base+"ListObjectsV2", err)
		return nil
	}
	keys := list.Keys[:min(len(list.Keys), c.sample)]
	if list.IsTruncated || len(keys) < len(list.Keys) {
		c.scope.HitLimit(base+"ListObjectsV2", len(keys), "对象 ACL 仅抽样检查")
	} else {
		c.scope.Read(base+"ListObjectsV2", len(keys), "")
	}
	var public []string
	for i, key := range keys {
		source := fmt.Sprintf("%sGetObjectAcl #%d", base, i+1)
		key, err := url.PathUnescape(key)
		var acl cloudStorageACL
		if err == nil {
			data, err = c.aliOSS(bucket, key, "acl", nil)
			if err == nil {
				err = cloudXML(data, &acl)
			}
		}
		if err != nil {
			c.failed(source, err)
			continue
		}
		c.scope.Read(source, 1, "")
		if acl.public() {
			public = append(public, key)
		}
	}
	return public
}

type cloudAliECS struct {
	InstanceId, Status string
	PublicIpAddress    struct{ IpAddress []string }
	EipAddress         struct{ IpAddress string }
	VpcAttributes      struct{ VpcId, VSwitchId string }
	SecurityGroupIds   struct{ SecurityGroupId []string }
	NetworkInterfaces  struct {
		NetworkInterface []struct {
			Type, NetworkInterfaceId, VSwitchId, SecurityGroupId string
			SecurityGroupIds                                     struct{ SecurityGroupId []string }
			PrivateIpSets                                        struct {
				PrivateIpSet []struct {
					AssociatedPublicIp struct{ PublicIpAddress string }
				}
			}
			Ipv6Sets struct {
				Ipv6Set []struct{ Ipv6Address string }
			}
		}
	}
}

func (c cloudLiveClient) collectAliyun() []model.EventLogItem {
	return append(c.aliNetwork(), c.aliBuckets()...)
}

func (c cloudLiveClient) aliNetwork() []model.EventLogItem {
	var workloads []cloudWorkload
	source := "aliyun ecs DescribeInstances"
	for page := 1; page <= cloudMaxPages; page++ {
		var list struct {
			Instances  *struct{ Instance []cloudAliECS }
			TotalCount int
		}
		err := c.aliRPC("ecs", "DescribeInstances", "2014-05-26", url.Values{"PageNumber": {strconv.Itoa(page)}, "PageSize": {"100"}}, &list)
		if err == nil && list.Instances == nil {
			err = errors.New("缺少 ECS 实例列表")
		}
		if err != nil {
			c.failed(source, err)
			break
		}
		for _, i := range list.Instances.Instance {
			if i.Status != "Running" {
				continue
			}
			w := cloudWorkload{id: i.InstanceId, vpc: i.VpcAttributes.VpcId, subnet: i.VpcAttributes.VSwitchId,
				ipv4: len(i.PublicIpAddress.IpAddress) > 0 || i.EipAddress.IpAddress != "", groups: i.SecurityGroupIds.SecurityGroupId}
			for _, eni := range i.NetworkInterfaces.NetworkInterface {
				target := &w
				if strings.EqualFold(eni.Type, "Secondary") {
					target = &cloudWorkload{id: eni.NetworkInterfaceId, vpc: w.vpc, subnet: eni.VSwitchId, groups: eni.SecurityGroupIds.SecurityGroupId}
					if len(target.groups) == 0 && eni.SecurityGroupId != "" {
						target.groups = []string{eni.SecurityGroupId}
					}
					for _, ip := range eni.PrivateIpSets.PrivateIpSet {
						target.ipv4 = target.ipv4 || ip.AssociatedPublicIp.PublicIpAddress != ""
					}
				} else if !strings.EqualFold(eni.Type, "Primary") {
					continue
				}
				for _, address := range eni.Ipv6Sets.Ipv6Set {
					if cloudPublicIPv6(address.Ipv6Address) {
						target.ipv6 = c.aliPublicIPv6(address.Ipv6Address) || target.ipv6
					}
				}
				if target != &w && (target.ipv4 || target.ipv6) {
					if target.id == "" || target.subnet == "" || len(target.groups) == 0 {
						c.scope.MissingDep("aliyun ecs "+i.InstanceId, "公网辅助网卡缺少标识、子网或安全组，暴露状态未核实")
						continue
					}
					workloads = append(workloads, *target)
				}
			}
			workloads = append(workloads, w)
		}
		if page*100 >= list.TotalCount {
			c.scope.Read(source, list.TotalCount, "")
			break
		}
		if page == cloudMaxPages {
			c.scope.HitLimit(source, page*100, "分页未完整读取")
		}
	}
	inv := cloudNetworkInventory{provider: "Aliyun ECS", workloads: workloads, groups: make(map[string][]cloudIngress), paths: make(map[string]cloudNetworkPath)}
	seen := make(map[string]bool)
	for _, w := range workloads {
		if c.ctx.Err() != nil {
			c.failed("aliyun ecs path controls", c.ctx.Err())
			break
		}
		if !w.ipv4 && !w.ipv6 {
			continue
		}
		for _, group := range w.groups {
			if seen[group] {
				continue
			}
			seen[group] = true
			if rules, ok := c.aliGroup(group); ok {
				inv.groups[group] = rules
			}
		}
		if _, ok := inv.paths[w.subnet]; !ok {
			inv.paths[w.subnet] = c.aliPath(w.subnet)
		}
	}
	return inv.evaluate(c.scope)
}

func (c cloudLiveClient) aliPublicIPv6(address string) bool {
	source := "aliyun vpc DescribeIpv6Addresses " + address
	var list struct {
		Ipv6Addresses *struct {
			Ipv6Address []struct {
				Ipv6Address           string
				Ipv6InternetBandwidth struct {
					Ipv6InternetBandwidthId, BusinessStatus string
					Bandwidth                               int
				}
			}
		}
	}
	err := c.aliRPC("vpc", "DescribeIpv6Addresses", "2016-04-28", url.Values{"Ipv6Address": {address}}, &list)
	if err == nil && list.Ipv6Addresses == nil {
		err = errors.New("缺少 IPv6 地址列表")
	}
	if err != nil {
		c.failed(source, err)
		return false
	}
	for _, entry := range list.Ipv6Addresses.Ipv6Address {
		if entry.Ipv6Address == address {
			c.scope.Read(source, 1, "")
			b := entry.Ipv6InternetBandwidth
			return b.Ipv6InternetBandwidthId != "" && b.Bandwidth > 0 && b.BusinessStatus == "Normal"
		}
	}
	c.scope.MissingDep(source, "找不到 IPv6 地址的公网带宽设置")
	return false
}

func (c cloudLiveClient) aliGroup(id string) ([]cloudIngress, bool) {
	var group struct {
		Permissions *struct {
			Permission []struct {
				SourceCidrIp, Ipv6SourceCidrIp, IpProtocol, PortRange, Policy string
				Priority                                                      json.RawMessage
			}
		}
	}
	source := "aliyun ecs DescribeSecurityGroupAttribute " + id
	err := c.aliRPC("ecs", "DescribeSecurityGroupAttribute", "2014-05-26", url.Values{"SecurityGroupId": {id}, "Direction": {"ingress"}}, &group)
	if err == nil && group.Permissions == nil {
		err = errors.New("缺少 ECS 安全组规则")
	}
	if err != nil {
		c.failed(source, err)
		return nil, false
	}
	var rules []cloudIngress
	for _, p := range group.Permissions.Permission {
		priority, err := strconv.Atoi(strings.Trim(string(p.Priority), "\""))
		if err != nil {
			c.failed(source, errors.New("无法解析 ECS 安全组优先级"))
			return nil, false
		}
		for _, cidr := range []string{p.SourceCidrIp, p.Ipv6SourceCidrIp} {
			if cidr == "" {
				continue
			}
			rule, ok := cloudAliRule(cidr, p.IpProtocol, p.PortRange, priority, p.Policy)
			if !ok {
				c.failed(source, errors.New("无法解析 ECS 安全组规则"))
				return nil, false
			}
			rules = append(rules, rule)
		}
	}
	c.scope.Read(source, len(rules), "")
	return rules, true
}

func cloudAliRule(cidr, protocol, ports string, priority int, policy string) (cloudIngress, bool) {
	from, to := -1, -1
	if ports != "" {
		left, right, ok := strings.Cut(ports, "/")
		a, errA := strconv.Atoi(left)
		b, errB := strconv.Atoi(right)
		if !ok || errA != nil || errB != nil {
			return cloudIngress{}, false
		}
		from, to = a, b
	}
	switch strings.ToLower(policy) {
	case "accept", "allow":
		return cloudRule(cidr, protocol, from, to, priority, true)
	case "drop", "deny":
		return cloudRule(cidr, protocol, from, to, priority, false)
	}
	return cloudIngress{}, false
}

func (c cloudLiveClient) aliPath(subnet string) cloudNetworkPath {
	var path cloudNetworkPath
	var sw struct {
		VSwitchId, NetworkAclId string
		RouteTable              struct{ RouteTableId string }
	}
	source := "aliyun vpc DescribeVSwitchAttributes " + subnet
	err := c.aliRPC("vpc", "DescribeVSwitchAttributes", "2016-04-28", url.Values{"VSwitchId": {subnet}}, &sw)
	if err == nil && (sw.VSwitchId == "" || sw.RouteTable.RouteTableId == "") {
		err = errors.New("缺少 vSwitch 或路由表 ID")
	}
	if err != nil {
		c.failed(source, err)
		return path
	}
	c.scope.Read(source, 1, "")
	path.ipv4, path.ipv6 = c.aliRoutes(sw.RouteTable.RouteTableId)
	if sw.NetworkAclId == "" {
		rule, _ := cloudRule("0.0.0.0/0", "all", 0, 0, 0, true)
		rule6, _ := cloudRule("::/0", "all", 0, 0, 0, true)
		path.acl, path.aclKnown = []cloudIngress{rule, rule6}, true
	} else {
		path.acl, path.aclKnown = c.aliACL(sw.NetworkAclId)
	}
	return path
}

func (c cloudLiveClient) aliRoutes(table string) (cloudDefaultRoute, cloudDefaultRoute) {
	source := "aliyun vpc DescribeRouteEntryList " + table
	var list struct {
		RouteEntrys *struct {
			RouteEntry []struct {
				DestinationCidrBlock, Status string
				NextHops                     struct {
					NextHop []struct{ NextHopType, NextHopId string }
				}
			}
		}
		NextToken string
	}
	err := c.aliRPC("vpc", "DescribeRouteEntryList", "2016-04-28", url.Values{"RouteTableId": {table}}, &list)
	if err == nil && list.RouteEntrys == nil {
		err = errors.New("缺少路由条目")
	}
	if err != nil {
		c.failed(source, err)
		return cloudDefaultRoute{}, cloudDefaultRoute{}
	}
	if list.NextToken != "" {
		c.scope.HitLimit(source, len(list.RouteEntrys.RouteEntry), "默认路由条目未完整读取")
		return cloudDefaultRoute{}, cloudDefaultRoute{}
	}
	c.scope.Read(source, len(list.RouteEntrys.RouteEntry), "")
	var ipv4, ipv6 cloudDefaultRoute
	for _, route := range list.RouteEntrys.RouteEntry {
		switch route.DestinationCidrBlock {
		case "0.0.0.0/0":
			ipv4.known = true
			for _, hop := range route.NextHops.NextHop {
				switch strings.ToLower(hop.NextHopType) {
				case "ipv4gateway", "internetgateway":
					if strings.EqualFold(route.Status, "Available") {
						ipv4 = cloudDefaultRoute{known: true, public: true, gateway: hop.NextHopId}
					}
				}
			}
		case "::/0":
			ipv6.known = true
			for _, hop := range route.NextHops.NextHop {
				if strings.EqualFold(route.Status, "Available") && strings.EqualFold(hop.NextHopType, "IPv6Gateway") {
					ipv6 = cloudDefaultRoute{known: true, public: true, gateway: hop.NextHopId}
				}
			}
		}
	}
	// A VPC without an explicit IPv4 gateway can still have implicit public access.
	ipv6.known = true
	return ipv4, ipv6
}

func (c cloudLiveClient) aliACL(id string) ([]cloudIngress, bool) {
	source := "aliyun vpc DescribeNetworkAclAttributes " + id
	var acl struct {
		NetworkAclAttribute *struct {
			IngressAclEntries struct {
				IngressAclEntry []struct{ SourceCidrIp, Protocol, Port, Policy string }
			}
		}
	}
	err := c.aliRPC("vpc", "DescribeNetworkAclAttributes", "2016-04-28", url.Values{"NetworkAclId": {id}}, &acl)
	if err == nil && acl.NetworkAclAttribute == nil {
		err = errors.New("缺少网络 ACL")
	}
	if err != nil {
		c.failed(source, err)
		return nil, false
	}
	var rules []cloudIngress
	for priority, p := range acl.NetworkAclAttribute.IngressAclEntries.IngressAclEntry {
		rule, ok := cloudAliRule(p.SourceCidrIp, p.Protocol, p.Port, priority, p.Policy)
		if !ok {
			c.failed(source, errors.New("无法解析网络 ACL 规则"))
			return nil, false
		}
		rules = append(rules, rule)
	}
	c.scope.Read(source, len(rules), "")
	return rules, true
}
