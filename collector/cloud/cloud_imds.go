package cloud

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const PartIMDS = "云元数据 IMDSv1"

const (
	azureIMDS = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
	gcpIMDS   = "http://169.254.169.254/computeMetadata/v1/"
)

func CollectIMDS() []model.PersistenceItem {
	if !cloudIMDSOn.Load() {
		return nil
	}
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{
		Transport:     transport,
		Timeout:       time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return probeCloudIMDS(client, []cloudIMDSProbe{
		{endpoint: "http://169.254.169.254/latest/meta-data/"},
		{endpoint: "http://100.100.100.200/latest/meta-data/"},
		{endpoint: azureIMDS, requiredHeader: "Metadata: true", rejected: http.StatusBadRequest},
		{endpoint: gcpIMDS, requiredHeader: "Metadata-Flavor: Google", rejected: http.StatusForbidden},
	})
}

type cloudIMDSProbe struct {
	endpoint, requiredHeader string
	rejected                 int
}

func probeCloudIMDS(client *http.Client, probes []cloudIMDSProbe) []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartIMDS)
	var out []model.PersistenceItem
	for _, probe := range probes {
		endpoint := probe.endpoint
		if shared.ScanAborted() {
			break
		}
		resp, err := client.Get(endpoint)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				scope.HitLimit(endpoint, 0, "元数据端点请求超时")
			} else {
				scope.MissingDep(endpoint, "元数据端点无法连接")
			}
			continue
		}
		resp.Body.Close()
		status := resp.StatusCode
		switch {
		case status == http.StatusOK:
			name := "IMDSv1 仍开放"
			reason := "云元数据目录接受无令牌请求，IMDSv1 仍开放（T1552.005）"
			if probe.requiredHeader != "" {
				name = "云元数据端点未拒绝缺少必需请求头的请求"
				reason = "云元数据端点接受未提供 " + probe.requiredHeader + " 的请求（T1552.005）"
			}
			out = append(out, shared.BumpPersistence(shared.NewPersistItem(PartIMDS, name, reason, endpoint, ""), 70, reason))
			scope.Read(endpoint, 1, "未提供令牌或特定请求头，返回 HTTP 200；未读取响应内容")
		case status == probe.rejected || probe.rejected == 0 && (status == http.StatusUnauthorized || status == http.StatusForbidden):
			scope.Read(endpoint, 0, "HTTP "+strconv.Itoa(status)+"；未提供令牌或特定请求头的请求被拒绝")
		default:
			scope.MissingDep(endpoint, "HTTP "+strconv.Itoa(status)+"；未获得该元数据端点的可判定响应")
		}
	}
	return out
}
