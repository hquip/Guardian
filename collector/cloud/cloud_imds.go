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
	return probeCloudIMDS(client, []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://100.100.100.200/latest/meta-data/",
	})
}

func probeCloudIMDS(client *http.Client, endpoints []string) []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartIMDS)
	var out []model.PersistenceItem
	for _, endpoint := range endpoints {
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
		switch resp.StatusCode {
		case http.StatusOK:
			reason := "云元数据目录接受无令牌请求，IMDSv1 仍开放（T1552.005）"
			out = append(out, shared.BumpPersistence(shared.NewPersistItem(PartIMDS, "IMDSv1 仍开放", reason, endpoint, ""), 70, reason))
			scope.Read(endpoint, 1, "无令牌请求返回 HTTP 200，未读取响应内容")
		case http.StatusUnauthorized, http.StatusForbidden:
			scope.Read(endpoint, 0, "HTTP "+strconv.Itoa(resp.StatusCode)+"；无令牌请求被拒绝")
		default:
			scope.Read(endpoint, 0, "HTTP "+strconv.Itoa(resp.StatusCode)+"；无法判断是否开放 IMDSv1")
		}
	}
	return out
}
