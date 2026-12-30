package middleware

import (
	"bufio"
	"bytes"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

type oaRoute struct {
	path, product, qualifier string
	strong                   bool
}

var oaRoutes = []oaRoute{
	{"/weaver/bsh.servlet.bshservlet", "泛微", "", true},
	{"/weaver/weaver.common.ctrl", "泛微", "", false},
	{"/weaver/weaver.file.filedownloadforoutdoc", "泛微", "", false},
	{"/weaver/weaver.file.signaturedownload", "泛微", "", false},
	{"/mobile/plugin/1/ofslogin.jsp", "泛微", "", false},
	{"/mobile/plugin/verifyquicklogin.jsp", "泛微", "", false},
	{"/mobile/plugin/changeuserinfo.jsp", "泛微", "", false},
	{"/page/exportimport/uploadoperation.jsp", "泛微", "", false},
	{"/general/index/uploadfile.php", "泛微", "", false},
	{"/e-mobile/app/ajax/ajax.php", "泛微", "", false},
	{"/weaver/org.apache.xmlrpc.webserver.xmlrpcservlet", "泛微", "", false},
	{"/seeyon/htmlofficeservlet", "致远", "", false},
	{"/seeyon/thirdpartycontroller.do", "致远", "", false},
	{"/seeyon/ajax.do", "致远", "formulamanager", false},
	{"/seeyon/ajax.do", "致远", "ajaxaction", false},
	{"/seeyon/wpsassistservlet", "致远", "", false},
	{"/seeyon/webmail.do", "致远", "dodownloadatt", false},
	{"/seeyon/autoinstall.do", "致远", "..;/", true},
	{"/servlet/~ic/bsh.servlet.bshservlet", "用友", "", true},
	{"/servlet/~ic/nc.bs.framework.mx.monitor.monitorservlet", "用友", "", false},
	{"/servlet/~ic/nc.document.pub.filesystem.servlet.uploadservlet", "用友", "", false},
	{"/uapjs/jsinvoke/", "用友", "", false},
	{"/uapws/service/", "用友", "", false},
	{"/uapws/soapformat.ajax", "用友", "", false},
	{"/service/~aim/bsh.servlet.bshservlet", "用友", "", true},
	{"/proxy", "用友", "", false},
	{"/tplus/ajaxpro/", "用友", "", false},
	{"/tplus/sm/setupaccount/upload.aspx", "用友", "", false},
	{"/portal/pt/xml/file/download", "用友", "", false},
	{"/ncchr/pm/fb/attachment/uploadchunk", "用友", "", false},
	{"/ispirit/interface/gateway.php", "通达", "", false},
	{"/ispirit/im/upload.php", "通达", "", false},
	{"/mac/gateway.php", "通达", "", false},
	{"/logincheck_code.php", "通达", "", false},
	{"/general/login_code.php", "通达", "", false},
	{"/module/appbuilder/assets/print.php", "通达", "", false},
	{"/general/appbuilder/web/portal/gateway/getdata", "通达", "", false},
	{"/general/reportshop/utils/upload.php", "通达", "", false},
}

var oaRoutesByPath = func() map[string][]oaRoute {
	index := make(map[string][]oaRoute)
	for _, route := range oaRoutes {
		path := strings.TrimSuffix(route.path, "/")
		index[path] = append(index[path], route)
	}
	return index
}()

var oaContextProducts = map[string]string{
	"ecology": "泛微", "eoffice": "泛微", "e-office": "泛微", "emobile": "泛微",
	"nc_web": "用友", "nccloud": "用友", "u8c": "用友", "tplus": "用友",
}

type OAAccessIndicator struct {
	Path  string
	Score int
}

func matchOAAccess(raw, status, product string) (oaRoute, int) {
	if raw == "" || len(raw) > 32<<10 || !strings.Contains(raw, "/") {
		return oaRoute{}, 0
	}
	uri, query, _ := strings.Cut(raw, "?")
	if strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://") {
		if u, err := url.Parse(uri); err == nil {
			uri = u.EscapedPath()
		}
	}
	if decoded, err := url.PathUnescape(uri); err == nil {
		uri = decoded
	}
	if decoded, err := url.QueryUnescape(query); err == nil {
		query = decoded
	}
	uri, query = strings.ToLower(uri), strings.ToLower(query)
	code, _ := strconv.Atoi(status)
	if r, score := scoreOARoute(uri, query, product, code); score > 0 {
		return r, score
	}
	if context, nested, ok := strings.Cut(strings.TrimPrefix(uri, "/"), "/"); ok {
		if owner := oaContextProducts[context]; owner != "" && (product == "" || product == owner) {
			return scoreOARoute("/"+nested, query, owner, code)
		}
	}
	return oaRoute{}, 0
}

func scoreOARoute(uri, query, product string, code int) (oaRoute, int) {
	const maxRouteLength = 96
	prefix := uri
	if len(prefix) > maxRouteLength {
		boundary := strings.LastIndexAny(prefix[:maxRouteLength+1], "/;")
		if boundary <= 0 {
			return oaRoute{}, 0
		}
		prefix = prefix[:boundary]
	}
	for len(prefix) > 1 {
		for _, r := range oaRoutesByPath[prefix] {
			if (product != "" && product != r.product) || (r.path == "/proxy" && product == "") {
				continue
			}
			if r.qualifier != "" && !strings.Contains(query, r.qualifier) && !strings.Contains(uri, r.qualifier) {
				continue
			}
			switch {
			case r.strong && code >= 200 && code < 300:
				return r, 70
			case r.strong:
				return r, 45
			case r.path == "/proxy":
				return r, 20
			default:
				return r, 30
			}
		}
		i := strings.LastIndexAny(prefix, "/;")
		if i <= 0 {
			break
		}
		prefix = prefix[:i]
	}
	return oaRoute{}, 0
}

// ScanOAAccessLog checks a product access log using the same parsers as reverse-proxy logs.
func ScanOAAccessLog(path, product string, scope model.SourceScope) []OAAccessIndicator {
	return ScanOAAccessLogSince(path, product, scope, time.Time{})
}

// ScanOAAccessLogSince excludes entries with a known timestamp before cutoff.
func ScanOAAccessLogSince(path, product string, scope model.SourceScope, cutoff time.Time) []OAAccessIndicator {
	rc, err := openWebLog(path)
	if err != nil {
		recordOAAccessError(scope, path, err)
		return nil
	}
	defer rc.Close()
	const oaLogLimit = 2 << 20
	var fields map[string]int
	tail := false
	skipPartial := false
	readLimit := int64(oaLogLimit + 1)
	if f, ok := rc.(*os.File); ok {
		info, err := f.Stat()
		if err != nil {
			recordOAAccessError(scope, path, err)
			return nil
		}
		if info.Mode().IsRegular() && info.Size() > oaLogLimit {
			header := bufio.NewScanner(io.LimitReader(f, 16<<10))
			for header.Scan() && strings.HasPrefix(header.Text(), "#") {
				if strings.HasPrefix(strings.ToLower(header.Text()), "#fields:") {
					fields = parseW3CFields(header.Text())
				}
			}
			offset := info.Size() - oaLogLimit
			var previous [1]byte
			if _, err := f.ReadAt(previous[:], offset-1); err != nil {
				recordOAAccessError(scope, path, err)
				return nil
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				recordOAAccessError(scope, path, err)
				return nil
			}
			tail = true
			skipPartial = previous[0] != '\n'
			readLimit = oaLogLimit
		}
	}
	data, err := io.ReadAll(io.LimitReader(rc, readLimit))
	if err != nil {
		recordOAAccessError(scope, path, err)
		return nil
	}
	truncated := tail || len(data) > oaLogLimit
	if skipPartial {
		start := bytes.IndexByte(data, '\n')
		if start < 0 {
			data = nil
		} else {
			data = data[start+1:]
		}
	} else if !tail && truncated {
		end := bytes.LastIndexByte(data[:oaLogLimit], '\n')
		data = data[:end+1]
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 32<<10), 256<<10)
	var indicators []OAAccessIndicator
	seen := make(map[string]int)
	lines, parsed := 0, 0
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.ToLower(line), "#fields:") {
			fields = parseW3CFields(line)
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		h, ok := parseWebLine(line, fields)
		if !ok || h.path == "" || !strings.HasPrefix(h.path, "/") && !strings.Contains(h.path, "://") {
			continue
		}
		parsed++
		if !cutoff.IsZero() {
			if t, ok := shared.ParseFlexTime(h.tm); ok && t.Before(cutoff) {
				continue
			}
		}
		route, score := matchOAAccess(h.path, h.status, product)
		if score == 0 {
			continue
		}
		if i, ok := seen[route.path]; ok {
			indicators[i].Score = max(score, indicators[i].Score)
		} else {
			seen[route.path] = len(indicators)
			indicators = append(indicators, OAAccessIndicator{route.path, score})
		}
	}
	switch {
	case sc.Err() != nil:
		recordOAAccessError(scope, path, sc.Err())
	case truncated:
		scope.HitLimit(path, oaLogLimit, "达到 OA 日志读取字节上限")
	case lines > 0 && parsed == 0:
		scope.Unavailable(path, "无法识别 OA 访问日志格式")
	default:
		scope.Read(path, parsed, "OA 访问日志已读取")
	}
	return indicators
}

func recordOAAccessError(scope model.SourceScope, path string, err error) {
	if !scope.RecordFileErr(path, err, "无法读取 OA 访问日志") {
		scope.NoPermission(path, "OA 访问日志读取失败")
	}
}
