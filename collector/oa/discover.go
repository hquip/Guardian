package oa

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"guardian/collector/shared"
)

type product struct {
	name           string
	layouts        []string
	children       []string
	markers        []string
	runtimeMarkers []string
	configs        []string
	dataDirs       []string
	logDirs        []string
	extensions     string
}

var products = []product{
	{
		name:           "泛微",
		layouts:        words("weaver weaver/ecology ecology weaver/Resin weaver/eoffice eoffice e-office weaver/emobile emobile e-mobile E-mobile webapps/ecology webapps/eoffice webapps/emobile"),
		children:       words("ecology eoffice e-office emobile e-mobile E-mobile Resin/webapps/ecology webapps/ecology webapps/eoffice webapps/emobile"),
		markers:        words("ecology/WEB-INF Resin/webapps/ecology/WEB-INF WEB-INF/weaver.properties WEB-INF/prop/weaver.properties WEB-INF/prop/weaver_fix.properties WEB-INF/web.xml eoffice e-office emobile e-mobile general App mobile"),
		runtimeMarkers: words("conf/resin.conf conf/resin.xml"),
		configs:        words("WEB-INF/web.xml WEB-INF/weaver.properties WEB-INF/prop/weaver.properties weaver.properties WeaverSecurity.properties WEB-INF/WeaverSecurity.properties WEB-INF/prop/WeaverSecurity.properties WEB-INF/classes/WeaverSecurity.properties WEB-INF/prop/weaver_security_rules.xml WEB-INF/weaver_security_rules.xml WEB-INF/classes/weaver_security_rules.xml weaver_security_rules.xml WEB-INF/securityRule/E6/weaver_security_rules.xml WEB-INF/securityRule/E7/weaver_security_rules.xml WEB-INF/securityRule/E8/weaver_security_rules.xml WEB-INF/securityRule/E9/weaver_security_rules.xml WEB-INF/prop/weaver_fix.properties WEB-INF/prop/weaver_fix_001.properties conf/resin.conf conf/resin.xml Resin/conf/resin.conf Resin/conf/resin.xml"),
		dataDirs:       words("upload uploads temp tmp attachment attachments filesystem webroot/upload webroot/attachment webroot/temp general/attachment web/attachment web/upload web/temp"),
		logDirs:        words("logs log WEB-INF/log WEB-INF/logs Resin/log Resin/logs nginx/logs"),
		extensions:     ".jsp .jspx .php .phtml .class",
	},
	{
		name:       "致远",
		layouts:    words("Seeyon Seeyon/A8 Seeyon/A6 Seeyon/G6 Seeyon/V5 ApacheJetspeed/webapps/seeyon webapps/seeyon seeyon Seeyon/A8/ApacheJetspeed/webapps/seeyon Seeyon/A6/ApacheJetspeed/webapps/seeyon Seeyon/G6/ApacheJetspeed/webapps/seeyon Seeyon/V5/ApacheJetspeed/webapps/seeyon"),
		children:   words("A8 A6 G6 V5 ApacheJetspeed/webapps/seeyon webapps/seeyon"),
		markers:    words("A8/ApacheJetspeed A6/ApacheJetspeed G6/ApacheJetspeed V5/ApacheJetspeed ApacheJetspeed webapps/seeyon WEB-INF/web.xml WEB-INF/cfgHome/base/datasourceCtp.properties"),
		configs:    words("WEB-INF/web.xml WEB-INF/datasourceCtp.properties WEB-INF/cfgHome/base/datasourceCtp.properties WEB-INF/classes/datasourceCtp.properties conf/datasourceCtp.properties datasourceCtp.properties"),
		dataDirs:   words("common upload fileUpload fileupload apps_res"),
		logDirs:    words("logs log WEB-INF/logs ApacheJetspeed/logs"),
		extensions: ".jsp .jspx",
	},
	{
		name:       "用友",
		layouts:    words("ufida/nchome yonyou/nc yonyou/u8c yonyou/NCCloud yonyou/GRP-U8 nchome NCCloud U8SOFT U8C GRP-U8 Chanjet/TPlusPro TPlusPro TPlusPro/WebSite Chanjet/TPlusPro/WebSite webapps/nc_web hotwebs/nccloud nc_web nccloud"),
		children:   words("webapps/nc_web hotwebs/nccloud WebSite"),
		markers:    words("ierp/bin/prop.xml webapps/nc_web hotwebs/nccloud WEB-INF/web.xml WebSite/Web.config Web.config U8Portal IISBin Portal"),
		configs:    words("WEB-INF/web.xml ierp/bin/prop.xml Web.config web.config WebSite/Web.config"),
		dataDirs:   words("upload uploads temp tmp attachment attachments images WebSite/upload WebSite/uploads WebSite/temp WebSite/images"),
		logDirs:    words("logs log WEB-INF/logs ierp/logs WebSite/logs"),
		extensions: ".jsp .jspx .aspx .ashx .asmx",
	},
	{
		name:       "通达",
		layouts:    words("MYOA myoa tongda"),
		markers:    words("webroot attach nginx bin/php.ini"),
		configs:    words("bin/php.ini php.ini nginx/conf/nginx.conf nginx/nginx.conf conf/nginx.conf oa_config.php webroot/oa_config.php webroot/inc/oa_config.php"),
		dataDirs:   words("attach webroot/static"),
		logDirs:    words("logs log nginx/logs"),
		extensions: ".php .phtml",
	},
}

func words(s string) []string { return strings.Fields(s) }

var weaverResinReference = regexp.MustCompile(`(?i)\b(?:weaver|ecology)\b`)

type installation struct {
	product *product
	root    string
}

func localPath(p string) bool {
	return filepath.IsAbs(p) && (runtime.GOOS != "windows" || !strings.HasPrefix(strings.ReplaceAll(p, `\`, "/"), "//"))
}

func (c *oaCheck) weaverRuntime(app installation) (runtime, weaver bool) {
	var configs []string
	for _, marker := range app.product.runtimeMarkers {
		path := join(app.root, marker)
		if _, err := os.Lstat(path); err == nil {
			runtime = true
			configs = append(configs, path)
		} else if !os.IsNotExist(err) {
			runtime = true
			c.fileError(path, err)
		}
	}
	if !runtime {
		return false, false
	}
	for _, marker := range words("ecology/WEB-INF webapps/ecology/WEB-INF WEB-INF/weaver.properties WEB-INF/prop/weaver.properties WEB-INF/prop/weaver_fix.properties WEB-INF/prop/weaver_fix_001.properties") {
		if c.exists(app, join(app.root, marker)) {
			return true, true
		}
	}
	for _, path := range configs {
		if data, ok := c.read(app, path, configBytes); ok && weaverResinReference.MatchString(xmlComment.ReplaceAllString(data, "")) {
			return true, true
		}
	}
	return true, false
}

func discoverDefault(c *oaCheck) []installation {
	bases := []string{"/", "/opt", "/usr/local", "/srv", "/var/www", "/www", "/home", "/data", "/app", "/usr/share/tomcat", "/var/lib/tomcat", "/opt/tomcat", "/usr/local/tomcat"}
	if runtime.GOOS == "windows" {
		bases = nil
		for _, name := range words("SystemDrive ProgramFiles ProgramFiles(x86) ProgramData") {
			if p := os.Getenv(name); p != "" {
				if name == "SystemDrive" {
					p += `\`
				}
				bases = append(bases, p)
			}
		}
		bases = append(bases, `C:\`, `D:\`, `E:\`)
	}
	hints := map[int][]string{
		0: {os.Getenv("WEAVER_HOME"), os.Getenv("ECOLOGY_HOME")},
		1: {os.Getenv("SEEYON_HOME")},
		2: {os.Getenv("NC_HOME"), os.Getenv("UFIDA_HOME")},
		3: {os.Getenv("MYOA_HOME")},
	}
	if home := os.Getenv("CATALINA_HOME"); home != "" {
		bases = append(bases, home)
	}
	if base := os.Getenv("CATALINA_BASE"); base != "" {
		bases = append(bases, base)
	}
	for _, base := range processRoots(c) {
		if len(bases) >= maxProcessRoots {
			c.src.HitLimit("OA 运行目录", len(bases), "达到候选运行目录上限")
			break
		}
		bases = append(bases, base)
	}
	return c.discover(shared.DedupPaths(bases), hints)
}

func (c *oaCheck) discover(bases []string, hints map[int][]string) []installation {
	var result []installation
	for i := range products {
		pr := &products[i]
		seen := make(map[string]bool)
		var probe func(string, bool, int)
		probe = func(root string, explicit bool, depth int) {
			key := shared.PathKey(root)
			if seen[key] || root == "" {
				return
			}
			seen[key] = true
			if !localPath(root) {
				if explicit {
					c.src.NoPermission(pr.name+" 安装目录", "不读取相对、网络或设备路径")
				}
				return
			}
			fi, err := os.Stat(root)
			if err != nil {
				if explicit || !os.IsNotExist(err) {
					c.fileError(root, err)
				}
				return
			}
			if !fi.IsDir() {
				return
			}
			real, err := filepath.EvalSymlinks(root)
			if err != nil {
				c.fileError(root, err)
				return
			}
			if !localPath(real) {
				c.src.NoPermission(root, "不读取网络或设备路径")
				return
			}
			if rkey := shared.PathKey(real); rkey != key {
				if seen[rkey] {
					return
				}
				seen[rkey] = true
			}
			app := installation{pr, real}
			isRuntime, matched := c.weaverRuntime(app)
			if !isRuntime {
				for _, marker := range pr.markers {
					path := join(real, marker)
					if _, err := os.Stat(path); err == nil {
						matched = true
						break
					} else if !os.IsNotExist(err) {
						c.fileError(path, err)
					}
				}
			}
			if matched {
				result = append(result, app)
				if depth < 2 {
					for _, child := range pr.children {
						probe(join(real, child), false, depth+1)
					}
				}
				return
			}
			if explicit {
				c.src.NotFound(real, "未发现产品安装特征")
			}
		}
		for _, base := range append(append([]string(nil), hints[i]...), bases...) {
			if shared.ScanAborted() {
				return result
			}
			if base == "" {
				continue
			}
			if containsPath(hints[i], base) {
				probe(base, true, 0)
			}
			if !localPath(base) {
				continue
			}
			if !seen[shared.PathKey(base)] {
				for _, marker := range pr.runtimeMarkers {
					path := join(base, marker)
					if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
						probe(base, false, 0)
						break
					} else if err != nil && !os.IsNotExist(err) {
						c.fileError(path, err)
					}
				}
			}
			for _, layout := range pr.layouts {
				probe(join(base, layout), false, 0)
			}
		}
	}
	if len(result) == 0 {
		c.src.NotFound("OA/财务系统安装目录", "未发现支持的产品安装特征")
	}
	return result
}

func containsPath(paths []string, p string) bool {
	for _, candidate := range paths {
		if p == candidate {
			return true
		}
	}
	return false
}

func join(base, rel string) string { return filepath.Join(base, filepath.FromSlash(rel)) }

const maxProcesses = 4096
const maxProcessRoots = 96

func addProcessPath(roots *[]string, raw string) {
	key := ""
	if flag, value, ok := strings.Cut(raw, "="); ok {
		key = strings.ToLower(flag)
		raw = value
	}
	raw = strings.Trim(strings.TrimSpace(raw), `"'`)
	if !localPath(raw) {
		return
	}
	if key == "-dcatalina.base" || key == "-dcatalina.home" || key == "-dresin.home" {
		p := filepath.Clean(raw)
		if len(*roots) < maxProcessRoots && !containsPath(*roots, p) {
			*roots = append(*roots, p)
		}
	}
	for p := filepath.Clean(raw); p != filepath.Dir(p); p = filepath.Dir(p) {
		if len(*roots) >= maxProcessRoots {
			return
		}
		for _, pr := range products {
			for _, layout := range pr.layouts {
				if strings.EqualFold(filepath.Base(p), filepath.Base(filepath.FromSlash(layout))) {
					parent := filepath.Dir(p)
					if !containsPath(*roots, parent) {
						*roots = append(*roots, parent)
					}
					break
				}
			}
		}
		if strings.Contains(strings.ToLower(filepath.Base(p)), "tomcat") ||
			strings.EqualFold(filepath.Base(p), "ApacheJetspeed") {
			if !containsPath(*roots, p) {
				*roots = append(*roots, p)
			}
		}
	}
}
