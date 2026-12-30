package middleware

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	javaRecentDeployment       = 7 * 24 * time.Hour
	javaRecentDeploymentReason = "近 7 天新增或变更的部署项，需核实来源"
)

func IsJavaDeploymentRecency(name, command string) bool {
	if command != javaRecentDeploymentReason {
		return false
	}
	switch name {
	case javaWildFly + " " + javaRecentDeploymentReason, javaWebLogic + " " + javaRecentDeploymentReason, javaWebSphere + " " + javaRecentDeploymentReason:
		return true
	}
	return false
}

func auditJavaMiddleware(roots []javaMiddlewareRoot, scope model.SourceScope, now time.Time) []model.PersistenceItem {
	r := middlewareReader{seen: make(map[string]bool), scope: scope}
	var out []model.PersistenceItem
	for _, root := range roots {
		if shared.ScanAborted() {
			break
		}
		add := func(path, reason string, score int) {
			var risk shared.RiskAccumulator
			risk.Add(score, reason)
			item := shared.ScoredPersistence(PartAudit, root.kind+" "+reason, reason, path, risk)
			out = append(out, item)
		}
		switch root.kind {
		case javaWildFly:
			dir := filepath.Join(root.dir, "configuration")
			configs := 0
			if javaMiddlewareDir(scope, dir, func(entry os.DirEntry) {
				name := strings.ToLower(entry.Name())
				if !strings.HasPrefix(name, "standalone") || !strings.HasSuffix(name, ".xml") {
					return
				}
				configs++
				path := filepath.Join(dir, entry.Name())
				r.readConfig(path, func(data []byte) error {
					exposed, insecure, err := wildFlyManagement(data, root.managementBind)
					if err != nil {
						return err
					}
					if exposed {
						add(path, "管理接口绑定所有地址", 65)
					}
					if insecure {
						add(path, "管理接口未配置安全域或认证工厂", 75)
					}
					return nil
				})
			}) && configs == 0 {
				scope.NotFound(dir, "未发现 standalone XML 配置")
			}
			r.readJavaDeployments(root, filepath.Join(root.dir, "deployments"), 2, now, add)
		case javaWebLogic:
			path := filepath.Join(root.dir, "config", "config.xml")
			r.readConfig(path, func(data []byte) error {
				var cfg struct {
					XMLName    xml.Name `xml:"domain"`
					Production string   `xml:"production-mode-enabled"`
				}
				if err := xml.Unmarshal(data, &cfg); err != nil {
					return err
				}
				if strings.EqualFold(strings.TrimSpace(cfg.Production), "false") {
					add(path, "域显式使用开发模式", 35)
				}
				return nil
			})
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, "servers"), func(server string) {
				path := filepath.Join(server, "security", "boot.properties")
				r.readConfig(path, func(data []byte) error {
					if webLogicPlainBootPassword(string(data)) {
						add(path, "启动凭据含未加密密码", 80)
					}
					return nil
				})
				r.readJavaDeployments(root, filepath.Join(server, "upload"), 4, now, add)
				r.readJavaDeployments(root, filepath.Join(server, "stage"), 4, now, add)
			})
			for _, dir := range []string{"autodeploy", "upload"} {
				r.readJavaDeployments(root, filepath.Join(root.dir, dir), 4, now, add)
			}
		case javaWebSphere:
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, "config", "cells"), func(cell string) {
				path := filepath.Join(cell, "security.xml")
				r.readConfig(path, func(data []byte) error {
					var cfg struct {
						XMLName xml.Name `xml:"Security"`
						Enabled string   `xml:"enabled,attr"`
					}
					if err := xml.Unmarshal(data, &cfg); err != nil {
						return err
					}
					if strings.EqualFold(strings.TrimSpace(cfg.Enabled), "false") {
						add(path, "全局管理安全性已禁用", 80)
					}
					return nil
				})
			})
			r.readJavaDeployments(root, filepath.Join(root.dir, "installedApps"), 4, now, add)
		}
	}
	return append(out, auditMiddlewareWithIntegrity(r.middlewareDiscovery, scope, nil)...)
}

var wildFlyExpression = regexp.MustCompile(`^\$\{([^}:]+)(?::([^}]*))?\}$`)

func wildFlyManagement(data []byte, bind string) (exposed, insecure bool, err error) {
	type binding struct {
		Name      string `xml:"name,attr"`
		Interface string `xml:"interface,attr"`
	}
	var cfg struct {
		XMLName    xml.Name `xml:"server"`
		Management struct {
			Interfaces []wildFlyManagementInterface `xml:",any"`
		} `xml:"management>management-interfaces"`
		Interfaces []struct {
			Name string `xml:"name,attr"`
			Inet struct {
				Value string `xml:"value,attr"`
			} `xml:"inet-address"`
			Any  *struct{} `xml:"any-address"`
			IPv4 *struct{} `xml:"any-ipv4-address"`
			IPv6 *struct{} `xml:"any-ipv6-address"`
		} `xml:"interfaces>interface"`
		Bindings struct {
			Default string    `xml:"default-interface,attr"`
			Items   []binding `xml:"socket-binding"`
		} `xml:"socket-binding-group"`
	}
	if err = xml.Unmarshal(data, &cfg); err != nil {
		return false, false, err
	}
	managed := map[string]bool{}
	for _, iface := range cfg.Management.Interfaces {
		if iface.XMLName.Local != "http-interface" && iface.XMLName.Local != "native-interface" {
			continue
		}
		if iface.Realm == "" && iface.HTTP == "" && iface.SASL == "" &&
			(iface.Upgrade.Enabled != "true" || iface.Upgrade.SASL == "") {
			insecure = true
		}
		if iface.Socket.Interface != "" {
			managed[iface.Socket.Interface] = true
		}
		if iface.Binding.Name != "" {
			iface.Binding.Native = iface.Binding.Name
		}
		for _, b := range cfg.Bindings.Items {
			if b.Name != "" && (b.Name == iface.Binding.Native || b.Name == iface.Binding.HTTP || b.Name == iface.Binding.HTTPS) {
				name := b.Interface
				if name == "" {
					name = cfg.Bindings.Default
				}
				managed[name] = true
			}
		}
	}
	for _, iface := range cfg.Interfaces {
		if !managed[iface.Name] {
			continue
		}
		value := strings.TrimSpace(iface.Inet.Value)
		if match := wildFlyExpression.FindStringSubmatch(value); match != nil {
			value = match[2]
			if match[1] == "jboss.bind.address.management" && bind != "" {
				value = bind
			}
		}
		ip := net.ParseIP(value)
		exposed = exposed || iface.Any != nil || iface.IPv4 != nil || iface.IPv6 != nil || ip != nil && ip.IsUnspecified()
	}
	return exposed, insecure, nil
}

type wildFlyManagementInterface struct {
	XMLName xml.Name
	Realm   string `xml:"security-realm,attr"`
	HTTP    string `xml:"http-authentication-factory,attr"`
	SASL    string `xml:"sasl-authentication-factory,attr"`
	Upgrade struct {
		Enabled string `xml:"enabled,attr"`
		SASL    string `xml:"sasl-authentication-factory,attr"`
	} `xml:"http-upgrade"`
	Socket struct {
		Interface string `xml:"interface,attr"`
	} `xml:"socket"`
	Binding struct {
		Name   string `xml:"name,attr"`
		Native string `xml:"native,attr"`
		HTTP   string `xml:"http,attr"`
		HTTPS  string `xml:"https,attr"`
	} `xml:"socket-binding"`
}

var webLogicBootPassword = regexp.MustCompile(`(?i)^password(?:[ \t:=]+)(.*)$`)
var webLogicEncryptedPassword = regexp.MustCompile(`^\{(?:AES|AES256|3DES)\}.+`)

func webLogicPlainBootPassword(data string) bool {
	for line := range strings.SplitSeq(data, "\n") {
		match := webLogicBootPassword.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		value := strings.TrimSpace(match[1])
		if value != "" && !webLogicEncryptedPassword.MatchString(value) &&
			!(strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}")) {
			return true
		}
	}
	return false
}

func (r *middlewareReader) readJavaDeployments(root javaMiddlewareRoot, dir string, depth int, now time.Time, add func(string, string, int)) {
	count := 0
	var walk func(string, int)
	walk = func(dir string, depth int) {
		complete := javaMiddlewareDir(r.scope, dir, func(entry os.DirEntry) {
			count++
			if count > javaMiddlewareEntries || shared.ScanAborted() {
				return
			}
			path := filepath.Join(dir, entry.Name())
			info, err := os.Stat(path)
			if err != nil {
				recordJavaMiddlewareError(r.scope, path, err, "无法检查中间件部署")
				return
			}
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".war" || ext == ".ear" || ext == ".jsp" {
				if !info.IsDir() && !info.Mode().IsRegular() {
					r.scope.HitLimit(path, 0, "部署项不是普通文件或目录")
					return
				}
				switch {
				case suspiciousMiddlewareName(entry.Name()):
					add(path, "部署项名称含可疑 Webshell 特征", 70)
				case !info.ModTime().Before(now.Add(-javaRecentDeployment)) && !info.ModTime().After(now):
					add(path, javaRecentDeploymentReason, 40)
				}
			}
			switch {
			case ext == ".war" && info.Mode().IsRegular():
				r.readMiddlewareWAR(middlewareConfig{kind: root.kind, base: root.dir}, path)
			case ext == ".ear" && info.Mode().IsRegular():
				r.readMiddlewareEAR(middlewareConfig{kind: root.kind, base: root.dir}, path, info.Size())
			case ext == ".war" && info.IsDir():
				web := filepath.Join(path, "WEB-INF", "web.xml")
				if _, err := os.Stat(web); !errors.Is(err, os.ErrNotExist) {
					r.readConfig(web, func(data []byte) error {
						return r.parseWebXML(middlewareConfig{root.kind, web, root.dir}, data, true)
					})
				}
			case info.IsDir() && entry.Type()&os.ModeSymlink == 0 && depth > 0:
				walk(path, depth-1)
			case info.IsDir() && (depth == 0 || entry.Type()&os.ModeSymlink != 0):
				r.scope.HitLimit(path, 0, "部署子目录超过扫描深度或为符号链接")
			}
		})
		if complete && count <= javaMiddlewareEntries {
			r.scope.Read(dir, count, "中间件部署目录已枚举")
		}
	}
	walk(dir, depth)
	if count > javaMiddlewareEntries {
		r.scope.HitLimit(dir, javaMiddlewareEntries, "部署条目达到上限")
	}
}

func (r *middlewareReader) readMiddlewareEAR(c middlewareConfig, path string, size int64) {
	const maxEAR = 128 << 20
	const maxExpanded = 64 << 20
	const maxWARs = 32
	if size > maxEAR {
		r.scope.HitLimit(path, 0, "EAR 超过检查上限")
		return
	}
	ear, err := zip.OpenReader(path)
	if err != nil {
		if errors.Is(err, zip.ErrFormat) {
			r.scope.HitLimit(path, 0, "EAR 格式无效")
		} else {
			recordJavaMiddlewareError(r.scope, path, err, "无法打开中间件 EAR")
		}
		return
	}
	defer ear.Close()
	count, remaining := 0, int64(maxExpanded)
	rootKey := webLogPathKey(path)
	for _, entry := range ear.File {
		if !strings.HasSuffix(strings.ToLower(entry.Name), ".war") {
			continue
		}
		if count >= maxWARs || shared.ScanAborted() {
			r.scope.HitLimit(path, count, "EAR 内 WAR 检查未完成")
			return
		}
		count++
		web := middlewareConfig{c.kind, path + "!/" + entry.Name + "!/WEB-INF/web.xml", c.base}
		if !r.claimWARDescriptor(rootKey + "!/" + entry.Name + "!/WEB-INF/web.xml") {
			continue
		}
		if !entry.Mode().IsRegular() || entry.UncompressedSize64 > uint64(remaining) {
			r.scope.HitLimit(web.path, 0, "EAR 内 WAR 不是常规文件或超过解压上限")
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			r.scope.HitLimit(web.path, 0, "无法打开 EAR 内 WAR")
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, remaining+1))
		rc.Close()
		if int64(len(data)) > remaining {
			r.scope.HitLimit(path, count, "EAR 超过累计解压上限")
			return
		}
		remaining -= int64(len(data))
		if err != nil {
			r.scope.HitLimit(web.path, 0, "EAR 内 WAR 未完整读取")
			continue
		}
		war, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			r.scope.HitLimit(web.path, 0, "EAR 内 WAR 格式无效")
			continue
		}
		r.readWARDescriptor(web, war.File)
	}
	r.scope.Read(path, count, "已枚举 EAR 内 WAR")
}
