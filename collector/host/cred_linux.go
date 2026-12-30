//go:build linux

package host

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"guardian/collector/cloud"
	"guardian/collector/middleware"
	"guardian/collector/shared"
	"guardian/model"
)

const webConfigMaxEntries = 200000

// CollectCredentialExposure Linux 明文/可窃取凭据残留：云厂商与 Git 凭据、.netrc/.pgpass/.my.cnf、
// kubeconfig、无口令保护的 SSH 私钥、Web 应用配置里的数据库口令。
//
// 这是失陷后横向移动的燃料库，也是 Linux 侧此前完全缺失的一类证据——Windows 版
// （cred_windows.go）早就有，而 Linux 的凭据残留面比 Windows 更大：容器化部署把口令
// 写进 .env 已成常态，运维为图方便留下无口令私钥更是普遍。
//
// 只报「哪个文件的哪个键」，绝不回显值：这份结果会进 HTML 报告和证据包，
// 把口令原文写进去等于用一份安全报告完成二次泄露。
func CollectCredentialExposure() []model.PersistenceItem {
	homes := shared.LinuxHomeDirs()
	cloudHomes := homes
	if home, err := os.UserHomeDir(); err == nil && !slices.Contains(homes, home) {
		cloudHomes = append(cloudHomes, home)
	}
	out := cloud.CollectCredentialFiles(cloudHomes, true)
	add := func(score int, name, path, reason string) {
		var r shared.RiskAccumulator
		r.Add(score, reason)
		out = append(out, shared.ScoredPersistence("凭据/明文口令", name, reason, path, r))
	}

	// 1. 固定路径的凭据文件。这类文件本身合法，所以真正的判据是「权限是否过宽」：
	// 0600 的 ~/.aws/credentials 是正常用法，0644 的同一个文件意味着同主机上任何账号都能读走。
	type credFile struct {
		rel   string
		score int
		desc  string
	}
	credFiles := []credFile{
		{".aws/credentials", 45, "AWS 长期访问密钥（可直接调用云 API，接管云上资源）"},
		{".aws/config", 20, "AWS 配置（可能含 role_arn / sso 会话信息）"},
		{".aliyun/config.json", 45, "阿里云 CLI 凭据（AccessKey 明文存储）"},
		{".config/gcloud/credentials.db", 45, "GCP 凭据数据库（含刷新令牌）"},
		{".azure/accessTokens.json", 45, "Azure 访问令牌"},
		{".oci/config", 40, "Oracle Cloud 凭据配置"},
		{".git-credentials", 60, "Git 凭据以 https://user:password@host 形式明文存储，可直接读出仓库口令"},
		{".netrc", 55, "netrc 明文保存 login/password，历史上被大量工具复用"},
		{".pgpass", 50, "PostgreSQL 明文口令文件"},
		{".my.cnf", 50, "MySQL 客户端配置，password= 常为明文"},
		{".kube/config", 45, "Kubernetes 凭据（含集群 token 或客户端证书，可接管集群）"},
		{".docker/config.json", 35, "Docker registry 凭据（base64 编码，非加密）"},
		{".npmrc", 30, "npm registry token（可发布/拉取私有包）"},
		{".pypirc", 30, "PyPI 上传凭据"},
		{".rclone/rclone.conf", 40, "rclone 远程存储凭据"},
		{".config/rclone/rclone.conf", 40, "rclone 远程存储凭据"},
		{".s3cfg", 40, "s3cmd 凭据（access_key/secret_key 明文）"},
	}
	for _, home := range homes {
		user := filepath.Base(home)
		for _, cf := range credFiles {
			p := filepath.Join(home, cf.rel)
			fi, err := os.Stat(p)
			if err != nil || fi.IsDir() {
				continue
			}
			score, reason := cf.score, cf.desc
			if mode := fi.Mode().Perm(); mode&0o077 != 0 {
				// 组/其它用户可读：普通用户拿到 shell 就能直接读走，风险等级不同。
				score += 25
				reason += "；且权限为 " + fs.FileMode(mode).String() + "（同主机其它账号可读）"
			}
			add(score, user+" 的 "+cf.rel, p, reason)
		}
	}

	// 2. 无口令保护的 SSH 私钥。
	for _, home := range homes {
		user := filepath.Base(home)
		sshDir := filepath.Join(home, ".ssh")
		entries, err := os.ReadDir(sshDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".pub") || e.Name() == "known_hosts" ||
				e.Name() == "authorized_keys" || e.Name() == "config" {
				continue
			}
			p := filepath.Join(sshDir, e.Name())
			enc, known := sshKeyEncrypted(shared.ReadFileLimit(p, 64*1024))
			if !known || enc {
				continue // 读不出格式或已加密：不下结论，避免造假告警
			}
			reason := "SSH 私钥无口令保护，拿到文件即可直接登录其授权过的所有主机（横向移动 T1552.004）"
			score := 55
			if fi, err := os.Stat(p); err == nil && fi.Mode().Perm()&0o077 != 0 {
				score += 25
				reason += "；且权限为 " + fi.Mode().Perm().String() + "（其它账号可读）"
			}
			add(score, user+" 的私钥 "+e.Name(), p, reason)
		}
	}

	// 3. Web 应用配置里的明文口令。攻击者拿到 Webshell 后第一件事就是读这些文件，
	// 因为里面的库口令往往在内网多台机器上复用。
	src := shared.SourceFor(model.DimPersistence, "服务端取证补全")
	for _, root := range middleware.WebRoots {
		out = append(out, scanWebConfigSecrets(root, webConfigMaxEntries, src)...)
	}

	// 4. 系统级的服务配置口令。
	for _, p := range []string{
		"/etc/mysql/debian.cnf", "/etc/my.cnf", "/root/.my.cnf",
		"/etc/redis/redis.conf", "/etc/redis.conf",
	} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if hits := credSecretHits(shared.ReadFileLimit(p, 512*1024)); len(hits) > 0 {
			add(40, "服务配置口令 "+filepath.Base(p), p,
				"服务配置文件含明文凭据字段（"+strings.Join(hits, ", ")+"），仅列键名未回显值")
		}
	}

	return out
}

// webConfigNames 需要检查明文凭据的 Web 应用配置文件名。
// 只查已知文件名而不是全目录扫内容：后者在一个几万文件的站点目录里既慢又会把
// 前端源码里的示例配置全报出来。
var webConfigNames = map[string]bool{
	"wp-config.php": true, "configuration.php": true, "config.php": true, "database.php": true,
	"settings.py": true, "local_settings.py": true, "config.inc.php": true,
	"application.yml": true, "application.yaml": true, "application.properties": true,
	"database.yml": true, "secrets.yml": true, ".env": true, ".env.local": true,
	"web.config": true, "appsettings.json": true, "config.json": true,
	"db.php": true, "conn.php": true, "common-config.php": true,
}

// scanWebConfigSecrets 在一个 Web 根目录下查找配置文件里的明文凭据。
func scanWebConfigSecrets(root string, maxEntries int, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
	const (
		maxDepth = 4  // 站点目录常有很深的 vendor/node_modules，超过这个深度基本是依赖包自带的示例配置
		maxHits  = 40 // 单个站点根目录的上报上限，防止一个仓库把整份报告撑爆
	)
	rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
	hits, visited := 0, 0
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if !(p == root && os.IsNotExist(err)) && !src.RecordFileErr(p, err, "") {
				src.Unavailable(p, err.Error())
			}
			return nil
		}
		if hits >= maxHits {
			return filepath.SkipAll
		}
		if p == root && !d.IsDir() {
			return filepath.SkipAll
		}
		if p != root {
			if visited == maxEntries {
				src.HitLimit(root, visited, "Web 配置扫描达到目录项访问上限")
				return filepath.SkipAll
			}
			visited++
		}
		if d.IsDir() {
			name := d.Name()
			// 依赖目录里的配置是上游包自带的模板，不是这个站点的真实凭据。
			if name == "node_modules" || name == "vendor" || name == ".git" || name == "cache" {
				return filepath.SkipDir
			}
			if strings.Count(filepath.Clean(p), string(os.PathSeparator))-rootDepth > maxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !webConfigNames[strings.ToLower(d.Name())] || d.Type() != 0 && d.Type() != fs.ModeSymlink {
			return nil
		}
		data, err := readWebConfig(p)
		if err != nil {
			if !src.RecordFileErr(p, err, "") {
				src.Unavailable(p, err.Error())
			}
		}
		found := credSecretHits(string(data))
		if len(found) == 0 {
			return nil
		}
		hits++
		var r shared.RiskAccumulator
		r.Add(55, "Web 应用配置含明文凭据字段（"+strings.Join(found, ", ")+
			"），Webshell 落地后可直接读取用于横向；仅列键名未回显值（T1552.001）")
		out = append(out, shared.ScoredPersistence("凭据/明文口令", "Web 配置 "+d.Name(), p, p, r))
		return nil
	})
	if walkErr != nil {
		src.Unavailable(root, walkErr.Error())
	}
	if hits >= maxHits {
		src.HitLimit(root, hits, "Web 配置凭据达到上报条数上限")
		var r shared.RiskAccumulator
		r.Add(10, "该站点根目录命中数已达上限 "+strconv.Itoa(maxHits)+" 条，剩余未列出——请手工复核整站配置")
		out = append(out, shared.ScoredPersistence("凭据/明文口令", "命中已截断", root, root, r))
	}
	return out
}

func readWebConfig(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 512<<10))
}
