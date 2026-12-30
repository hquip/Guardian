package host

import (
	"io/fs"
	"os"
	"path/filepath"

	"guardian/collector/shared"
	"guardian/model"
)

// ScanHomeCredentialFiles checks known credential paths in the supplied homes.
func ScanHomeCredentialFiles(homes []string) []model.PersistenceItem {
	var out []model.PersistenceItem
	// 固定路径的凭据文件。这类文件本身合法，所以真正的判据是「权限是否过宽」：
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
			var risk shared.RiskAccumulator
			risk.Add(score, reason)
			out = append(out, shared.ScoredPersistence("凭据/明文口令", user+" 的 "+cf.rel, reason, p, risk))
		}
	}
	return out
}
