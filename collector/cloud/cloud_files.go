package cloud

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

const PartCredentialFiles = "云凭据文件"

func gcloudConfigDir() string {
	if runtime.GOOS == "windows" {
		return "AppData/Roaming/gcloud"
	}
	return ".config/gcloud"
}

func CollectCredentialFiles(homes []string, checkMode bool) []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartCredentialFiles)
	gcloudDir := gcloudConfigDir()
	gcloudCredentialsDB := gcloudDir + "/credentials.db"
	var out []model.PersistenceItem
	for _, home := range homes {
		add := func(rel, label string, score int) {
			path := filepath.Join(home, rel)
			fi, err := os.Stat(path)
			if err != nil {
				recordCloudFileError(scope, path, err, "无法检查云凭据文件")
				return
			}
			if !fi.Mode().IsRegular() {
				scope.NotFound(path, "不是普通文件")
				return
			}
			reason := label + "（T1552.001）"
			detail := "仅检查存在性，未读取内容"
			if checkMode {
				detail = "仅检查存在与文件权限，未读取内容"
			}
			if checkMode && fi.Mode().Perm()&0o044 != 0 {
				score += 25
				reason += "；组或其他账号可读，权限为 " + fi.Mode().Perm().String()
			} else if checkMode && rel == filepath.FromSlash(gcloudCredentialsDB) && fi.Mode().Perm()&0o077 != 0 {
				score += 25
				reason += "；组或其他账号拥有权限，权限为 " + fi.Mode().Perm().String()
			}
			out = append(out, shared.BumpPersistence(shared.NewPersistItem("凭据/明文口令", filepath.Base(home)+" 的 "+rel, reason, path, ""), score, reason))
			scope.Read(path, 1, detail)
		}
		for _, cf := range []struct {
			rel, label string
			score      int
		}{
			{".tccli/default.credential", "腾讯云 CLI 凭据", 45},
			{".huaweicloud/credentials", "华为云凭据", 45},
			{".huaweicloud/config.json", "华为云 CLI 配置", 40},
			{".hcloud/config.json", "华为云 CLI 配置", 40},
			{".azure/msal_token_cache.json", "Azure CLI MSAL 令牌缓存", 45},
			{".azure/msal_token_cache.bin", "Azure CLI MSAL 令牌缓存（可能加密）", 25},
			{".azure/azureProfile.json", "Azure CLI 账户配置（用于定位云身份）", 20},
			{".azure/service_principal_entries.json", "Azure CLI 服务主体凭据", 45},
			{gcloudDir + "/application_default_credentials.json", "Google Cloud 应用默认凭据", 45},
			{gcloudCredentialsDB, "Google Cloud CLI 凭据数据库", 45},
			{gcloudDir + "/access_tokens.db", "Google Cloud CLI 访问令牌数据库", 45},
		} {
			add(filepath.FromSlash(cf.rel), cf.label, cf.score)
		}
		dir := filepath.Join(home, ".tccli")
		entries, err := os.ReadDir(dir)
		if err != nil {
			recordCloudFileError(scope, dir, err, "无法列出腾讯云 CLI 配置目录")
			continue
		}
		n := 0
		for _, entry := range entries {
			if !entry.IsDir() && entry.Name() != "default.credential" && strings.HasSuffix(entry.Name(), ".credential") {
				n++
				add(filepath.Join(".tccli", entry.Name()), "腾讯云 CLI 凭据", 45)
			}
		}
		scope.Read(dir, n, "枚举其他腾讯云 CLI 凭据配置")
	}
	return out
}

func recordCloudFileError(scope model.SourceScope, source string, err error, detail string) {
	if !scope.RecordFileErr(source, err, detail) {
		scope.NotFound(source, detail)
	}
}
