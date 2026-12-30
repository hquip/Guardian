package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
)

var errCloudContainerFormat = errors.New("unsupported container inspect output")

const partCloudEnv = "云凭据/环境变量"

var cloudEnvKeys = func() map[string]bool {
	keys := strings.Fields(`
		AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_SECURITY_TOKEN
		ALIBABA_CLOUD_ACCESS_KEY_ID ALIBABA_CLOUD_ACCESS_KEY_SECRET ALIBABA_CLOUD_SECURITY_TOKEN
		ALIBABA_CLOUD_ACCESS_KEY ALIBABA_CLOUD_SECRET_KEY ALICLOUD_ACCESS_KEY ALICLOUD_SECRET_KEY
		ALICLOUD_ACCESS_KEY_ID ALICLOUD_ACCESS_KEY_SECRET ALICLOUD_SECURITY_TOKEN
		ALIYUN_ACCESS_KEY_ID ALIYUN_ACCESS_KEY_SECRET
		TENCENTCLOUD_SECRET_ID TENCENTCLOUD_SECRET_KEY TENCENTCLOUD_TOKEN TENCENTCLOUD_SESSION_TOKEN
		HUAWEICLOUD_SDK_AK HUAWEICLOUD_SDK_SK HUAWEICLOUD_SDK_SECURITY_TOKEN HUAWEICLOUD_ACCESS_KEY_ID
		HUAWEICLOUD_SECRET_ACCESS_KEY HCLOUD_ACCESS_KEY HCLOUD_SECRET_KEY
		AZURE_CLIENT_SECRET AZURE_CLIENT_CERTIFICATE_PASSWORD AZURE_STORAGE_KEY AZURE_STORAGE_SAS_TOKEN
		AZURE_STORAGE_CONNECTION_STRING GOOGLE_APPLICATION_CREDENTIALS GOOGLE_CREDENTIALS
		GOOGLE_CLOUD_KEYFILE_JSON GCLOUD_SERVICE_KEY
	`)
	out := make(map[string]bool, len(keys))
	for _, key := range keys {
		out[key] = true
	}
	return out
}()

var (
	cloudAKPattern      = regexp.MustCompile(`^(?:(?:AKIA|ASIA)[A-Z0-9]{16}|LTAI[A-Za-z0-9]{12,26}|AKID[A-Za-z0-9]{12,40})$`)
	cloudEnvNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

func cloudEnvMatch(keys map[string]bool, entry string) {
	name, value, ok := strings.Cut(entry, "=")
	if !ok || !cloudEnvNamePattern.MatchString(name) || cloudAKPattern.MatchString(name) {
		return
	}
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	if (cloudEnvKeys[strings.ToUpper(name)] || cloudAKPattern.MatchString(value)) && !isPlaceholderSecret(value) {
		keys[name] = true
	}
}

func sortedCloudEnvKeys(keys map[string]bool) []string {
	out := make([]string, 0, len(keys))
	for key := range keys {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

func parseCloudProcEnv(raw []byte) []string {
	keys := map[string]bool{}
	for _, entry := range bytes.Split(raw, []byte{0}) {
		cloudEnvMatch(keys, string(entry))
	}
	return sortedCloudEnvKeys(keys)
}

func cloudOverlayFile(rel string) bool {
	switch path.Base(rel) {
	case ".env", ".env.local":
		return true
	}
	for _, suffix := range []string{".aws/credentials", ".kube/config", ".docker/config.json"} {
		if rel == suffix || strings.HasSuffix(rel, "/"+suffix) {
			return true
		}
	}
	return strings.HasPrefix(rel, "run/secrets/")
}

func parseCloudOverlayFile(rel string, raw []byte) []string {
	keys := map[string]bool{}
	if path.Base(path.Dir(rel)) == ".docker" {
		var config struct {
			Auths map[string]struct{ Auth, IdentityToken, RegistryToken string }
		}
		if json.Unmarshal(raw, &config) == nil {
			for _, auth := range config.Auths {
				for key, value := range map[string]string{"auth": auth.Auth, "identitytoken": auth.IdentityToken, "registrytoken": auth.RegistryToken} {
					if !isPlaceholderSecret(value) {
						keys[key] = true
					}
				}
			}
		}
		return sortedCloudEnvKeys(keys)
	}
	if strings.HasPrefix(rel, "run/secrets/") {
		cloudEnvMatch(keys, strings.ToUpper(path.Base(rel))+"="+strings.TrimSpace(string(raw)))
		var account struct {
			Type       string
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal(raw, &account) == nil && account.Type == "service_account" && !isPlaceholderSecret(account.PrivateKey) {
			keys["private_key"] = true
		}
	}
	kubeConfig := path.Base(path.Dir(rel)) == ".kube"
	if kubeConfig {
		var config any
		if json.Unmarshal(raw, &config) == nil {
			matchKubeJSONCredentials(keys, config)
			return sortedCloudEnvKeys(keys)
		}
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		entry := strings.TrimSpace(string(line))
		if strings.HasPrefix(entry, "#") || strings.HasPrefix(entry, ";") {
			continue
		}
		entry = strings.TrimSpace(strings.TrimPrefix(entry, "export "))
		if key, value, ok := strings.Cut(entry, "="); ok {
			value, _, _ = strings.Cut(value, " #")
			value, _, _ = strings.Cut(value, " ;")
			cloudEnvMatch(keys, strings.TrimSpace(key)+"="+strings.TrimSpace(value))
		}
		if kubeConfig {
			if key, value, ok := kubeYAMLPair(kubeYAMLComment(entry), false); ok {
				matchKubeCredential(keys, strings.Trim(key, `"'`), value)
			}
		}
	}
	return sortedCloudEnvKeys(keys)
}

func matchKubeCredential(keys map[string]bool, key, value string) {
	switch key {
	case "token", "client-key-data", "password":
		if !isPlaceholderSecret(value) {
			keys[key] = true
		}
	}
}

func matchKubeJSONCredentials(keys map[string]bool, node any) {
	switch node := node.(type) {
	case map[string]any:
		for key, child := range node {
			if value, ok := child.(string); ok {
				matchKubeCredential(keys, key, value)
			} else {
				matchKubeJSONCredentials(keys, child)
			}
		}
	case []any:
		for _, child := range node {
			matchKubeJSONCredentials(keys, child)
		}
	}
}

func parseCloudContainerEnv(runtime string, raw []byte) (string, []string, error) {
	var name string
	var env []string
	if runtime == "docker" {
		var records []struct {
			Name   string
			Config struct{ Env []string }
		}
		if err := json.Unmarshal(raw, &records); err != nil {
			return "", nil, err
		}
		if len(records) != 1 {
			return "", nil, errCloudContainerFormat
		}
		name, env = strings.TrimPrefix(records[0].Name, "/"), records[0].Config.Env
	} else {
		var record struct {
			Status struct{ Metadata struct{ Name string } }
			Info   struct {
				RuntimeSpec *struct{ Process struct{ Env []string } }
			}
		}
		if err := json.Unmarshal(raw, &record); err != nil {
			return "", nil, err
		}
		if record.Info.RuntimeSpec == nil {
			return "", nil, errCloudContainerFormat
		}
		name, env = record.Status.Metadata.Name, record.Info.RuntimeSpec.Process.Env
	}
	keys := map[string]bool{}
	for _, entry := range env {
		cloudEnvMatch(keys, entry)
	}
	return name, sortedCloudEnvKeys(keys), nil
}
