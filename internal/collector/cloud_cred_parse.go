package collector

import (
	"bytes"
	"encoding/json"
	"errors"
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
