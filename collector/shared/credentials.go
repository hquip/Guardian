package shared

import (
	"regexp"
	"strings"
)

var cloudAccessKeyPattern = regexp.MustCompile(`^(?:(?:AKIA|ASIA)[A-Z0-9]{16}|LTAI[A-Za-z0-9]{12,26}|AKID[A-Za-z0-9]{12,40})$`)

func IsCloudAccessKey(s string) bool { return cloudAccessKeyPattern.MatchString(s) }

// NormalizeCredKey 归一化键名：转小写并去掉分隔符，让 DB_PASSWORD / db-password /
// dbPassword 都能对上同一个词条。
func NormalizeCredKey(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if r != '_' && r != '-' && r != '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IsPlaceholderSecret 判断一个值是否只是占位符而非真实凭据。
//
// 这是本模块唯一的降噪手段，也是它能不能用的关键：代码仓库里的 .env.example、
// 部署模板里的 ${DB_PASSWORD}、教程里抄来的 changeme 遍地都是。
// 把它们全报成「明文凭据泄露」，使用者三次之后就不看这个维度了。
func IsPlaceholderSecret(v string) bool {
	v = strings.TrimSpace(v)
	// 去掉包裹的引号与行尾注释残留
	v = strings.Trim(v, `"'`)
	v = strings.TrimSpace(v)
	if v == "" || len(v) < 6 {
		return true // 太短的不可能是有效口令，报了只是噪音
	}
	// 模板变量与环境变量引用：真正的值不在这个文件里。
	if strings.HasPrefix(v, "${") || strings.HasPrefix(v, "{{") || strings.HasPrefix(v, "%(") ||
		strings.HasPrefix(v, "$(") || strings.HasPrefix(v, "<%") {
		return true
	}
	if strings.HasPrefix(v, "os.environ") || strings.HasPrefix(v, "ENV[") || strings.HasPrefix(v, "getenv") {
		return true
	}
	// 全同字符的掩码（******、xxxxxx）
	uniq := map[rune]bool{}
	for _, r := range v {
		uniq[r] = true
	}
	if len(uniq) <= 2 {
		return true
	}
	// <your-password> 这类尖括号占位。
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	// 按模式而不是穷举词表判断。占位符的写法无穷（your_api_key、my-secret、
	// sample_token…），逐个往列表里加只会一直漏——每漏一个就是一条会重复出现的误报。
	norm := NormalizeCredKey(v) // 复用归一化：转小写并去掉 _ - .
	for _, p := range []string{"your", "my", "example", "sample", "dummy", "fake", "insert",
		"replace", "enter", "somepass", "changeme", "placeholder"} {
		if strings.HasPrefix(norm, p) {
			return true
		}
	}
	// 结尾的 here（your_password_here / passwordhere）。只判结尾：
	// 真实口令里出现 here 是可能的（Where1sMyKey），按包含匹配会把它误杀成占位符。
	if strings.HasSuffix(norm, "here") {
		return true
	}
	switch norm {
	case "password", "passwd", "secret", "todo", "none", "null", "nil", "false", "true",
		"test", "testing", "redacted", "hidden", "xxxxxx", "abcdefg", "123456", "password123":
		return true
	}
	return false
}
