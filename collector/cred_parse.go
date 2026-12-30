package collector

import (
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strings"
)

// 凭据残留检测的判定逻辑。不带平台标签，便于用样本内容验证。
//
// 贯穿本文件的一条红线：所有函数只返回「命中了哪个键」「在哪个文件」，绝不返回凭据本身。
// 这份报告会被导出成 HTML、装进证据包、发给甲方、存进工单系统——把 AWS secret key
// 或数据库口令打印进去，等于用一份安全报告完成了二次泄露。
// 修改本文件时若要新增返回值，先确认它不含任何口令、密钥、token 的实际内容。

// credKeyNames 配置文件里代表凭据的键名（比对时忽略大小写与下划线/连字符差异）。
var credKeyNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "dbpassword": true, "dbpasswd": true,
	"secret": true, "secretkey": true, "clientsecret": true, "apikey": true, "apisecret": true,
	"accesskey": true, "accesskeyid": true, "accesskeysecret": true, "secretaccesskey": true,
	"token": true, "authtoken": true, "accesstoken": true, "privatekey": true,
	"mysqlpassword": true, "postgrespassword": true, "redispassword": true, "rootpassword": true,
}

// credLineRe 匹配 key=value / key: value / key => value 三种赋值写法，
// 覆盖 .env、yml/yaml、properties、ini、python、ruby、php 变量赋值。
var credLineRe = regexp.MustCompile(`^\s*(?:export\s+|\$|const\s+|let\s+|var\s+)?['"]?([A-Za-z_][A-Za-z0-9_.\-]*)['"]?\s*(?::|=>|=)\s*(.+?)\s*$`)

// phpDefineRe 匹配 WordPress 等 PHP 应用的 define('DB_PASSWORD', 'xxx') 写法。
var phpDefineRe = regexp.MustCompile(`(?i)define\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]*)['"]`)

// normalizeCredKey 归一化键名：转小写并去掉分隔符，让 DB_PASSWORD / db-password /
// dbPassword 都能对上同一个词条。
func normalizeCredKey(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if r != '_' && r != '-' && r != '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// isPlaceholderSecret 判断一个值是否只是占位符而非真实凭据。
//
// 这是本模块唯一的降噪手段，也是它能不能用的关键：代码仓库里的 .env.example、
// 部署模板里的 ${DB_PASSWORD}、教程里抄来的 changeme 遍地都是。
// 把它们全报成「明文凭据泄露」，使用者三次之后就不看这个维度了。
func isPlaceholderSecret(v string) bool {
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
	norm := normalizeCredKey(v) // 复用归一化：转小写并去掉 _ - .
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

// credSecretHits 在配置文件内容里找出疑似明文凭据的键名。
// 返回的是键名，不含值——见文件头的红线说明。
func credSecretHits(content string) []string {
	seen := map[string]bool{}
	var hits []string
	record := func(rawKey string) {
		if seen[rawKey] {
			return
		}
		seen[rawKey] = true
		hits = append(hits, rawKey)
	}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") ||
			strings.HasPrefix(line, ";") || strings.HasPrefix(line, "*") {
			continue
		}
		if m := phpDefineRe.FindStringSubmatch(line); m != nil {
			if credKeyNames[normalizeCredKey(m[1])] && !isPlaceholderSecret(m[2]) {
				record(m[1])
			}
			continue
		}
		if m := credLineRe.FindStringSubmatch(line); m != nil {
			if credKeyNames[normalizeCredKey(m[1])] && !isPlaceholderSecret(m[2]) {
				record(m[1])
			}
		}
	}
	return hits
}

// sshKeyEncrypted 判断一份 SSH 私钥是否有口令保护。
//
// 无口令保护的私钥是横向移动的现成燃料：拿到文件就能直接登录它授权过的所有主机，
// 不需要再破解。known 为 false 表示这不是一份能识别的私钥（可能是公钥或其它文件），
// 调用方不应据此下任何结论——把「没看懂」当成「没加密」会造出一堆假告警。
func sshKeyEncrypted(content string) (encrypted, known bool) {
	if !strings.Contains(content, "PRIVATE KEY") {
		return false, false
	}
	// 传统 PEM：加密私钥带 Proc-Type: 4,ENCRYPTED 头。
	if strings.Contains(content, "Proc-Type:") && strings.Contains(content, "ENCRYPTED") {
		return true, true
	}
	if strings.Contains(content, "BEGIN OPENSSH PRIVATE KEY") {
		return opensshKeyEncrypted(content)
	}
	// 传统 PEM 且无 Proc-Type 头：未加密。
	if strings.Contains(content, "BEGIN RSA PRIVATE KEY") || strings.Contains(content, "BEGIN DSA PRIVATE KEY") ||
		strings.Contains(content, "BEGIN EC PRIVATE KEY") || strings.Contains(content, "BEGIN PRIVATE KEY") {
		return false, true
	}
	return false, false
}

// opensshKeyEncrypted 解析 OpenSSH 新格式私钥头部的 ciphername 字段。
//
// 格式为 "openssh-key-v1\x00" + uint32(len) + ciphername + ...（大端长度前缀）。
// ciphername 为 "none" 表示未加密，否则是 aes256-ctr 等具体算法。
// 新格式没有 Proc-Type 头，只看文本特征无法区分加密与否——2016 年之后 ssh-keygen
// 默认生成的就是这个格式，判错等于对绝大多数现代私钥给出错误结论。
func opensshKeyEncrypted(content string) (encrypted, known bool) {
	const begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
	i := strings.Index(content, begin)
	if i < 0 {
		return false, false
	}
	body := content[i+len(begin):]
	if j := strings.Index(body, "-----END"); j >= 0 {
		body = body[:j]
	}
	// 只需要头部若干字节，取前几行 base64 即可，避免对大文件做整体解码。
	b64 := strings.NewReplacer("\n", "", "\r", "", " ", "", "\t", "").Replace(body)
	if len(b64) > 128 {
		b64 = b64[:128]
	}
	// base64 需要 4 字节对齐，截断后补齐到最近的 4 的倍数。
	b64 = b64[:len(b64)/4*4]
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false, false
	}
	const magic = "openssh-key-v1\x00"
	if len(raw) < len(magic)+4 || string(raw[:len(magic)]) != magic {
		return false, false
	}
	rest := raw[len(magic):]
	n := binary.BigEndian.Uint32(rest[:4])
	if n == 0 || int(n) > len(rest)-4 {
		return false, false
	}
	cipher := string(rest[4 : 4+n])
	return cipher != "none", true
}
