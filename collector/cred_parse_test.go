package collector

import (
	"strings"
	"testing"

	"guardian/collector/shared"
)

// TestCredSecretHitsNeverLeaksValues 这个包里最重要的一条断言。
//
// 检出结果会流向 HTML 报告、证据包和工单系统。一旦函数把口令原文带出来，
// 这份「安全报告」本身就成了泄露渠道，而且是带着权威背书四处传阅的那种。
// 任何让本测试失败的改动都不该合并，哪怕它让检出更"详细"。
func TestCredSecretHitsNeverLeaksValues(t *testing.T) {
	const secret = "S3cr3tP@ssw0rd!xyz"
	samples := []string{
		"DB_PASSWORD=" + secret,
		"password: " + secret,
		"define('DB_PASSWORD', '" + secret + "');",
		"SECRET_KEY = '" + secret + "'",
		"access_key => \"" + secret + "\"",
	}
	for _, s := range samples {
		hits := credSecretHits(s)
		if len(hits) == 0 {
			t.Errorf("样本未命中: %q", s)
			continue
		}
		for _, h := range hits {
			if strings.Contains(h, secret) {
				t.Fatalf("检出结果泄露了凭据原文: %q（样本 %q）", h, s)
			}
		}
	}
}

func TestCredSecretHits(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantN   int
		wantKey string
	}{{
		name:    "wordpress wp-config",
		content: "define('DB_NAME', 'wpdb');\ndefine('DB_USER', 'wpuser');\ndefine('DB_PASSWORD', 'Xk92mfQ8zLp');\n",
		wantN:   1, wantKey: "DB_PASSWORD",
	}, {
		name:    "dotenv",
		content: "APP_ENV=production\nDB_PASSWORD=hunter2xyz\nMAIL_DRIVER=smtp\n",
		wantN:   1, wantKey: "DB_PASSWORD",
	}, {
		name:    "spring yml",
		content: "spring:\n  datasource:\n    url: jdbc:mysql://localhost/app\n    password: Tr0ub4dor3\n",
		wantN:   1, wantKey: "password",
	}, {
		name:    "django settings",
		content: "DEBUG = False\nSECRET_KEY = 'django-insecure-8fj2ks9dl'\n",
		wantN:   1, wantKey: "SECRET_KEY",
	}, {
		// 下面这些必须一条都不报，否则这个维度会在每个正常项目上刷屏。
		name: "占位符与环境变量引用全部不报",
		content: `DB_PASSWORD=${DB_PASSWORD}
SECRET_KEY={{ vault_secret }}
password: changeme
api_key: your_api_key
token: ""
PASSWORD = os.environ['DB_PASS']
db_password: ******
secret: %(SECRET)s
access_token: <%= ENV['TOKEN'] %>
password: nil
`,
		wantN: 0,
	}, {
		name:    "注释行不报",
		content: "# DB_PASSWORD=RealLooking123\n// password: AlsoReal456\n; secret=Nope789xyz\n",
		wantN:   0,
	}, {
		name:    "非凭据键不报",
		content: "DB_HOST=10.0.0.5\nDB_PORT=3306\nAPP_NAME=myapp\ntimeout=30000\n",
		wantN:   0,
	}, {
		name:    "同一键重复出现只报一次",
		content: "password=Abc123xyz\npassword=Def456uvw\n",
		wantN:   1,
	}, {
		name:    "归一化键名 db-password / dbPassword 都能识别",
		content: "db-password: Zx9mQ2vL8p\n",
		wantN:   1,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := credSecretHits(tc.content)
			if len(got) != tc.wantN {
				t.Errorf("命中 %d 条，want %d: %v", len(got), tc.wantN, got)
			}
			if tc.wantKey != "" && (len(got) == 0 || got[0] != tc.wantKey) {
				t.Errorf("命中键名 = %v, want %q", got, tc.wantKey)
			}
		})
	}
}

func TestIsPlaceholderSecret(t *testing.T) {
	placeholders := []string{
		"", "abc", "changeme", "CHANGEME", "your_password", "${VAR}", "{{ secret }}",
		"******", "xxxxxx", "os.environ['X']", "ENV[\"TOKEN\"]", "$(cat /run/secret)",
		"null", "none", "TODO", "\"\"", "aaaaaa",
		// 按模式而非词表覆盖：这些都是列表永远穷举不完的变体。
		"your_api_key", "my-secret-key", "sample_token", "dummy_password",
		"fake_credential", "replace_with_real", "<your-password>", "your_password_here",
		"insert_key_here", "enter_password", "PLACEHOLDER_VALUE",
	}
	for _, v := range placeholders {
		if !shared.IsPlaceholderSecret(v) {
			t.Errorf("%q 应判为占位符", v)
		}
	}
	// 反向守护：模式匹配不能把真口令误杀。Where1sMyKey 含 "here" 但不以它结尾，
	// mysqlRootPw 以 "my" 开头——所以前缀判定必须在归一化后仍然只吃真正的占位符。
	real := []string{"S3cr3tP@ss", "hunter2xyz", "Xk92mfQ8zLp", "django-insecure-8fj2ks9dl", "Where1sMyKey"}
	for _, v := range real {
		if shared.IsPlaceholderSecret(v) {
			t.Errorf("%q 应判为真实凭据", v)
		}
	}
}

// TestSSHKeyEncrypted 重点在 OpenSSH 新格式：它没有 Proc-Type 头，
// 光看文本特征无法区分加密与否，而 2016 年后 ssh-keygen 默认生成的就是这个格式。
// 判错等于对绝大多数现代私钥给出错误结论。
func TestSSHKeyEncrypted(t *testing.T) {
	// 头部构造：magic "openssh-key-v1\0" + uint32(4) + "none"（未加密）
	// base64("openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none...")
	unencOpenSSH := "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\n" +
		"ZWQyNTUxOQAAACBHt2VqLPGVlBz0nVJmVMKGtXcOzJdWFbXNKAzZKcPzXA\n" +
		"-----END OPENSSH PRIVATE KEY-----\n"
	// magic + uint32(10) + "aes256-ctr" + uint32(6) + "bcrypt"（已加密）
	encOpenSSH := "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBHt2Vq\n" +
		"LPGVlBz0nVJmVMKGAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5\n" +
		"-----END OPENSSH PRIVATE KEY-----\n"
	encPEM := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,7A9B2C3D4E5F60718293A4B5C6D7E8F9\n\n" +
		"MIIEpAIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----\n"
	unencPEM := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----\n"

	cases := []struct {
		name      string
		content   string
		wantEnc   bool
		wantKnown bool
	}{
		{"OpenSSH 未加密", unencOpenSSH, false, true},
		{"OpenSSH 已加密", encOpenSSH, true, true},
		{"传统 PEM 已加密", encPEM, true, true},
		{"传统 PEM 未加密", unencPEM, false, true},
		// 认不出格式时必须返回 known=false：把「没看懂」当成「没加密」会造出一堆假告警。
		{"公钥不是私钥", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@host\n", false, false},
		{"随机文本", "hello world\n", false, false},
		{"空内容", "", false, false},
		{"损坏的 OpenSSH 头", "-----BEGIN OPENSSH PRIVATE KEY-----\n!!!notbase64!!!\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, known := sshKeyEncrypted(tc.content)
			if known != tc.wantKnown {
				t.Fatalf("known = %v, want %v", known, tc.wantKnown)
			}
			if known && enc != tc.wantEnc {
				t.Errorf("encrypted = %v, want %v", enc, tc.wantEnc)
			}
		})
	}
}

func TestNormalizeCredKey(t *testing.T) {
	for _, in := range []string{"DB_PASSWORD", "db-password", "db.password", "dbPassword", "DBPASSWORD"} {
		if got := shared.NormalizeCredKey(in); got != "dbpassword" {
			t.Errorf("normalizeCredKey(%q) = %q, want dbpassword", in, got)
		}
	}
}
