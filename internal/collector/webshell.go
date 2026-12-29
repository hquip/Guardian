package collector

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// webRoots 常见 Web 站点根目录（Linux + Windows），只扫描真实存在的。
var webRoots = []string{
	"/var/www", "/var/www/html", "/usr/share/nginx/html", "/usr/local/nginx/html",
	"/home/wwwroot", "/www/wwwroot", "/data/wwwroot", "/opt/tomcat/webapps",
	"/usr/local/tomcat/webapps", "/usr/local/apache2/htdocs",
	`C:\inetpub\wwwroot`, `C:\wwwroot`, `D:\wwwroot`, `C:\phpstudy_pro\WWW`,
	`C:\phpStudy\WWW`, `C:\Apache24\htdocs`, `D:\website`,
}

// webshellExt 需要审计的脚本后缀。
var webshellExt = map[string]bool{
	".php": true, ".php3": true, ".php4": true, ".php5": true, ".phtml": true, ".pht": true,
	".jsp": true, ".jspx": true, ".jspf": true, ".asp": true, ".aspx": true, ".ashx": true,
	".asmx": true, ".cer": true, ".cdx": true, ".war": true,
}

// webshellSigs Webshell 常见危险特征（小写匹配）：执行 / 编码 / 取参 / 反序列化等。
var webshellSigs = []string{
	"eval(", "assert(", "system(", "exec(", "shell_exec", "passthru", "popen(", "proc_open",
	"base64_decode", "gzinflate(", "gzuncompress(", "str_rot13(", "create_function",
	"call_user_func", "preg_replace", "array_map(", "assert ", "${", "$_post[", "$_get[",
	"$_request[", "$_cookie[", "$_server['http", "file_put_contents", "fwrite(", "move_uploaded",
	"wscript.shell", "cmd.exe", "powershell", "/c echo", "runtime.getruntime", "processbuilder",
	"request.getparameter", "java.lang.runtime", "defineclass", "this.getclass().getclassloader",
	"<%@ page import", "execute(", "server.createobject", "response.write", "executeglobal",
	"chr(", "fromcharcode", "string.fromchar", "vbscript",
}

const (
	webshellMaxFileSize = 2 * 1024 * 1024 // 大于此的脚本基本不是 webshell，跳过
	webshellRecentDays  = 30              // 近 N 天修改的 web 脚本视为可疑
	webshellMaxFiles    = 200000          // 单根目录遍历上限，防极端目录
)

// CollectWebshell 扫描 Web 目录中命中危险特征或近期修改的脚本文件，作为高危持久化项上报（可隔离）。
func CollectWebshell() []PersistenceItem {
	src := SourceFor(DimPersistence, "Webshell 扫描")
	var out []PersistenceItem
	seen := map[string]bool{}
	cutoff := time.Now().AddDate(0, 0, -webshellRecentDays)
	foundRoot := false

	for _, root := range webRoots {
		fi, err := os.Stat(root)
		if err != nil {
			if st, ok := ClassifyFileErr(err); ok && st == SourceNoPermission {
				src.NoPermission(root, "无权限访问 Web 根目录："+err.Error())
			}
			continue
		}
		if !fi.IsDir() {
			continue
		}
		foundRoot = true
		count := 0
		hitLimit := false
		permDenied := 0
		filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				if st, ok := ClassifyFileErr(err); ok && st == SourceNoPermission {
					permDenied++
				}
				return nil
			}
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			count++
			if count > webshellMaxFiles {
				hitLimit = true
				return filepath.SkipDir
			}
			if info.Size() <= 0 || info.Size() > webshellMaxFileSize {
				return nil
			}
			if !webshellExt[strings.ToLower(filepath.Ext(path))] {
				return nil
			}
			if seen[path] {
				return nil
			}
			seen[path] = true

			f, err := os.Open(path)
			if err != nil {
				if st, ok := ClassifyFileErr(err); ok && st == SourceNoPermission {
					permDenied++
				}
				return nil
			}
			head, _ := io.ReadAll(io.LimitReader(f, 256*1024))
			f.Close()
			low := strings.ToLower(string(head))
			hit, ok := matchAny(low, webshellSigs)
			recent := info.ModTime().After(cutoff)
			if !ok && !recent {
				return nil // 只上报命中特征或近期修改的脚本
			}

			item := newPersistItem("Webshell", filepath.Base(path), path, filepath.Dir(path), "")
			if ok {
				item = bump(item, 60, "Web 脚本含 Webshell 危险特征: "+strings.TrimSpace(hit))
			}
			if recent {
				item = bump(item, 20, "Web 目录脚本近 "+itoa(webshellRecentDays)+" 天修改("+info.ModTime().Format("2006-01-02 15:04")+")")
			}
			out = append(out, item)
			return nil
		})
		switch {
		case hitLimit:
			src.HitLimit(root, count, "单目录文件数达到上限 "+itoa(webshellMaxFiles)+"，已跳过剩余文件")
		case permDenied > 0:
			src.NoPermission(root, "遍历时有 "+itoa(permDenied)+" 个子路径无权限读取")
		default:
			src.Read(root, count, "")
		}
	}
	if !foundRoot {
		src.NotFound("常见 Web 根目录", "固定候选 Web 目录在本机均不存在")
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
