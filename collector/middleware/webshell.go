package middleware

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/database"
	"guardian/collector/forensics"
	"guardian/collector/shared"
	"guardian/model"
)

// WebRoots 常见 Web 站点根目录（Linux + Windows），只扫描真实存在的。
var WebRoots = []string{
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
	".asmx": true, ".cer": true, ".cdx": true,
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
	PartWebshell        = "Webshell 扫描"
	WebshellCategory    = "Webshell"
	webshellMaxFileSize = 2 * 1024 * 1024 // 大于此的脚本基本不是 webshell，跳过
	webshellRecentDays  = 30              // 近 N 天修改的 web 脚本视为可疑
	webshellMaxFiles    = 200000          // 单根目录遍历上限，防极端目录
	webshellMaxArchive  = 50 * 1024 * 1024
	webshellMaxEntries  = 2000
	webshellMaxEntry    = 256 * 1024
	webshellMaxExpanded = 32 * 1024 * 1024
	webshellMaxFindings = 25
)

// CollectWebshell 扫描 Web 目录中命中危险特征或近期修改的脚本文件，作为高危持久化项上报（可隔离）。
func CollectWebshell() []model.PersistenceItem {
	scope := shared.SourceFor(model.DimPersistence, PartWebshell)
	return collectWebshell(discoverWebshellRoots(WebRoots, defaultMiddlewareConfigs(), discoverJavaMiddleware(scope), scope), webshellMaxFiles, scope)
}

func discoverWebshellRoots(defaults []string, configs []middlewareConfig, javaRoots []javaMiddlewareRoot, scope model.SourceScope) []string {
	roots := append([]string(nil), defaults...)
	for _, root := range discoverMiddleware(configs, scope).roots {
		path, err := filepath.EvalSymlinks(root.directory)
		if err != nil {
			if !scope.RecordFileErr(root.directory, err, "无法解析中间件应用路径") {
				scope.Unavailable(root.directory, "无法解析中间件应用路径")
			}
			continue
		}
		if database.NonlocalPath(path) {
			scope.NoPermission(root.directory, "不扫描网络或设备路径")
			continue
		}
		roots = append(roots, path)
	}
	for _, root := range javaRoots {
		switch root.kind {
		case javaWildFly:
			roots = append(roots, filepath.Join(root.dir, "deployments"))
		case javaWebLogic:
			roots = append(roots, filepath.Join(root.dir, "autodeploy"), filepath.Join(root.dir, "upload"))
			javaMiddlewareSubdirs(scope, filepath.Join(root.dir, "servers"), func(server string) {
				roots = append(roots, filepath.Join(server, "upload"), filepath.Join(server, "stage"))
			})
		case javaWebSphere:
			roots = append(roots, filepath.Join(root.dir, "installedApps"))
		}
	}
	return roots
}

// ScanWebshellDir scans one site directory without discovering host paths.
func ScanWebshellDir(dir string) []model.PersistenceItem {
	return collectWebshell([]string{dir}, webshellMaxFiles, model.SourceScope{})
}

func collectWebshell(roots []string, maxFiles int, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
	seen := map[string]bool{}
	seenRoots := map[string]bool{}
	cutoff := time.Now().AddDate(0, 0, -webshellRecentDays)
	allRootsMissing := true

	for _, root := range roots {
		if shared.ScanAborted() {
			allRootsMissing = false
			break
		}
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
		key := shared.PathKey(root)
		if seenRoots[key] {
			continue
		}
		seenRoots[key] = true
		fi, err := os.Stat(root)
		if err != nil {
			if !os.IsNotExist(err) {
				allRootsMissing = false
			}
			if !src.RecordFileErr(root, err, "") {
				src.NoPermission(root, "无法读取目录: "+err.Error())
			}
			continue
		}
		if fi.Mode().IsRegular() && strings.EqualFold(filepath.Ext(root), ".war") {
			allRootsMissing = false
			if !seen[key] {
				seen[key] = true
				if item, ok := scanWebshellArchive(root, fi.ModTime(), cutoff, src); ok {
					out = append(out, item)
				}
			}
			continue
		}
		if !fi.IsDir() {
			src.NotFound(root, "不是站点目录")
			continue
		}
		allRootsMissing = false
		count := 0
		readFailures := 0
		rootFailed := false
		recordPathErr := func(path, detail string, err error) {
			if !os.IsNotExist(err) {
				readFailures++
			}
			if !src.RecordFileErr(path, err, "") {
				src.NoPermission(path, detail+err.Error())
			}
		}
		walkErr := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if shared.ScanAborted() {
				return fs.SkipAll
			}
			if err != nil {
				rootFailed = rootFailed || path == root
				recordPathErr(path, "无法遍历: ", err)
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if count >= maxFiles {
				return fs.SkipAll
			}
			count++
			ext := strings.ToLower(filepath.Ext(path))
			isArchive := ext == ".war" || ext == ".jar"
			if !entry.Type().IsRegular() || !isArchive && !webshellExt[ext] {
				return nil
			}
			key := shared.PathKey(path)
			if seen[key] {
				return nil
			}
			seen[key] = true
			info, err := entry.Info()
			if err != nil {
				recordPathErr(path, "无法读取文件属性: ", err)
				return nil
			}
			if isArchive {
				if item, ok := scanWebshellArchive(path, info.ModTime(), cutoff, src); ok {
					out = append(out, item)
				}
				return nil
			}
			if info.Size() > webshellMaxFileSize {
				src.HitLimit(path, 0, "脚本超出文件大小上限，未读取")
				return nil
			}
			if info.Size() <= 0 {
				return nil
			}

			file, err := os.Open(path)
			if err != nil {
				recordPathErr(path, "无法打开脚本: ", err)
				return nil
			}
			data, err := io.ReadAll(io.LimitReader(file, webshellMaxEntry+1))
			file.Close()
			if err != nil {
				recordPathErr(path, "无法读取脚本: ", err)
				return nil
			}
			if len(data) > webshellMaxEntry {
				data = data[:webshellMaxEntry]
				src.HitLimit(path, 1, "脚本正文达到读取上限，仅检查了文件开头")
			}
			low := strings.ToLower(string(data))
			hit, ok := shared.MatchAny(low, webshellSigs)
			recent := info.ModTime().After(cutoff)
			if !ok && !recent {
				return nil // 只上报命中特征或近期修改的脚本
			}

			item := shared.NewPersistItem(WebshellCategory, filepath.Base(path), path, filepath.Dir(path), "")
			setWebshellFileMetadata(&item, info)
			if ok {
				item = shared.BumpPersistence(item, 60, "Web 脚本含 Webshell 危险特征: "+strings.TrimSpace(hit))
			}
			if recent {
				item = shared.BumpPersistence(item, 20, "Web 目录脚本近 "+shared.Itoa(webshellRecentDays)+" 天修改("+info.ModTime().Format("2006-01-02 15:04")+")")
			}
			out = append(out, item)
			return nil
		})
		switch {
		case shared.ScanAborted():
			src.HitLimit(root, count, "站点扫描已中止")
		case count >= maxFiles:
			detail := fmt.Sprintf("站点文件数已达上限 %d", maxFiles)
			if readFailures > 0 {
				detail += fmt.Sprintf("；有 %d 个子路径未能读取", readFailures)
			}
			src.HitLimit(root, count, detail)
		case walkErr != nil:
			src.NoPermission(root, "无法完整遍历站点: "+walkErr.Error())
		case rootFailed:
			// 根目录的错误已经由遍历回调记录。
		case readFailures > 0:
			src.NoPermission(root, fmt.Sprintf("遍历时有 %d 个子路径未能读取", readFailures))
		default:
			src.Read(root, count, "已遍历站点文件")
		}
	}
	if allRootsMissing {
		src.NotFound("常见 Web 根目录", "未发现可扫描的 Web 目录")
	}
	return out
}

func scanWebshellArchive(path string, modTime, cutoff time.Time, src model.SourceScope) (model.PersistenceItem, bool) {
	item := shared.NewPersistItem(WebshellCategory, filepath.Base(path), path, filepath.Dir(path), "")
	f, err := os.Open(path)
	if err != nil {
		if !src.RecordFileErr(path, err, "") {
			src.NoPermission(path, "无法打开归档: "+err.Error())
		}
		return item, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		src.NoPermission(path, "无法读取归档属性: "+err.Error())
		return item, false
	}
	if info.Size() > webshellMaxArchive {
		src.HitLimit(path, 0, "归档超过 50 MiB")
		return item, false
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		src.NoPermission(path, "无法读取 ZIP 归档目录: "+err.Error())
		return item, false
	}
	entries := z.File
	var limit string
	if len(entries) > webshellMaxEntries {
		entries = entries[:webshellMaxEntries]
		limit = "归档条目超过 2000"
	}
	total, scanned, findings, maxScore := 0, 0, 0, 0
	var readFailed bool
	for _, entry := range entries {
		ext := strings.ToLower(filepath.Ext(entry.Name))
		if !entry.Mode().IsRegular() || ext != ".class" && !webshellExt[ext] {
			continue
		}
		if entry.UncompressedSize64 > webshellMaxEntry {
			limit = "部分归档条目超过 256 KiB"
			continue
		}
		if total >= webshellMaxExpanded {
			limit = "达到归档累计解压上限 32 MiB"
			break
		}
		r, err := entry.Open()
		if err != nil {
			readFailed = true
			continue
		}
		budget := min(webshellMaxEntry, webshellMaxExpanded-total)
		data, err := io.ReadAll(io.LimitReader(r, int64(budget)+1))
		r.Close()
		total += len(data)
		if len(data) > budget {
			limit = "达到归档解压字节上限"
			continue
		}
		if err != nil {
			readFailed = true
			continue
		}
		scanned++
		score, hit := 60, ""
		if ext == ".class" {
			mtime := entry.Modified
			if mtime.IsZero() {
				mtime = modTime
			}
			score, hit = webshellClassHit(data, mtime.After(cutoff))
		} else {
			hit, _ = shared.MatchAny(strings.ToLower(string(data)), webshellSigs)
		}
		if hit == "" {
			continue
		}
		findings++
		maxScore = max(maxScore, score)
		if findings <= webshellMaxFindings {
			item = shared.BumpPersistence(item, 0, fmt.Sprintf("归档条目 %q: %s", entry.Name, hit))
		}
	}
	if findings > webshellMaxFindings {
		limit = "仅保留前 25 条归档命中详情"
	}
	if readFailed {
		src.NoPermission(path, "部分归档条目无法读取或校验")
	}
	if limit != "" {
		src.HitLimit(path, scanned, limit)
	} else if !readFailed {
		src.Read(path, scanned, "已扫描归档条目")
	}
	if findings == 0 {
		return item, false
	}
	setWebshellFileMetadata(&item, info)
	item = shared.BumpPersistence(item, maxScore, fmt.Sprintf("疑似 Webshell：归档中 %d 个条目命中", findings))
	return item, true
}

func setWebshellFileMetadata(item *model.PersistenceItem, info fs.FileInfo) {
	item.ModUnix = info.ModTime().Unix()
	item.User = forensics.FileOwner(info)
	if uid, ok := strings.CutPrefix(item.User, "uid="); ok {
		if owner, err := user.LookupId(uid); err == nil {
			item.User = owner.Username
		}
	}
}

func webshellClassHit(data []byte, recent bool) (int, string) {
	if len(data) < 10 || !bytes.HasPrefix(data, shared.JavaClassMagic) {
		return 0, ""
	}
	count := binary.BigEndian.Uint16(data[8:10])
	data = data[10:]
	refs := make(map[string]bool)
	var family string
	for i := 1; i < int(count); i++ {
		if len(data) == 0 {
			return 0, ""
		}
		tag := data[0]
		data = data[1:]
		size := 0
		switch tag {
		case 1:
			if len(data) < 2 {
				return 0, ""
			}
			size = int(binary.BigEndian.Uint16(data[:2]))
			data = data[2:]
			if size > len(data) {
				return 0, ""
			}
			token := data[:size]
			switch string(token) {
			case "java/lang/Runtime", "exec", "java/lang/ProcessBuilder", "start",
				"javax/script/ScriptEngine", "eval", "defineClass", "java/net/URLClassLoader":
				refs[string(token)] = true
			}
			if family == "" {
				if hits := shared.SearchMemShellSigs(token); len(hits) > 0 {
					family = hits[0]
				}
			}
		case 3, 4, 9, 10, 11, 12, 17, 18:
			size = 4
		case 5, 6:
			size = 8
			i++
		case 7, 8, 16, 19, 20:
			size = 2
		case 15:
			size = 3
		default:
			return 0, ""
		}
		if size > len(data) {
			return 0, ""
		}
		data = data[size:]
	}
	if family != "" {
		return 60, family
	}
	if recent {
		for _, pair := range [][2]string{
			{"java/lang/Runtime", "exec"}, {"java/lang/ProcessBuilder", "start"},
			{"javax/script/ScriptEngine", "eval"}, {"java/net/URLClassLoader", "defineClass"},
		} {
			if refs[pair[0]] && refs[pair[1]] {
				return 40, "近期修改的类含可疑常量池引用: " + strings.Join(pair[:], " + ")
			}
		}
	}
	return 0, ""
}
