package mail

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

const (
	Part    = "邮件服务器安全排查"
	PartLog = "邮件服务器日志审计"

	configLimit = 1 << 20
	logLimit    = 2 << 20
	pathLimit   = 64
	walkLimit   = 20000
	findingCap  = 200
)

type mailRoots struct {
	exchange            []string
	iis, postfix, spool string
	aliases, zimbra     string
	coremail            string
	postfixLogs         []string
	postqueue           string
}

func localMailRoots() mailRoots {
	switch runtime.GOOS {
	case "windows":
		return mailRoots{exchange: []string{
			os.Getenv("ExchangeInstallPath"),
			`C:\Program Files\Microsoft\Exchange Server\V15`,
			`C:\Program Files\Microsoft\Exchange Server\V14`,
			`D:\Program Files\Microsoft\Exchange Server\V15`,
			`D:\Program Files\Microsoft\Exchange Server\V14`,
		}, iis: `C:\inetpub`}
	case "linux":
		return mailRoots{postfix: "/etc/postfix", spool: "/var/spool/postfix",
			aliases: "/etc/aliases", zimbra: "/opt/zimbra", coremail: "/home/coremail",
			postfixLogs: []string{"/var/log/mail.log", "/var/log/maillog"}, postqueue: "/usr/sbin/postqueue"}
	default:
		return mailRoots{}
	}
}

func CollectMailCompromise() []model.PersistenceItem {
	return collectCompromise(localMailRoots(), shared.SourceFor(model.DimPersistence, Part))
}

func CollectMailLogs(days int) []model.EventLogItem {
	return collectLogs(localMailRoots(), days, time.Now(), shared.SourceFor(model.DimLogAudit, PartLog))
}

type mailCheck struct {
	src     model.SourceScope
	product string
	persist []model.PersistenceItem
	events  []model.EventLogItem
	limited bool
}

func collectCompromise(r mailRoots, src model.SourceScope) []model.PersistenceItem {
	var out []model.PersistenceItem
	for _, product := range []string{"Exchange", "Postfix", "Zimbra", "Coremail"} {
		c := mailCheck{src: src, product: product}
		switch product {
		case "Exchange":
			c.exchangeCompromise(r)
		case "Postfix":
			c.postfixCompromise(r.postfix, r.spool, r.aliases, r.postqueue)
		case "Zimbra":
			c.zimbraCompromise(r.zimbra)
		case "Coremail":
			c.coremailCompromise(r.coremail)
		}
		out = append(out, c.persist...)
	}
	return out
}

func collectLogs(r mailRoots, days int, now time.Time, src model.SourceScope) []model.EventLogItem {
	var out []model.EventLogItem
	for _, product := range []string{"Exchange", "Postfix", "Zimbra", "Coremail"} {
		c := mailCheck{src: src, product: product}
		w := logWindow{now: now}
		if days > 0 {
			w.cutoff = now.AddDate(0, 0, -days)
		}
		switch product {
		case "Exchange":
			c.exchangeLogs(r, w)
		case "Postfix":
			if c.installed(r.postfix) {
				c.postfixLogs(r.postfixLogs, w, nil)
			}
		case "Zimbra":
			c.zimbraLogs(r.zimbra, w)
		case "Coremail":
			c.coremailLogs(r.coremail, w)
		}
		out = append(out, c.events...)
	}
	return out
}

func (c *mailCheck) canReport(n int) bool {
	if n < findingCap {
		return true
	}
	if !c.limited {
		c.src.HitLimit(c.product, n, "达到邮件安全发现数量上限")
		c.limited = true
	}
	return false
}

func (c *mailCheck) finding(path, name, reason string, score int) {
	if !c.canReport(len(c.persist)) {
		return
	}
	c.persist = append(c.persist, model.PersistenceItem{Category: Part, Name: c.product + " " + name,
		Location: path, RiskLevel: shared.LevelFromScore(score), RiskScore: score, RiskReasons: []string{reason}})
}

func (c *mailCheck) event(row logRow, reason, detail string, score int) {
	if !c.canReport(len(c.events)) {
		return
	}
	stamp := ""
	if !row.at.IsZero() {
		stamp = row.at.Format(time.RFC3339)
	}
	c.events = append(c.events, model.EventLogItem{Time: stamp, Category: c.product + " " + reason,
		Channel: row.path, Detail: detail, RiskLevel: shared.LevelFromScore(score), RiskScore: score,
		RiskReasons: []string{reason}})
}

func (c *mailCheck) fileError(path string, err error) {
	if !c.src.RecordFileErr(path, err, "") {
		c.src.Unavailable(path, err.Error())
	}
}

func (c *mailCheck) stat(path string, dir bool) (fs.FileInfo, bool) {
	if runtime.GOOS == "windows" && strings.HasPrefix(strings.ReplaceAll(path, `\`, "/"), "//") {
		c.src.Unavailable(c.product, "不读取网络或设备路径")
		return nil, false
	}
	info, err := os.Stat(path)
	if err != nil {
		c.fileError(path, err)
		return nil, false
	}
	if info.Mode().Perm()&0444 == 0 || (dir && runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0) {
		c.src.NoPermission(path, "来源不可读")
		return nil, false
	}
	if (dir && !info.IsDir()) || (!dir && !info.Mode().IsRegular()) {
		c.src.Unavailable(path, "来源不是预期的文件类型")
		return nil, false
	}
	return info, true
}

func (c *mailCheck) installed(root string) bool {
	if root == "" {
		c.src.NotFound(c.product, "本平台无邮件服务器默认安装路径")
		return false
	}
	if _, ok := c.stat(root, true); ok {
		c.src.Read(root, 0, "发现邮件服务器目录")
		return true
	}
	return false
}

func (c *mailCheck) read(path string, limit int64, tail bool) ([]byte, bool) {
	info, ok := c.stat(path, false)
	if !ok {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		c.fileError(path, err)
		return nil, false
	}
	defer f.Close()
	shifted := tail && info.Size() > limit
	if shifted {
		if _, err = f.Seek(info.Size()-limit-1, io.SeekStart); err != nil {
			c.fileError(path, err)
			return nil, false
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		c.fileError(path, err)
		return nil, false
	}
	if shifted || int64(len(b)) > limit {
		c.src.HitLimit(path, len(b), "达到文件读取字节上限")
		if shifted {
			i := bytes.IndexByte(b, '\n')
			if i == -1 {
				return nil, false
			}
			b = b[i+1:]
		} else {
			return nil, false
		}
	} else {
		c.src.Read(path, len(b), "")
	}
	return bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf}), true
}

// children expands one filename pattern without filepath.Glob's silent I/O failures.
func (c *mailCheck) children(dir, pattern string, wantDirs bool) []string {
	if _, ok := c.stat(dir, true); !ok {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		c.fileError(dir, err)
		return nil
	}
	defer f.Close()
	type matchFile struct {
		name string
		at   time.Time
	}
	var matches []matchFile
	scanned := 0
	finish := func() []string {
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].at.Equal(matches[j].at) {
				return matches[i].name < matches[j].name
			}
			return matches[i].at.After(matches[j].at)
		})
		if len(matches) > pathLimit {
			c.src.HitLimit(filepath.Join(dir, pattern), pathLimit, "达到匹配文件数量上限")
			matches = matches[:pathLimit]
		}
		var paths []string
		for _, m := range matches {
			paths = append(paths, m.name)
		}
		return paths
	}
	for !shared.ScanAborted() {
		entries, err := f.ReadDir(128)
		for _, entry := range entries {
			scanned++
			if scanned > walkLimit {
				c.src.HitLimit(dir, scanned-1, "达到目录读取上限")
				return finish()
			}
			match, _ := filepath.Match(strings.ToLower(pattern), strings.ToLower(entry.Name()))
			if match && entry.IsDir() == wantDirs {
				path := filepath.Join(dir, entry.Name())
				info, err := entry.Info()
				if err != nil {
					c.fileError(path, err)
					continue
				}
				matches = append(matches, matchFile{path, info.ModTime()})
			}
		}
		switch {
		case errors.Is(err, io.EOF):
			if len(matches) == 0 {
				c.src.NotFound(filepath.Join(dir, pattern), "没有匹配来源")
			} else {
				c.src.Read(dir, scanned, "")
			}
			return finish()
		case err != nil:
			c.fileError(dir, err)
			return finish()
		}
	}
	return finish()
}

func (c *mailCheck) walk(root string, visit func(string, fs.DirEntry)) {
	if _, ok := c.stat(root, true); !ok {
		return
	}
	n := 0
	incomplete := false
	dir, err := filepath.EvalSymlinks(root)
	if err != nil {
		c.fileError(root, err)
		return
	}
	if _, ok := c.stat(dir, true); !ok {
		return
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if shared.ScanAborted() {
			incomplete = true
			return fs.SkipAll
		}
		if err != nil {
			incomplete = true
			c.fileError(path, err)
			return nil
		}
		if d.IsDir() {
			if _, ok := c.stat(path, true); !ok {
				incomplete = true
				return fs.SkipDir
			}
		}
		if n == walkLimit {
			incomplete = true
			c.src.HitLimit(root, n, "达到目录遍历上限")
			return fs.SkipAll
		}
		n++
		visit(path, d)
		return nil
	})
	if err != nil {
		c.fileError(root, err)
	} else if !incomplete {
		c.src.Read(root, n, "")
	}
}

func hasAny(s string, values ...string) bool {
	for _, v := range values {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func (c *mailCheck) webshells(root string, jsp bool) {
	c.walk(root, func(path string, entry fs.DirEntry) {
		if !entry.Type().IsRegular() {
			return
		}
		ext := strings.ToLower(filepath.Ext(path))
		if jsp && ext != ".jsp" && ext != ".jspx" || !jsp && ext != ".aspx" && ext != ".ashx" && ext != ".asmx" && ext != ".asp" {
			return
		}
		b, ok := c.read(path, configLimit, false)
		if !ok {
			return
		}
		s := strings.ToLower(string(b))
		input := hasAny(s, "request.getparameter", "request.getinputstream", "request.item", "request[", "request.form", "request.querystring", "request(")
		exec := hasAny(s, "runtime.getruntime", "processbuilder", "process.start", "wscript.shell", "cmd.exe", "powershell", "assembly.load", "defineclass(")
		if exec && input || hasAny(s, "runtime.getruntime().exec", "wscript.shell", "eval(request.", "eval (request.") ||
			strings.Contains(s, "frombase64string") && strings.Contains(s, "assembly.load") ||
			input && hasAny(s, "eval(", "executeglobal", "processbuilder") {
			n := len(c.persist)
			c.finding(path, "疑似 WebShell", "服务端脚本包含可疑的动态代码或命令执行特征（T1505.003）", 80)
			if n < len(c.persist) {
				if info, err := entry.Info(); err == nil {
					c.persist[n].ModUnix = info.ModTime().Unix()
				}
			}
		}
	})
}
