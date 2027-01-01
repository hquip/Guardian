package offline

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"guardian/collector/forensics"
	"guardian/collector/host"
	"guardian/collector/persistence"
	"guardian/collector/shared"
	"guardian/model"
)

type linuxArtifacts struct {
	volume                      *extVolume
	readFile                    func(string) ([]byte, int64, error)
	listChildren                func(string, bool) ([]string, error)
	source, part                string
	sources                     []model.SourceStatus
	read, failures, unsupported int
}

func (a *linuxArtifacts) status(dimension, file string, n int, state model.SourceState, err error) {
	s := model.SourceStatus{Dimension: dimension, Part: a.part, Source: a.source + ":" + file, Status: state, Count: n}
	if err != nil {
		s.Detail = err.Error()
	}
	a.sources = append(a.sources, s)
	switch state {
	case model.SourceRead:
		a.read++
	case model.SourcePartial:
		a.read++
		a.failures++
	case model.SourceError:
		a.failures++
	case model.SourceFormatUnsupported:
		a.unsupported++
	}
}

func diskSourceState(err error, count int) model.SourceState {
	switch {
	case err == nil:
		return model.SourceRead
	case count > 0:
		return model.SourcePartial
	case errors.Is(err, errDiskUnsupported):
		return model.SourceFormatUnsupported
	default:
		return model.SourceError
	}
}

const maxLinuxArtifactSize = 16 << 20

func (a *linuxArtifacts) extFile(filename string) ([]byte, int64, error) {
	in, err := a.volume.lookup(filename)
	if err == nil && in.mode&extFormatMask != extRegular {
		err = errors.New("not a regular file")
	}
	var content []byte
	if err == nil {
		content, err = a.volume.contents(in, maxLinuxArtifactSize)
	}
	return content, in.mtime, err
}

func (a *linuxArtifacts) lines(dimension, filename string) ([]string, int64, error) {
	read := a.readFile
	if read == nil {
		read = a.extFile
	}
	content, mtime, err := read(filename)
	if err != nil {
		last := bytes.LastIndexByte(content, '\n')
		content = content[:last+1]
	}
	var lines []string
	if len(content) != 0 {
		lines = strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	}
	state := diskSourceState(err, len(lines))
	if errors.Is(err, fs.ErrNotExist) {
		state, err = model.SourceNotFound, nil
	}
	a.status(dimension, filename, len(lines), state, err)
	if state == model.SourceNotFound {
		err = fs.ErrNotExist
	}
	return lines, mtime, err
}

func (a *linuxArtifacts) extChildren(dimension, dir string, dirsOnly bool) ([]string, error) {
	in, err := a.volume.lookup(dir)
	var names []string
	if err == nil {
		const maxChildren = 8192
		var entryErr error
		err = a.volume.walkDir(in, func(name string, inode uint64) bool {
			child, err := a.volume.inode(inode)
			if err != nil {
				a.status(dimension, path.Join(dir, name), 0, diskSourceState(err, 0), err)
				return false
			}
			want := uint16(extRegular)
			if dirsOnly {
				want = extDirectory
			}
			switch child.mode & extFormatMask {
			case want:
			case extSymlink:
				resolved, err := a.volume.lookup(path.Join(dir, name))
				if err != nil {
					a.status(dimension, path.Join(dir, name), 0, diskSourceState(err, 0), err)
					return false
				}
				if resolved.mode&extFormatMask != want {
					return false
				}
			default:
				return false
			}
			if len(names) >= maxChildren {
				entryErr = fmt.Errorf("ext directory exceeds %d matching entries", maxChildren)
				return true
			}
			names = append(names, name)
			return false
		})
		err = errors.Join(err, entryErr)
	}
	return names, err
}

func (a *linuxArtifacts) children(dimension, dir string, dirsOnly bool) []string {
	var names []string
	var err error
	if a.listChildren != nil {
		names, err = a.listChildren(dir, dirsOnly)
	} else {
		names, err = a.extChildren(dimension, dir, dirsOnly)
	}
	state := diskSourceState(err, len(names))
	if errors.Is(err, fs.ErrNotExist) {
		state, err = model.SourceNotFound, nil
	}
	a.status(dimension, dir, len(names), state, err)
	sort.Strings(names)
	return names
}

func (a *linuxArtifacts) analyze(cutoff time.Time, out *DiskAnalysisResult) {
	passwd, _, _ := a.lines(model.DimAccounts, "/etc/passwd")
	shadow, _, _ := a.lines(model.DimAccounts, "/etc/shadow")
	accounts := diskAccounts(passwd, shadow)

	const dim = model.DimPersistence
	for _, filename := range append([]string{"/etc/ld.so.preload", "/etc/crontab", "/etc/rc.local"}, a.cronFiles()...) {
		lines, mtime, _ := a.lines(dim, filename)
		for _, raw := range lines {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			category := "cron"
			switch filename {
			case "/etc/ld.so.preload":
				category = "ld.so.preload"
				line, _, _ = strings.Cut(line, "#")
				line = strings.TrimSpace(line)
			case "/etc/rc.local":
				category = "rc.local"
				if line == "exit 0" {
					continue
				}
			}
			it := shared.NewPersistItem(category, path.Base(filename), line, a.source+":"+filename, "system")
			if category == "ld.so.preload" {
				it = shared.BumpPersistence(it, 70, "ld.so.preload 全局劫持，强 rootkit 指征")
			}
			it.Command = shared.RedactCloudMetadataCommand(it.Command)
			it.ModUnix = mtime
			out.Persistence = append(out.Persistence, it)
		}
	}
	const sshd = "/etc/ssh/sshd_config"
	const dropIns = sshd + ".d"
	sshFiles := []string{sshd}
	for _, name := range a.children(dim, dropIns, false) {
		if strings.HasSuffix(name, ".conf") {
			sshFiles = append(sshFiles, path.Join(dropIns, name))
		}
	}
	for _, filename := range sshFiles {
		lines, mtime, err := a.lines(dim, filename)
		location := a.source + ":" + filename
		out.Persistence = append(out.Persistence, persistence.AnalyzeSSHConfig(location, lines)...)
		if err == nil || len(lines) > 0 {
			var r shared.RiskAccumulator
			it := shared.ScoredPersistence("SSH配置文件", path.Base(filename), "", location, r)
			it.ModUnix = mtime
			out.Persistence = append(out.Persistence, it)
		}
	}

	homes := []string{"/root"}
	for _, name := range a.children(dim, "/home", true) {
		homes = append(homes, path.Join("/home", name))
	}
	for _, home := range homes {
		user := path.Base(home)
		keyFile := path.Join(home, ".ssh/authorized_keys")
		if lines, mt, _ := a.lines(dim, keyFile); len(lines) > 0 {
			count := 0
			var r shared.RiskAccumulator
			for _, raw := range lines {
				line := strings.TrimSpace(raw)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				count++
				fields := strings.Fields(line)
				for i, field := range fields {
					if strings.HasPrefix(field, "ssh-") || strings.HasPrefix(field, "ecdsa-") || strings.HasPrefix(field, "sk-") {
						options := strings.ToLower(strings.Join(fields[:i], " "))
						if strings.Contains(options, "command=") {
							r.Add(30, "authorized_keys 含 command= 强制命令")
						}
						if strings.Contains(options, "environment=") {
							r.Add(40, "authorized_keys 含 environment= 环境注入")
						}
						break
					}
				}
			}
			if count > 0 {
				r.Add(15, "存在 SSH 授权密钥，核实来源")
				if user == "root" {
					r.Add(15, "root 账号配置了授权密钥")
				}
				item := shared.ScoredPersistence("SSH授权审计", user, fmt.Sprintf("%d 条密钥记录", count), a.source+":"+keyFile, r)
				item.User, item.ModUnix = user, mt
				out.Persistence = append(out.Persistence, item)
				for i := range accounts {
					if accounts[i].HomeDir == home {
						accounts[i].SSHKeys = count
					}
				}
			}
		}
		for _, shell := range []string{"bash", "zsh"} {
			filename := path.Join(home, "."+shell+"_history")
			lines, _, _ := a.lines(model.DimCmdHistory, filename)
			out.CmdHistory = append(out.CmdHistory, forensics.AnalyzeHistoryLines(lines, a.source+":"+filename, user, shell, cutoff)...)
		}
	}
	uidCount := make(map[int]int)
	for i := range accounts {
		uidCount[accounts[i].UID]++
	}
	for i := range accounts {
		account := &accounts[i]
		host.ScoreAccount(account, uidCount, false)
		if suspiciousAccountShell(account.Shell) {
			account.RiskScore += 65
			account.RiskReasons = append(account.RiskReasons, "登录 shell 指向临时目录或非标准位置")
			account.RiskLevel = shared.LevelFromScore(account.RiskScore)
		}
	}
	out.Accounts = append(out.Accounts, accounts...)

	files := []string{"/var/log/auth.log.1", "/var/log/secure.1", "/var/log/auth.log", "/var/log/secure"}
	out.EventLogs = append(out.EventLogs, forensics.AnalyzeTextAuthLogs(files, cutoff, func(filename string) ([]string, error) {
		lines, _, err := a.lines(model.DimLogAudit, filename)
		return lines, err
	})...)
}

func (a *linuxArtifacts) cronFiles() []string {
	names := a.children(model.DimPersistence, "/etc/cron.d", false)
	for i := range names {
		names[i] = path.Join("/etc/cron.d", names[i])
	}
	return names
}

func diskAccounts(passwd, shadow []string) []model.AccountItem {
	hashState := func(hash string) string {
		switch {
		case hash == "":
			return "空口令"
		case hash[0] == '!' || hash[0] == '*':
			return "已锁定"
		case hash == "x":
			return "未知"
		default:
			return "已设密码"
		}
	}
	states := make(map[string]string)
	for _, row := range shadow {
		fields := strings.SplitN(row, ":", 3)
		if len(fields) >= 2 && fields[0] != "" {
			states[fields[0]] = hashState(fields[1])
		}
	}
	var out []model.AccountItem
	for _, row := range passwd {
		f := strings.Split(strings.TrimSuffix(row, "\r"), ":")
		if len(f) != 7 || f[0] == "" {
			continue
		}
		uid, uidErr := strconv.ParseUint(f[2], 10, 31)
		gid, gidErr := strconv.ParseUint(f[3], 10, 31)
		if uidErr != nil || gidErr != nil {
			continue
		}
		state := hashState(f[1])
		if s, ok := states[f[0]]; ok && f[1] == "x" {
			state = s
		}
		out = append(out, model.AccountItem{Username: f[0], UID: int(uid), GID: int(gid), HomeDir: f[5], Shell: f[6], PasswdStatus: state})
	}
	return out
}

func suspiciousAccountShell(shell string) bool {
	if shell == "" {
		return false
	}
	clean := path.Clean(shell)
	if !strings.HasPrefix(clean, "/") {
		return true
	}
	for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/run/current-system/sw/bin/"} {
		if strings.HasPrefix(clean, prefix) {
			return false
		}
	}
	return !strings.HasPrefix(clean, "/nix/store/")
}
