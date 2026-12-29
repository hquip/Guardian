//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// interactiveShells 可交互登录 shell（出现在系统/服务账号上通常可疑）。
var interactiveShells = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "ash": true, "dash": true,
	"ksh": true, "csh": true, "tcsh": true, "fish": true,
}

// sudoPrivGroups 默认即拥有 sudo 提权能力的用户组名（约定俗成）。
var sudoPrivGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}

// CollectAccounts 采集 Linux 本地账号并做安全评分：
// 影子/克隆账号(UID=0)、空口令、用户名隐藏字符、系统账号可登录 shell、
// sudo 提权（组 / sudoers / NOPASSWD）、SSH 免密公钥（后门）、近期创建。
func CollectAccounts() []AccountItem {
	src := SourceFor(DimAccounts, "账号与登录")
	if _, err := os.Stat("/etc/passwd"); err != nil {
		if !src.RecordFileErr("/etc/passwd", err, "") {
			src.NotFound("/etc/passwd", err.Error())
		}
		return []AccountItem{}
	}
	passwd := readLines("/etc/passwd")
	if len(passwd) == 0 {
		if _, err := os.Open("/etc/passwd"); err != nil {
			src.RecordFileErr("/etc/passwd", err, "")
		} else {
			src.Read("/etc/passwd", 0, "文件为空")
		}
		return []AccountItem{}
	}
	src.Read("/etc/passwd", len(passwd), "")

	if f, err := os.Open("/etc/shadow"); err != nil {
		src.RecordFileErr("/etc/shadow", err, "需 root 权限才能校验空口令与锁定状态")
	} else {
		f.Close()
		src.Read("/etc/shadow", 0, "")
	}
	if f, err := os.Open("/etc/sudoers"); err != nil {
		src.RecordFileErr("/etc/sudoers", err, "需 root 权限才能读取 sudoers 提权规则")
	} else {
		f.Close()
		src.Read("/etc/sudoers", 0, "")
	}

	shadow := parseShadow()
	userGroups, gidName := parseGroups()
	userSudo, userNoPw, groupSudo, groupNoPw := parseSudoers()

	type rawAcct struct {
		name, home, shell string
		uid, gid          int
	}
	var raws []rawAcct
	uidCount := map[int]int{}
	for _, line := range passwd {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(strings.TrimSpace(f[2]))
		gid, _ := strconv.Atoi(strings.TrimSpace(f[3]))
		raws = append(raws, rawAcct{name: f[0], uid: uid, gid: gid, home: f[5], shell: f[6]})
		uidCount[uid]++
	}

	out := make([]AccountItem, 0, len(raws))
	for _, ra := range raws {
		a := AccountItem{
			Username: ra.name,
			UID:      ra.uid,
			GID:      ra.gid,
			Shell:    ra.shell,
			HomeDir:  ra.home,
		}

		// 用户组：主组 + 附加组（去重）
		groups := []string{}
		seen := map[string]bool{}
		if pg := gidName[ra.gid]; pg != "" {
			groups = append(groups, pg)
			seen[pg] = true
		}
		for _, g := range userGroups[ra.name] {
			if !seen[g] {
				groups = append(groups, g)
				seen[g] = true
			}
		}
		a.Groups = strings.Join(groups, ",")

		// 口令状态
		if st, ok := shadow[ra.name]; ok {
			a.PasswdStatus = st
		} else if shadow == nil {
			a.PasswdStatus = "未知"
		} else {
			a.PasswdStatus = "无记录"
		}

		// sudo 提权判定（组约定 / sudoers 用户项 / sudoers 组项）
		var sudoNotes []string
		nopw := false
		for _, g := range groups {
			if sudoPrivGroups[g] {
				sudoNotes = append(sudoNotes, g+" 组")
			}
			if groupSudo[g] {
				sudoNotes = append(sudoNotes, "sudoers %"+g)
			}
			if groupNoPw[g] {
				nopw = true
			}
		}
		if userSudo[ra.name] {
			sudoNotes = append(sudoNotes, "sudoers 用户项")
		}
		if userNoPw[ra.name] {
			nopw = true
		}
		if len(sudoNotes) > 0 {
			a.Sudo = strings.Join(dedup(sudoNotes), "、")
			if nopw {
				a.Sudo += "（NOPASSWD 免密）"
			}
		}

		// SSH 免密公钥
		a.SSHKeys, a.SSHKeyInfo = sshKeysFor(ra.home)

		// home 目录变更时间（近似账号创建/活动时间）
		recent := false
		if fi, err := os.Stat(ra.home); err == nil {
			mt := fi.ModTime()
			a.LastChange = mt.Format("2006-01-02 15:04")
			if time.Since(mt) <= 7*24*time.Hour {
				recent = true
			}
		}

		scoreAccount(&a, uidCount, nopw, recent)
		out = append(out, a)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].RiskScore != out[j].RiskScore {
			return out[i].RiskScore > out[j].RiskScore
		}
		return out[i].UID < out[j].UID
	})
	return out
}

func scoreAccount(a *AccountItem, uidCount map[int]int, nopw, recent bool) {
	var r riskAccumulator

	if a.UID == 0 && a.Username != "root" {
		r.add(80, "UID=0 但非 root（影子账号，等价 root 权限）")
	} else if a.UID > 0 && uidCount[a.UID] > 1 {
		r.add(55, "与其它账号共享 UID="+strconv.Itoa(a.UID)+"（克隆账号）")
	}

	if a.PasswdStatus == "空口令" {
		r.add(70, "空口令账号，可无密码直接登录")
	}

	if hasHiddenChar(a.Username) {
		r.add(55, "用户名含空白/隐藏字符（伪装账号）")
	}

	shellBase := filepath.Base(strings.TrimSpace(a.Shell))
	loginable := interactiveShells[shellBase]
	if loginable && a.UID != 0 && a.UID < 1000 {
		r.add(35, "系统账号(uid<1000)却分配了可登录 shell（"+shellBase+"）")
	}

	if a.Sudo != "" {
		if nopw {
			r.add(35, "具备 sudo 免密(NOPASSWD)提权："+a.Sudo)
		} else {
			r.add(10, "具备 sudo 提权权限："+a.Sudo)
		}
	}

	if a.SSHKeys > 0 {
		r.add(15, "存在 "+strconv.Itoa(a.SSHKeys)+" 条 SSH 免密登录公钥（核实是否为后门公钥）")
		if a.UID == 0 || a.Username == "root" {
			r.add(15, "root 账号配置了 SSH 免密公钥，风险更高")
		}
	}

	if recent && a.UID >= 1000 {
		r.add(20, "home 目录近 7 天创建/变更（"+a.LastChange+"），疑似新建账号")
	}

	a.RiskLevel, a.RiskScore, a.RiskReasons = r.result()
}

// parseShadow 解析 /etc/shadow，返回 用户名 -> 口令状态。
// 无权限读取时返回 nil（调用方按"未知"处理）。
func parseShadow() map[string]string {
	lines := readLines("/etc/shadow")
	if lines == nil {
		return nil
	}
	m := map[string]string{}
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.SplitN(line, ":", 3)
		if len(f) < 2 {
			continue
		}
		hash := f[1]
		switch {
		case hash == "":
			m[f[0]] = "空口令"
		case strings.HasPrefix(hash, "!") || strings.HasPrefix(hash, "*"):
			m[f[0]] = "已锁定"
		default:
			m[f[0]] = "已设密码"
		}
	}
	return m
}

// parseGroups 解析 /etc/group，返回 用户名 -> 附加组列表，以及 gid -> 组名。
func parseGroups() (userGroups map[string][]string, gidName map[int]string) {
	userGroups = map[string][]string{}
	gidName = map[int]string{}
	for _, line := range readLines("/etc/group") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		name := f[0]
		if gid, err := strconv.Atoi(strings.TrimSpace(f[2])); err == nil {
			gidName[gid] = name
		}
		for _, member := range strings.Split(f[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				userGroups[member] = append(userGroups[member], name)
			}
		}
	}
	return userGroups, gidName
}

// parseSudoers 解析 /etc/sudoers 及 /etc/sudoers.d/*，返回用户/组的提权与免密标记。
func parseSudoers() (userSudo, userNoPw, groupSudo, groupNoPw map[string]bool) {
	userSudo = map[string]bool{}
	userNoPw = map[string]bool{}
	groupSudo = map[string]bool{}
	groupNoPw = map[string]bool{}

	files := []string{"/etc/sudoers"}
	files = append(files, globFiles("/etc/sudoers.d")...)
	for _, path := range files {
		for _, line := range readLines(path) {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "Defaults") || strings.HasPrefix(t, "Cmnd_Alias") ||
				strings.HasPrefix(t, "Host_Alias") || strings.HasPrefix(t, "User_Alias") ||
				strings.HasPrefix(t, "Runas_Alias") || strings.HasPrefix(t, "@include") {
				continue
			}
			if !strings.Contains(t, "ALL=") && !strings.Contains(t, "=(") {
				continue
			}
			fields := strings.Fields(t)
			if len(fields) == 0 {
				continue
			}
			who := fields[0]
			noPw := strings.Contains(strings.ToUpper(t), "NOPASSWD")
			if strings.HasPrefix(who, "%") {
				g := strings.TrimPrefix(who, "%")
				groupSudo[g] = true
				if noPw {
					groupNoPw[g] = true
				}
			} else {
				userSudo[who] = true
				if noPw {
					userNoPw[who] = true
				}
			}
		}
	}
	return userSudo, userNoPw, groupSudo, groupNoPw
}

// sshKeysFor 读取某账号 home 下的 authorized_keys(2)，返回公钥条数与摘要。
func sshKeysFor(home string) (int, string) {
	home = strings.TrimSpace(home)
	if home == "" {
		return 0, ""
	}
	var count int
	var notes []string
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		for _, line := range readLines(filepath.Join(home, ".ssh", name)) {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			count++
			notes = append(notes, summarizeKey(t))
		}
	}
	if count == 0 {
		return 0, ""
	}
	if len(notes) > 4 {
		notes = append(notes[:4], "…")
	}
	return count, strings.Join(notes, "；")
}

// summarizeKey 把一行公钥压成"类型(注释)"摘要，避免把整段 base64 塞进结果。
func summarizeKey(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return "key"
	}
	keyType := f[0]
	// 跳过形如 from="..." / command="..." 的选项前缀
	if !strings.HasPrefix(keyType, "ssh-") && !strings.HasPrefix(keyType, "ecdsa") && !strings.HasPrefix(keyType, "sk-") {
		for _, t := range f {
			if strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa") {
				keyType = t
				break
			}
		}
	}
	comment := ""
	if len(f) >= 3 {
		comment = f[len(f)-1]
	}
	if comment != "" && comment != keyType {
		return keyType + "(" + comment + ")"
	}
	return keyType
}

func hasHiddenChar(s string) bool {
	for _, r := range s {
		if r == ' ' || r == '\t' || r < 0x20 {
			return true
		}
	}
	return false
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
