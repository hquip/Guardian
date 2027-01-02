//go:build darwin

package host

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"guardian/collector/shared"
	"guardian/model"
)

func runDarwinCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// CollectAccounts 采集 macOS 本地账号（Open Directory / dscl）及 SSH 免密公钥并做安全评分。
func CollectAccounts() []model.AccountItem {
	src := shared.SourceFor(model.DimAccounts, "账号与登录")
	uidOut, err := runDarwinCmd(10*time.Second, "dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		src.Unavailable("dscl . -list /Users UniqueID", "无法枚举 macOS 本地账号: "+err.Error())
		return []model.AccountItem{}
	}
	uidMap := parseDSCLUserAttrMap(uidOut)
	src.Read("dscl . -list /Users UniqueID", len(uidMap), "")

	gidOut, err := runDarwinCmd(10*time.Second, "dscl", ".", "-list", "/Users", "PrimaryGroupID")
	var gidMap map[string]string
	if err == nil {
		gidMap = parseDSCLUserAttrMap(gidOut)
	}
	homeOut, err := runDarwinCmd(10*time.Second, "dscl", ".", "-list", "/Users", "NFSHomeDirectory")
	var homeMap map[string]string
	if err == nil {
		homeMap = parseDSCLUserAttrMap(homeOut)
	}
	shellOut, err := runDarwinCmd(10*time.Second, "dscl", ".", "-list", "/Users", "UserShell")
	var shellMap map[string]string
	if err == nil {
		shellMap = parseDSCLUserAttrMap(shellOut)
	}
	adminOut, err := runDarwinCmd(10*time.Second, "dscl", ".", "-read", "/Groups/admin", "GroupMembership")
	var admins map[string]bool
	if err != nil {
		src.Unavailable("dscl . -read /Groups/admin GroupMembership", "无法读取 admin 组成员: "+err.Error())
	} else {
		admins = parseDSCLGroupMembers(adminOut)
		src.Read("dscl . -read /Groups/admin GroupMembership", len(admins), "")
	}

	cutoff := time.Now().AddDate(0, 0, -7)
	raws := make([]darwinRawAccount, 0, len(uidMap))
	for name, uidStr := range uidMap {
		home := homeMap[name]
		ra := darwinRawAccount{
			Username: name,
			UID:      parseDarwinInt(uidStr),
			GID:      parseDarwinInt(gidMap[name]),
			HomeDir:  home,
			Shell:    shellMap[name],
			IsAdmin:  admins[name],
		}
		if home != "" && home != "/var/empty" {
			if fi, err := os.Stat(home); err == nil {
				ra.LastChange = fi.ModTime().Format("2006-01-02 15:04")
				ra.RecentHome = fi.ModTime().After(cutoff)
			}
			ak := filepath.Join(home, ".ssh", "authorized_keys")
			if data, err := os.ReadFile(ak); err == nil {
				ra.SSHKeys, ra.SSHKeyInfo = summarizeSSHKeys(string(data))
				src.Read(ak, ra.SSHKeys, "")
			} else if !os.IsNotExist(err) {
				src.RecordFileErr(ak, err, "无权限读取用户 SSH authorized_keys")
			}
		}
		raws = append(raws, ra)
	}
	return scoreDarwinAccounts(raws)
}

func summarizeSSHKeys(content string) (int, string) {
	var summaries []string
	count := 0
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		count++
		if len(summaries) < 3 {
			f := strings.Fields(line)
			if len(f) >= 3 {
				summaries = append(summaries, f[0]+" "+f[len(f)-1])
			} else if len(f) >= 1 {
				summaries = append(summaries, f[0])
			}
		}
	}
	return count, strings.Join(summaries, "; ")
}
