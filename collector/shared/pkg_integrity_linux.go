//go:build linux

package shared

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"guardian/model"
)

const pkgManifestLimit = 16 << 20

type pkgResult struct {
	status PkgFileStatus
	state  model.SourceState
	detail string
}

type pkgRun func(string, ...string) (string, model.SourceState, string)

func NewPackageVerifier() PkgFileVerifier {
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil || !os.IsNotExist(err) {
		if _, err := exec.LookPath("dpkg-query"); err == nil {
			return packageVerifier("dpkg", "/var/lib/dpkg/info", RunPackageCommand)
		}
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return packageVerifier("rpm", "", RunPackageCommand)
	}
	return func(path string, src model.SourceScope) PkgFileStatus {
		src.MissingDep("软件包完整性: "+path, "未发现可用的 dpkg 或 RPM 软件包数据库及工具")
		return PkgUnknown
	}
}

func RunPackageCommand(name string, args ...string) (string, model.SourceState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	var body = SnapshotBuffer{Limit: 8 << 20}
	cmd.Stdout, cmd.Stderr = &body, &body
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	switch {
	case ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay):
		return "", model.SourceHitLimit, "命令执行超时"
	case body.HitLimit:
		return "", model.SourceHitLimit, "软件包命令输出超过读取上限"
	case errors.Is(err, exec.ErrNotFound):
		return "", model.SourceMissingDep, "缺少命令 " + name
	case err != nil:
		return body.String(), model.SourceNoPermission, "软件包命令未能成功读取来源：" + err.Error()
	default:
		return body.String(), model.SourceRead, ""
	}
}

func packageVerifier(manager, infoDir string, run pkgRun) PkgFileVerifier {
	cache := make(map[string]pkgResult)
	manifests := make(map[string]dpkgManifest)
	return func(path string, src model.SourceScope) PkgFileStatus {
		source := "软件包完整性: " + path
		if !filepath.IsAbs(path) {
			src.NoPermission(source, "不是本机绝对路径")
			return PkgUnknown
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			RecordIntegrityError(src, source, err)
			return PkgUnknown
		}
		info, err := os.Stat(real)
		if err != nil {
			RecordIntegrityError(src, source, err)
			return PkgUnknown
		}
		if !info.Mode().IsRegular() {
			src.NoPermission(source, "不是常规文件")
			return PkgUnknown
		}
		result, ok := cache[real]
		if !ok {
			if manager == "dpkg" {
				result = verifyDpkg(real, infoDir, run, manifests)
			} else {
				result = verifyRPM(real, run)
			}
			cache[real] = result
		}
		src.Record(source, result.state, 0, result.detail)
		return result.status
	}
}

func pkgKnown(status PkgFileStatus, owner string) pkgResult {
	detail := status.Detail()
	if owner != "" {
		detail += "：" + owner
	}
	return pkgResult{status, model.SourceRead, detail}
}

func pkgUnavailable(state model.SourceState, detail string) pkgResult {
	if state == model.SourceRead {
		state = model.SourceNoPermission
	}
	return pkgResult{PkgUnknown, state, detail}
}

func packagePaths(path string, aliases bool) []string {
	paths := []string{path}
	if aliases {
		for _, prefix := range []string{"/lib/", "/lib32/", "/lib64/", "/libx32/", "/bin/", "/sbin/"} {
			if strings.HasPrefix(path, "/usr"+prefix) {
				alt := strings.TrimPrefix(path, "/usr")
				if resolved, err := filepath.EvalSymlinks(alt); err == nil && resolved == path {
					paths = append(paths, alt)
				}
				break
			}
		}
	}
	return paths
}

type dpkgManifest struct {
	digests map[string]string
	state   model.SourceState
	detail  string
}

func verifyDpkg(path, infoDir string, run pkgRun, manifests map[string]dpkgManifest) pkgResult {
	paths := packagePaths(path, true)
	for _, candidate := range paths {
		body, state, detail := run("dpkg-query", "-S", "--", candidate)
		if state != model.SourceRead {
			if state == model.SourceNoPermission && strings.TrimSpace(body) == "dpkg-query: no path found matching pattern "+candidate {
				continue
			}
			return pkgUnavailable(state, detail)
		}
		for line := range strings.SplitSeq(body, "\n") {
			owner, ownedPath, ok := strings.Cut(line, ": ")
			if !ok || ownedPath != candidate || !filepath.IsLocal(owner) || filepath.Base(owner) != owner ||
				strings.ContainsAny(owner, " ,\t") || strings.HasPrefix(owner, "-") {
				continue
			}
			manifest, cached := manifests[owner]
			if !cached {
				manifest = loadDpkgManifest(infoDir, owner, run)
				manifests[owner] = manifest
			}
			if manifest.state != model.SourceRead {
				return pkgUnavailable(manifest.state, manifest.detail)
			}
			for _, name := range paths {
				if digest := manifest.digests[strings.TrimPrefix(name, "/")]; digest != "" {
					actual, state, detail := hashDpkgFile(path)
					if state != model.SourceRead {
						return pkgUnavailable(state, detail)
					}
					if actual != digest {
						return pkgKnown(PkgModified, owner)
					}
					return pkgKnown(PkgVerified, owner)
				}
			}
			return pkgUnavailable(model.SourceNotFound, "软件包 "+owner+" 未提供该文件的校验和")
		}
		return pkgUnavailable(model.SourceNoPermission, "dpkg 未返回明确的软件包归属")
	}
	return pkgKnown(PkgUnowned, "")
}

func loadDpkgManifest(infoDir, owner string, run pkgRun) dpkgManifest {
	path := filepath.Join(infoDir, owner+".md5sums")
	body, state, detail := ReadLinuxSnapshot(path, pkgManifestLimit)
	if state == model.SourceNotFound {
		if name, _, multiarch := strings.Cut(owner, ":"); multiarch {
			path = filepath.Join(infoDir, name+".md5sums")
			body, state, detail = ReadLinuxSnapshot(path, pkgManifestLimit)
		}
	}
	if state == model.SourceNotFound {
		// -V 无输出也可能仅表示软件包没有摘要；仅使用明确列出的配置文件摘要。
		body, state, detail = run("dpkg-query", "-W", "-f", "${Conffiles}", "--", owner)
		if state == model.SourceRead {
			digests := make(map[string]string)
			for line := range strings.SplitSeq(body, "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && validDpkgDigest(fields[1]) {
					digests[strings.TrimPrefix(fields[0], "/")] = strings.ToLower(fields[1])
				}
			}
			return dpkgManifest{digests, state, ""}
		}
	}
	if state != model.SourceRead {
		return dpkgManifest{nil, state, path + ": " + detail}
	}
	digests := make(map[string]string)
	for line := range strings.SplitSeq(body, "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if ok && validDpkgDigest(digest) && name != "" {
			digests[name] = strings.ToLower(digest)
		}
	}
	return dpkgManifest{digests, model.SourceRead, ""}
}

func validDpkgDigest(s string) bool {
	decoded, err := hex.DecodeString(s)
	return err == nil && len(decoded) == md5.Size
}

func hashDpkgFile(path string) (string, model.SourceState, string) {
	const fileLimit = 256 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		var st os.FileInfo
		st, err = f.Stat()
		if err == nil {
			if !st.Mode().IsRegular() {
				return "", model.SourceNoPermission, "不是常规文件"
			}
			if st.Size() > fileLimit {
				return "", model.SourceHitLimit, "文件超过完整校验的字节上限"
			}
			h := md5.New()
			var n int64
			n, err = io.Copy(h, io.LimitReader(f, fileLimit+1))
			if n > fileLimit {
				return "", model.SourceHitLimit, "文件超过完整校验的字节上限"
			}
			if err == nil {
				return hex.EncodeToString(h.Sum(nil)), model.SourceRead, ""
			}
		}
	}
	state, ok := model.ClassifyFileErr(err)
	if !ok {
		state = model.SourceNoPermission
	}
	return "", state, err.Error()
}

func rpmDigestEnabled(digest, flags string) bool {
	f, err := strconv.ParseUint(flags, 10, 32)
	decoded, hexErr := hex.DecodeString(digest)
	return err == nil && f&1 != 0 && hexErr == nil && len(decoded) >= md5.Size
}

func RPMUnowned(path, output string) bool {
	return strings.TrimSpace(output) == "file "+path+" is not owned by any package"
}

func RPMParentCanonicalPath(path string) string {
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}

func RPMPathMatches(path, recorded string) bool {
	return path == recorded || filepath.IsAbs(recorded) && RPMParentCanonicalPath(recorded) == path
}

func verifyRPM(path string, run pkgRun) pkgResult {
	body, state, detail := run("rpm", "-qf", "--qf", "%{NAME}\\n", "--", path)
	if state != model.SourceRead {
		if state == model.SourceNoPermission && RPMUnowned(path, body) {
			return pkgKnown(PkgUnowned, "")
		}
		return pkgUnavailable(state, detail)
	}
	owner := strings.TrimSpace(body)
	if len(strings.Fields(owner)) != 1 {
		return pkgUnavailable(model.SourceNoPermission, "RPM 未返回明确的软件包归属")
	}
	body, state, detail = run("rpm", "-qf", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEVERIFYFLAGS}\n]", "--", path)
	if state != model.SourceRead {
		return pkgUnavailable(state, detail)
	}
	digestPresent := false
	for line := range strings.SplitSeq(body, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 3 && RPMPathMatches(path, fields[0]) && rpmDigestEnabled(fields[1], fields[2]) {
			digestPresent = true
			break
		}
	}
	if !digestPresent {
		return pkgUnavailable(model.SourceNotFound, "RPM 软件包未提供该文件可校验的摘要")
	}
	body, state, detail = run("rpm", "-Vf", "--noscripts", "--nodeps", "--", path)
	if state == model.SourceRead && strings.TrimSpace(body) == "" {
		return pkgKnown(PkgVerified, owner)
	}
	if state != model.SourceRead && state != model.SourceNoPermission {
		return pkgUnavailable(state, detail)
	}
	matched := false
	for line := range strings.SplitSeq(strings.TrimRight(body, "\n"), "\n") {
		flags, recorded, ok := RPMVerificationLine(line)
		if !ok {
			return pkgUnavailable(model.SourceNoPermission, "RPM 校验未完整执行")
		}
		if !RPMPathMatches(path, recorded) {
			continue
		}
		matched = true
		switch {
		case flags == "missing" || strings.ContainsAny(flags, "5S"):
			return pkgKnown(PkgModified, owner)
		case strings.Contains(flags, "?"):
			return pkgUnavailable(model.SourceNoPermission, "RPM 无法读取该文件的校验属性")
		}
	}
	if matched || strings.TrimSpace(body) != "" {
		return pkgKnown(PkgVerified, owner)
	}
	return pkgUnavailable(state, detail)
}

func RPMVerificationLine(line string) (flags, path string, ok bool) {
	flags, rest, ok := strings.Cut(strings.TrimSpace(line), " ")
	if !ok || (flags != "missing" && (len(flags) != 9 || strings.Trim(flags, ".SM5DLUGTP?") != "")) {
		return "", "", false
	}
	i := strings.Index(" "+rest, " /")
	if i < 0 {
		return "", "", false
	}
	return flags, rest[i:], true
}

// LoadPkgOwnedEtc 返回系统软件包数据库（dpkg / RPM）中登记归属的 /etc/ 路径集合。
// 仅在能够读取软件包清单时返回对应集合；未安装 dpkg/RPM 或读取失败时返回 nil，
// 调用方不得把未知归属的 /etc 文件视作包管理文件而豁免时间戳回写检查。
func LoadPkgOwnedEtc() map[string]bool {
	if owned := loadDpkgOwnedEtc("/var/lib/dpkg/info"); len(owned) > 0 {
		return owned
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		if owned := loadRPMOwnedEtc(); len(owned) > 0 {
			return owned
		}
	}
	return nil
}

func loadRPMOwnedEtc() map[string]bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "rpm", "-qal")
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	if err := cmd.Start(); err != nil {
		return nil
	}
	owned := make(map[string]bool)
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(p, "/etc/") {
			owned[filepath.Clean(p)] = true
		}
	}
	if err := cmd.Wait(); err != nil || sc.Err() != nil || len(owned) == 0 {
		return nil
	}
	return owned
}

func loadDpkgOwnedEtc(infoDir string) map[string]bool {
	entries, err := os.ReadDir(infoDir)
	if err != nil {
		return nil
	}
	owned := make(map[string]bool)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		body, _, err := ReadLinuxSnapshotFile(filepath.Join(infoDir, e.Name()), pkgManifestLimit)
		if err != nil {
			continue
		}
		addOwnedEtcLines(owned, body)
	}
	if len(owned) == 0 {
		return nil
	}
	return owned
}

func parseOwnedEtcLines(body string) map[string]bool {
	owned := make(map[string]bool)
	addOwnedEtcLines(owned, body)
	if len(owned) == 0 {
		return nil
	}
	return owned
}

func addOwnedEtcLines(owned map[string]bool, body string) {
	for line := range strings.SplitSeq(body, "\n") {
		p := strings.TrimSpace(line)
		if strings.HasPrefix(p, "/etc/") {
			owned[filepath.Clean(p)] = true
		}
	}
}
