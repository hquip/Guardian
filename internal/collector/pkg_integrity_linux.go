//go:build linux

package collector

import (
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
)

const pkgManifestLimit = 16 << 20

type pkgResult struct {
	status pkgFileStatus
	state  SourceState
	detail string
}

type pkgRun func(string, ...string) (string, SourceState, string)

func newPackageVerifier() pkgFileVerifier {
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil || !os.IsNotExist(err) {
		if _, err := exec.LookPath("dpkg-query"); err == nil {
			return packageVerifier("dpkg", "/var/lib/dpkg/info", runPackageCommand)
		}
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		return packageVerifier("rpm", "", runPackageCommand)
	}
	return func(path string, src SourceScope) pkgFileStatus {
		src.MissingDep("软件包完整性: "+path, "未发现可用的 dpkg 或 RPM 软件包数据库及工具")
		return pkgUnknown
	}
}

func runPackageCommand(name string, args ...string) (string, SourceState, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	var body = snapshotBuffer{limit: 8 << 20}
	cmd.Stdout, cmd.Stderr = &body, &body
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	switch {
	case ctx.Err() != nil || errors.Is(err, exec.ErrWaitDelay):
		return "", SourceHitLimit, "命令执行超时"
	case body.hitLimit:
		return "", SourceHitLimit, "软件包命令输出超过读取上限"
	case errors.Is(err, exec.ErrNotFound):
		return "", SourceMissingDep, "缺少命令 " + name
	case err != nil:
		return body.String(), SourceNoPermission, "软件包命令未能成功读取来源：" + err.Error()
	default:
		return body.String(), SourceRead, ""
	}
}

func packageVerifier(manager, infoDir string, run pkgRun) pkgFileVerifier {
	cache := make(map[string]pkgResult)
	manifests := make(map[string]dpkgManifest)
	return func(path string, src SourceScope) pkgFileStatus {
		source := "软件包完整性: " + path
		if !filepath.IsAbs(path) {
			src.NoPermission(source, "不是本机绝对路径")
			return pkgUnknown
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			recordIntegrityError(src, source, err)
			return pkgUnknown
		}
		info, err := os.Stat(real)
		if err != nil {
			recordIntegrityError(src, source, err)
			return pkgUnknown
		}
		if !info.Mode().IsRegular() {
			src.NoPermission(source, "不是常规文件")
			return pkgUnknown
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

func pkgKnown(status pkgFileStatus, owner string) pkgResult {
	detail := status.detail()
	if owner != "" {
		detail += "：" + owner
	}
	return pkgResult{status, SourceRead, detail}
}

func pkgUnavailable(state SourceState, detail string) pkgResult {
	if state == SourceRead {
		state = SourceNoPermission
	}
	return pkgResult{pkgUnknown, state, detail}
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
	state   SourceState
	detail  string
}

func verifyDpkg(path, infoDir string, run pkgRun, manifests map[string]dpkgManifest) pkgResult {
	paths := packagePaths(path, true)
	for _, candidate := range paths {
		body, state, detail := run("dpkg-query", "-S", "--", candidate)
		if state != SourceRead {
			if state == SourceNoPermission && strings.TrimSpace(body) == "dpkg-query: no path found matching pattern "+candidate {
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
			if manifest.state != SourceRead {
				return pkgUnavailable(manifest.state, manifest.detail)
			}
			for _, name := range paths {
				if digest := manifest.digests[strings.TrimPrefix(name, "/")]; digest != "" {
					actual, state, detail := hashDpkgFile(path)
					if state != SourceRead {
						return pkgUnavailable(state, detail)
					}
					if actual != digest {
						return pkgKnown(pkgModified, owner)
					}
					return pkgKnown(pkgVerified, owner)
				}
			}
			return pkgUnavailable(SourceNotFound, "软件包 "+owner+" 未提供该文件的校验和")
		}
		return pkgUnavailable(SourceNoPermission, "dpkg 未返回明确的软件包归属")
	}
	return pkgKnown(pkgUnowned, "")
}

func loadDpkgManifest(infoDir, owner string, run pkgRun) dpkgManifest {
	path := filepath.Join(infoDir, owner+".md5sums")
	body, state, detail := readLinuxSnapshot(path, pkgManifestLimit)
	if state == SourceNotFound {
		if name, _, multiarch := strings.Cut(owner, ":"); multiarch {
			path = filepath.Join(infoDir, name+".md5sums")
			body, state, detail = readLinuxSnapshot(path, pkgManifestLimit)
		}
	}
	if state == SourceNotFound {
		// -V 无输出也可能仅表示软件包没有摘要；仅使用明确列出的配置文件摘要。
		body, state, detail = run("dpkg-query", "-W", "-f", "${Conffiles}", "--", owner)
		if state == SourceRead {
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
	if state != SourceRead {
		return dpkgManifest{nil, state, path + ": " + detail}
	}
	digests := make(map[string]string)
	for line := range strings.SplitSeq(body, "\n") {
		digest, name, ok := strings.Cut(line, "  ")
		if ok && validDpkgDigest(digest) && name != "" {
			digests[name] = strings.ToLower(digest)
		}
	}
	return dpkgManifest{digests, SourceRead, ""}
}

func validDpkgDigest(s string) bool {
	decoded, err := hex.DecodeString(s)
	return err == nil && len(decoded) == md5.Size
}

func hashDpkgFile(path string) (string, SourceState, string) {
	const fileLimit = 256 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		var st os.FileInfo
		st, err = f.Stat()
		if err == nil {
			if !st.Mode().IsRegular() {
				return "", SourceNoPermission, "不是常规文件"
			}
			if st.Size() > fileLimit {
				return "", SourceHitLimit, "文件超过完整校验的字节上限"
			}
			h := md5.New()
			var n int64
			n, err = io.Copy(h, io.LimitReader(f, fileLimit+1))
			if n > fileLimit {
				return "", SourceHitLimit, "文件超过完整校验的字节上限"
			}
			if err == nil {
				return hex.EncodeToString(h.Sum(nil)), SourceRead, ""
			}
		}
	}
	state, ok := ClassifyFileErr(err)
	if !ok {
		state = SourceNoPermission
	}
	return "", state, err.Error()
}

func rpmDigestEnabled(digest, flags string) bool {
	f, err := strconv.ParseUint(flags, 10, 32)
	decoded, hexErr := hex.DecodeString(digest)
	return err == nil && f&1 != 0 && hexErr == nil && len(decoded) >= md5.Size
}

func rpmUnowned(path, output string) bool {
	return strings.TrimSpace(output) == "file "+path+" is not owned by any package"
}

func rpmParentCanonicalPath(path string) string {
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}

func rpmPathMatches(path, recorded string) bool {
	return path == recorded || filepath.IsAbs(recorded) && rpmParentCanonicalPath(recorded) == path
}

func verifyRPM(path string, run pkgRun) pkgResult {
	body, state, detail := run("rpm", "-qf", "--qf", "%{NAME}\\n", "--", path)
	if state != SourceRead {
		if state == SourceNoPermission && rpmUnowned(path, body) {
			return pkgKnown(pkgUnowned, "")
		}
		return pkgUnavailable(state, detail)
	}
	owner := strings.TrimSpace(body)
	if len(strings.Fields(owner)) != 1 {
		return pkgUnavailable(SourceNoPermission, "RPM 未返回明确的软件包归属")
	}
	body, state, detail = run("rpm", "-qf", "--qf", "[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEVERIFYFLAGS}\n]", "--", path)
	if state != SourceRead {
		return pkgUnavailable(state, detail)
	}
	digestPresent := false
	for line := range strings.SplitSeq(body, "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 3 && rpmPathMatches(path, fields[0]) && rpmDigestEnabled(fields[1], fields[2]) {
			digestPresent = true
			break
		}
	}
	if !digestPresent {
		return pkgUnavailable(SourceNotFound, "RPM 软件包未提供该文件可校验的摘要")
	}
	body, state, detail = run("rpm", "-Vf", "--noscripts", "--nodeps", "--", path)
	if state == SourceRead && strings.TrimSpace(body) == "" {
		return pkgKnown(pkgVerified, owner)
	}
	if state != SourceRead && state != SourceNoPermission {
		return pkgUnavailable(state, detail)
	}
	matched := false
	for line := range strings.SplitSeq(strings.TrimRight(body, "\n"), "\n") {
		flags, recorded, ok := rpmVerificationLine(line)
		if !ok {
			return pkgUnavailable(SourceNoPermission, "RPM 校验未完整执行")
		}
		if !rpmPathMatches(path, recorded) {
			continue
		}
		matched = true
		switch {
		case flags == "missing" || strings.ContainsAny(flags, "5S"):
			return pkgKnown(pkgModified, owner)
		case strings.Contains(flags, "?"):
			return pkgUnavailable(SourceNoPermission, "RPM 无法读取该文件的校验属性")
		}
	}
	if matched || strings.TrimSpace(body) != "" {
		return pkgKnown(pkgVerified, owner)
	}
	return pkgUnavailable(state, detail)
}
