//go:build linux

package host

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

var dkmsModuleAssignment = regexp.MustCompile(`^\s*(BUILT_MODULE_NAME|DEST_MODULE_NAME)\[([0-9]+)\]\s*=\s*("[A-Za-z0-9_-]+"|'[A-Za-z0-9_-]+'|[A-Za-z0-9_-]+)\s*(?:#.*)?$`)

func dkmsDeclaresModule(conf, name string) bool {
	built, dest := map[string]string{}, map[string]string{}
	for line := range strings.SplitSeq(conf, "\n") {
		m := dkmsModuleAssignment.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value := strings.ReplaceAll(strings.Trim(m[3], "\"'"), "-", "_")
		if m[1] == "DEST_MODULE_NAME" {
			dest[m[2]] = value
		} else {
			built[m[2]] = value
		}
	}
	for index, module := range built {
		if dest[index] != "" {
			module = dest[index]
		}
		if module == name {
			return true
		}
	}
	return false
}

func dkmsPackageOwner(tree, dkmsRoot, sourceRoot string,
	query func(string, ...string) (string, model.SourceState, string)) func(string, string) string {
	return func(name, file string) string {
		dir := filepath.Dir(file)
		// Some DKMS packages (including UOS) install directly into updates.
		if (dir != "updates/dkms" && dir != "updates") || tree == "" {
			return ""
		}
		release := filepath.Base(tree)
		installed := filepath.Join(tree, file)
		pattern := filepath.Join("*", "*", release, "*", "module", filepath.Base(file))
		root, err := os.OpenRoot(dkmsRoot)
		if err != nil {
			return ""
		}
		defer root.Close()
		matches, err := filepath.Glob(filepath.Join(dkmsRoot, pattern))
		if err != nil {
			return ""
		}
		for _, cached := range matches {
			relative, err := filepath.Rel(dkmsRoot, cached)
			if err != nil {
				continue
			}
			build := strings.SplitN(relative, string(filepath.Separator), 3)
			conf, err := filepath.EvalSymlinks(filepath.Join(dkmsRoot, build[0], build[1], "source", "dkms.conf"))
			if err != nil {
				continue
			}
			rel, err := filepath.Rel(sourceRoot, conf)
			if err != nil || !filepath.IsLocal(rel) {
				continue
			}
			body, state, _ := shared.ReadLinuxSnapshot(conf, 64<<10)
			if state != model.SourceRead || !dkmsDeclaresModule(body, name) {
				continue
			}
			output, state, _ := query("dpkg-query", "-S", "--", conf)
			if state != model.SourceRead {
				continue
			}
			for line := range strings.SplitSeq(output, "\n") {
				owner, path, ok := strings.Cut(line, ": ")
				if ok && path == conf && owner != "" && !strings.ContainsAny(owner, " \t") &&
					sameDKMSModule(installed, root, relative) {
					return owner
				}
			}
		}
		return ""
	}
}

func sameDKMSModule(installed string, root *os.Root, cached string) bool {
	const limit = 32 << 20
	info, err := root.Stat(cached)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return false
	}
	actual, err := os.Open(installed)
	if err != nil {
		return false
	}
	defer actual.Close()
	actualInfo, err := actual.Stat()
	if err != nil || !actualInfo.Mode().IsRegular() || actualInfo.Size() != info.Size() {
		return false
	}
	want, err := root.Open(cached)
	if err != nil {
		return false
	}
	defer want.Close()
	a, errA := io.ReadAll(io.LimitReader(actual, limit+1))
	b, errB := io.ReadAll(io.LimitReader(want, limit+1))
	return errA == nil && errB == nil && int64(len(a)) == info.Size() && bytes.Equal(a, b)
}
