package ot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"guardian/model"
)

const (
	maxProject  = 50 << 20
	maxBaseline = 8 << 20
)

var (
	siemensArchive = regexp.MustCompile(`^\.z?ap(?:1[5-9]|20)$`)
	scriptMarker   = regexp.MustCompile(`(?im)\b(?:shell|system|exec|popen)\s*\(|\bforce_stop\b|\bunauthori[sz]ed\s+(?:coil\s+)?override\b`)
)

func projectProduct(name string, r root) (product, bool) {
	switch name {
	case "openplc.db", "mbconfig.cfg":
		return product{name: "OpenPLC", role: plcRole}, true
	case "codesyscontrol.cfg":
		return product{name: "CODESYS", role: plcRole}, true
	}
	ext := filepath.Ext(name)
	switch ext {
	case ".s7p", ".awl", ".scl":
		return product{name: "Siemens WinCC / TIA / STEP7", role: plcRole}, true
	case ".acd", ".l5x", ".l5k", ".rss":
		return product{name: "Rockwell", role: plcRole}, true
	case ".stu", ".sta", ".xef":
		return product{name: "Schneider EcoStruxure", role: plcRole}, true
	case ".st", ".il", ".ld", ".fbd", ".sfc":
		return product{name: r.product, role: plcRole}, true
	}
	if siemensArchive.MatchString(ext) {
		return product{name: "Siemens WinCC / TIA / STEP7", role: plcRole}, true
	}
	return product{}, false
}

type baselineProject struct {
	path, hash string
}

type projectBaseline struct {
	entries         map[string]baselineProject
	caseInsensitive bool
}

func (b projectBaseline) key(path string) string {
	if b.caseInsensitive {
		return strings.ToLower(path)
	}
	return path
}

func inspectProject(info *model.IndustrialInfo, src model.SourceScope, entry fs.DirEntry, path, product string, cutoff time.Time, baseline projectBaseline) {
	st, err := entry.Info()
	if err != nil {
		recordErr(src, path, err)
		return
	}
	p := model.OTProjectFile{Path: path, Product: product, ModTime: st.ModTime(), Size: st.Size(), BaselineStatus: "untracked"}
	defer func() { info.ProjectFiles = append(info.ProjectFiles, p) }()
	if p.Size > maxProject {
		src.HitLimit(path, 0, "OT 项目超过 50 MiB 哈希上限")
		return
	}
	f, err := openRegular(path)
	if err != nil {
		recordErr(src, path, err)
		return
	}
	defer f.Close()
	hash := sha256.New()
	var content strings.Builder
	var dst io.Writer = hash
	switch strings.ToLower(filepath.Ext(path)) {
	case ".st", ".scl", ".awl":
		dst = io.MultiWriter(hash, &content)
	default:
		if strings.EqualFold(filepath.Base(path), "mbconfig.cfg") {
			dst = io.MultiWriter(hash, &content)
		}
	}
	n, err := io.Copy(dst, io.LimitReader(f, maxProject+1))
	if err != nil {
		recordErr(src, path, err)
		return
	}
	if n > maxProject {
		src.HitLimit(path, 0, "OT 项目超过 50 MiB 哈希上限")
		return
	}
	p.SHA256, p.Size = hex.EncodeToString(hash.Sum(nil)), n
	if baseline.entries != nil {
		old, exists := baseline.entries[baseline.key(path)]
		switch {
		case !exists:
			p.BaselineStatus = "added"
			addFinding(info, "project-added", path, "项目不在已提供的基线中", model.RiskMedium)
		case old.hash != p.SHA256:
			p.BaselineStatus = "modified"
			addFinding(info, "project-modified", path, "项目 SHA-256 与基线不一致", model.RiskHigh)
		default:
			p.BaselineStatus = "matched"
		}
	}
	if scriptMarker.MatchString(content.String()) {
		detail := "项目含有可疑的命令调用、强制停止或线圈覆盖标记"
		if !p.ModTime.Before(cutoff) {
			detail += "，且在回溯窗口内修改"
		}
		addFinding(info, "project-tampering", path, detail, model.RiskHigh)
	}
	src.Read(path, 1, "已计算项目 SHA-256")
}

func openRegular(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("不是常规文件")
	}
	return os.Open(path)
}

func checkMissing(ctx context.Context, info *model.IndustrialInfo, src model.SourceScope, baseline projectBaseline, seen map[string]bool) {
	keys := make([]string, 0, len(baseline.entries))
	for key := range baseline.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		if seen[key] {
			continue
		}
		path := baseline.entries[key].path
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			info.Detected = true
			p, _ := projectProduct(strings.ToLower(filepath.Base(path)), root{})
			info.ProjectFiles = append(info.ProjectFiles, model.OTProjectFile{Path: path, Product: p.name, BaselineStatus: "missing"})
			addFinding(info, "project-missing", path, "基线中的项目文件已消失", model.RiskHigh)
		} else if err != nil {
			recordErr(src, path, err)
		} else {
			src.Unavailable(path, "未在本次 OT 项目清单内，无法对比基线")
		}
	}
}

func readScanBaseline(src model.SourceScope, path string, caseInsensitive bool) projectBaseline {
	baseline := projectBaseline{caseInsensitive: caseInsensitive}
	if path == "" {
		return baseline
	}
	files, err := LoadBaseline(path)
	if err != nil {
		src.Unavailable(path, fmt.Sprintf("无法比较 OT 基线：%v", err))
		return baseline
	}
	entries := make(map[string]baselineProject, len(files))
	for path, hash := range files {
		key := baseline.key(path)
		if old, ok := entries[key]; ok {
			if old.hash != hash {
				src.Unavailable(path, "同一 OT 项目在基线中存在不同的 SHA-256")
				return baseline
			}
			if old.path < path {
				continue
			}
		}
		entries[key] = baselineProject{path: path, hash: hash}
	}
	baseline.entries = entries
	src.Read(path, len(entries), "已读取 OT 基线")
	return baseline
}

func LoadBaseline(path string) (map[string]string, error) {
	if !localPath(path) {
		return nil, errors.New("不是本地基线路径")
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBaseline+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBaseline {
		return nil, errors.New("OT 基线超过 8 MiB")
	}
	var baseline map[string]string
	if err := json.Unmarshal(data, &baseline); err != nil {
		return nil, err
	}
	if baseline == nil {
		return nil, errors.New("OT 基线必须为路径到 SHA-256 的映射")
	}
	out := make(map[string]string, len(baseline))
	for path, hash := range baseline {
		decoded, err := hex.DecodeString(hash)
		if err != nil || len(decoded) != sha256.Size || !filepath.IsAbs(path) || !localPath(path) {
			return nil, fmt.Errorf("无效的 OT 基线文件项: %q", path)
		}
		out[filepath.Clean(path)] = strings.ToLower(hash)
	}
	return out, nil
}

func SaveBaseline(path string, files []model.OTProjectFile) error {
	if !localPath(path) {
		return errors.New("不是本地基线路径")
	}
	baseline := make(map[string]string)
	for _, file := range files {
		if file.SHA256 != "" && file.BaselineStatus != "missing" {
			baseline[file.Path] = file.SHA256
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return errors.Join(enc.Encode(baseline), f.Close())
}
