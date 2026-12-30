package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"guardian/assets"
	"guardian/collector/memshell"
	"guardian/ioc"
	"guardian/report"
	"guardian/scan"
)

func registerOfflineFlags(flags *flag.FlagSet) *scan.OfflineOptions {
	o := new(scan.OfflineOptions)
	flags.StringVar(&o.EVTXPath, "offline-evtx", "", "离线分析 Windows EVTX 文件或目录（不启动 Web）")
	flags.StringVar(&o.DiskPath, "offline-disk", "", "离线分析磁盘或卷镜像（不启动 Web）")
	flags.StringVar(&o.MemDumpPath, "offline-mem", "", "离线分析内存转储（不启动 Web）")
	flags.StringVar(&o.EvidencePath, "offline-evidence", "", "离线分析 Guardian 证据包或已解压目录（不启动 Web）")
	return o
}

func offlineFlagsSelected(flags *flag.FlagSet) (bool, error) {
	var selected bool
	var err error
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "offline-evtx", "offline-disk", "offline-mem", "offline-evidence":
			selected = true
			if f.Value.String() == "" {
				err = fmt.Errorf("-%s requires a path", f.Name)
			}
		}
	})
	return selected, err
}

type offlineOutput struct {
	json     bool
	out, csv string
	cli      bool
}

func runOfflineCLI(w io.Writer, opts scan.OfflineOptions, iocPath, allowPath, rulesPath string, output offlineOutput) error {
	for _, path := range []string{output.out, output.csv} {
		if path != "" {
			if err := protectOfflineInputs(path, opts); err != nil {
				return err
			}
		}
	}
	opts.IOC = ioc.Parse(assets.SilverfoxIOCSeed)
	if iocPath != "" {
		b, err := os.ReadFile(iocPath)
		if err != nil {
			return fmt.Errorf("读取 IOC 文件失败: %w", err)
		}
		opts.IOC.Merge(ioc.Parse(string(b)))
	}
	if allowPath != "" {
		b, err := os.ReadFile(allowPath)
		if err != nil {
			return fmt.Errorf("读取白名单失败: %w", err)
		}
		opts.Allow = ioc.Parse(string(b))
	}
	if rulesPath != "" {
		b, err := os.ReadFile(rulesPath)
		if err != nil {
			return fmt.Errorf("读取规则文件失败: %w", err)
		}
		memshell.SetExtraRulesText(string(b))
		defer memshell.SetExtraRulesText("")
	}

	r := scan.RunOffline(opts)
	if output.csv != "" {
		if err := writeOfflineCSV(output.csv, func(f io.Writer) error { return writeTimelineCSV(f, *r) }); err != nil {
			return fmt.Errorf("写入 CSV 失败: %w", err)
		}
		if !output.json {
			fmt.Fprintf(w, "已导出攻击时间线 CSV: %s（%d 条）\n", safeField(output.csv), len(r.Timeline))
		}
	}
	if output.json || output.out != "" {
		data, err := report.JSON(*r)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if output.out != "" {
			if err := os.WriteFile(output.out, data, 0o600); err != nil {
				return fmt.Errorf("写入 JSON 失败: %w", err)
			}
			if !output.json {
				fmt.Fprintln(w, "已写入", safeField(output.out))
			}
		}
		if output.json {
			_, err = w.Write(data)
			return err
		}
	}
	if output.cli || (output.out == "" && output.csv == "") {
		fmt.Fprintf(w, "离线取证：输入 %d | 文件 %d | 内存异常 %d | 规则命中 %d | 发现 %d\n",
			len(r.Runtime.Evidence), r.Summary.FileTimelineCount, r.Summary.MemoryAnomalyCount, r.Summary.RuleHitCount, r.Summary.FindingCount)
		printSummary(w, *r)
		if len(r.MemoryAnomalies) > 0 {
			fmt.Fprintln(w, "\n[ 内存异常 ]")
			for _, a := range r.MemoryAnomalies {
				fmt.Fprintf(w, "  (%s) %s %s @ 0x%x\n    %v\n",
					a.RiskLevel, safeField(a.Kind), safeField(a.Path), a.Address, safeFieldSlice(a.RiskReasons))
			}
		}
		if len(r.Findings) > 0 {
			fmt.Fprintln(w, "\n[ 离线发现 ]")
			for _, f := range r.Findings {
				fmt.Fprintf(w, "  (%s) [%s] %s — %s\n    %v\n",
					f.RiskLevel, safeField(f.Category), safeField(f.Title), safeField(f.Source), safeFieldSlice(f.RiskReasons))
			}
		}
	}
	return nil
}

func protectOfflineInputs(output string, opts scan.OfflineOptions) error {
	outPath, err := filepath.Abs(output)
	if err != nil {
		return err
	}
	outInfo, err := os.Stat(output)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	conflict := fmt.Errorf("导出路径 %q 指向离线证据，拒绝覆盖", output)
	for _, input := range []string{opts.EVTXPath, opts.DiskPath, opts.MemDumpPath, opts.EvidencePath} {
		if input == "" {
			continue
		}
		inPath, err := filepath.Abs(input)
		if err != nil {
			return err
		}
		if outPath == inPath {
			return conflict
		}
		if outInfo == nil {
			continue
		}
		inInfo, err := os.Stat(input)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if os.SameFile(inInfo, outInfo) {
			return conflict
		}
		if inInfo.IsDir() {
			if relative, err := filepath.Rel(inPath, outPath); err == nil &&
				relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
				return conflict
			}
			dir, err := filepath.EvalSymlinks(input)
			if err != nil {
				return err
			}
			err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
				if err != nil || !entry.Type().IsRegular() {
					return nil
				}
				info, err := entry.Info()
				if err == nil && os.SameFile(info, outInfo) {
					return conflict
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func writeOfflineCSV(path string, write func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(write(f), f.Close())
}
