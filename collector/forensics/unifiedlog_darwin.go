package forensics

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"guardian/model"
)

const macLogPredicate = `process IN {"sudo", "sshd", "sshd-session", "sshd-auth", "syspolicyd"} OR process BEGINSWITH[c] "XProtect" OR (process == "tccd" AND eventMessage CONTAINS "AUTHREQ_RESULT") OR (process IN {"loginwindow", "authd", "securityd", "screensharingd"} AND (eventMessage CONTAINS[c] "authentication" OR eventMessage CONTAINS[c] "login failed")) OR (process == "launchd" AND (eventMessage CONTAINS[c] "LaunchAgents" OR eventMessage CONTAINS[c] "LaunchDaemons" OR eventMessage CONTAINS "DYLD_INSERT_LIBRARIES"))`

func collectUnifiedLog(days int, src model.SourceScope) []model.EventLogItem {
	const source = "macOS Unified Log (/usr/bin/log)"
	if _, err := os.Stat("/usr/bin/log"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			src.MissingDep(source, "缺少 /usr/bin/log")
		} else if !src.RecordFileErr(source, err, "") {
			src.Unavailable(source, err.Error())
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/log", "show", "--style", "ndjson", "--last", fmt.Sprintf("%dd", days), "--predicate", macLogPredicate)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		if !src.RecordFileErr(source, err, "") {
			src.Unavailable(source, err.Error())
		}
		return nil
	}
	out, n, parseErr := parseUnifiedLog(stdout, 100000)
	limited := errors.Is(parseErr, errMacEventLimit)
	timedOut := ctx.Err() != nil
	if limited || parseErr != nil {
		stdout.Close()
	}
	waitErr := cmd.Wait()
	switch {
	case timedOut || ctx.Err() == context.DeadlineExceeded:
		src.Unavailable(source, "log show 超时；结果可能不完整")
	case limited:
		src.HitLimit(source, n, "Unified Log 达到 100000 条或 64 MiB 原始日志上限")
	case parseErr != nil:
		src.Unavailable(source, parseErr.Error())
	case waitErr != nil:
		detail := strings.TrimSpace(stderr.String())
		if strings.Contains(strings.ToLower(detail), "permission") || strings.Contains(strings.ToLower(detail), "operation not permitted") {
			src.NoPermission(source, detail)
		} else {
			src.Unavailable(source, fmt.Sprintf("%v: %s", waitErr, detail))
		}
	default:
		src.Read(source, n, "系统可能隐藏私密字段（<private>）")
	}
	return out
}
