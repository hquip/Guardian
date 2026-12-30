package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"guardian/model"
)

const (
	image       = "debian:bookworm-slim"
	scanCommand = "/replay/guardian"
)

func main() {
	run := runReplay
	if len(os.Args) == 2 && os.Args[1] == "--scan-with-listener" {
		run = scanWithListener
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "live replay:", err)
		os.Exit(1)
	}
}

func runReplay() error {
	dir, err := os.MkdirTemp("", "guardian-live-replay-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	for _, binary := range []struct{ name, pkg string }{
		{"guardian", "./cmd/guardian"},
		{"replay-live", "./cmd/replay-live"},
	} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(dir, binary.name), binary.pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("build %s: %w", binary.name, err)
		}
	}

	clean, err := scanContainer(dir, "clean baseline", scanCommand, "-json", "-days", "1")
	if err != nil {
		return err
	}
	canary, err := scanContainer(dir, "canary replay", "/bin/sh", "-eu", "-c", plantCanaries)
	if err != nil {
		return err
	}
	printReport(os.Stdout, clean, canary)
	return nil
}

func scanContainer(dir, label string, command ...string) (model.ScanResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	args := []string{"run", "--rm", "--network=none", "--platform=linux/amd64",
		"--security-opt=no-new-privileges", "--mount", "type=bind,src=" + dir + ",dst=/replay,readonly", image,
		"timeout", "-k", "5", "110"}
	cmd := exec.CommandContext(ctx, "docker", append(args, command...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("%s container: %w: %s", label, err, stderr.String())
	}
	result, err := parseScan(data)
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("%s: %w: %s", label, err, stderr.String())
	}
	return result, nil
}

func parseScan(data []byte) (model.ScanResult, error) {
	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		return result, fmt.Errorf("decode Guardian scan: %w", err)
	}
	if result.ScanTime == "" || result.Host.OS != "linux" {
		return result, fmt.Errorf("expected a Linux Guardian scan with a scan timestamp")
	}
	return result, nil
}

func scanWithListener() error {
	listener, err := net.Listen("tcp4", "127.0.0.1:4444")
	if err != nil {
		return fmt.Errorf("start loopback canary: %w", err)
	}
	defer listener.Close()

	worker := exec.Command("/tmp/.replay_worker", "120")
	if err := worker.Start(); err != nil {
		return fmt.Errorf("start process canary: %w", err)
	}
	defer func() {
		_ = worker.Process.Kill()
		_ = worker.Wait()
	}()
	cmd := exec.Command(scanCommand, "-json", "-days", "1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
