//go:build linux

package collector

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// CollectContainers 容器取证（并入「自启/持久化」维度）：docker.sock 暴露、特权容器、危险挂载/命名空间共享。
func CollectContainers() []PersistenceItem {
	src := SourceFor(DimPersistence, "服务端取证补全")
	var out []PersistenceItem
	foundSock := false
	for _, sock := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		fi, err := os.Stat(sock)
		if err != nil {
			if st, ok := ClassifyFileErr(err); ok && st == SourceNoPermission {
				src.NoPermission(sock, err.Error())
			}
			continue
		}
		foundSock = true
		src.Read(sock, 1, "")
		mode := fi.Mode().Perm()
		var r riskAccumulator
		r.add(8, "存在 docker.sock（容器运行时控制面，能控它≈宿主 root）")
		if mode&0o006 != 0 {
			r.add(55, "docker.sock 对 other 可读写（任意用户可控 docker = 直接 root 提权）")
		} else if mode&0o060 != 0 {
			r.add(18, "docker.sock 对 group 可读写（该组成员可控 docker 提权，核实组成员）")
		}
		out = append(out, newPersist("容器", "docker.sock", mode.String(), sock, r))
		break
	}

	if _, err := exec.LookPath("docker"); err != nil {
		if foundSock {
			src.MissingDep("docker CLI", "发现 docker.sock 但未找到 docker 命令，无法检查容器配置")
		} else {
			src.NotFound("docker", "未发现 docker.sock 且未安装 docker 命令")
		}
		return out
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "ps", "-q")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		low := strings.ToLower(errMsg)
		switch {
		case ctx.Err() != nil:
			src.HitLimit("docker ps", 0, "docker ps 执行超时")
		case strings.Contains(low, "permission denied") || strings.Contains(low, "access denied"):
			src.NoPermission("docker ps", "无权限访问 Docker daemon："+errMsg)
		default:
			src.MissingDep("docker ps", "无法通过 docker CLI 查询容器："+errMsg)
		}
		return out
	}

	ids := strings.Fields(stdout.String())
	src.Read("docker ps", len(ids), "")
	for _, id := range ids {
		insp := strings.TrimSpace(runCmd("docker", "inspect", "-f",
			"{{.Name}}|{{.Config.Image}}|{{.HostConfig.Privileged}}|{{.HostConfig.PidMode}}|{{.HostConfig.NetworkMode}}|{{range .HostConfig.Binds}}{{.}},{{end}}", id))
		if insp == "" {
			continue
		}
		f := strings.Split(insp, "|")
		if len(f) < 6 {
			continue
		}
		name, image, priv, pidm, netm, binds := f[0], f[1], f[2], f[3], f[4], f[5]
		var r riskAccumulator
		if priv == "true" {
			r.add(50, "特权容器(--privileged)，可直接逃逸到宿主 root")
		}
		if pidm == "host" {
			r.add(30, "共享宿主 PID 命名空间(--pid=host)")
		}
		if netm == "host" {
			r.add(15, "共享宿主网络(--net=host)")
		}
		lb := strings.ToLower(binds)
		if strings.Contains(lb, ":/host") || strings.Contains(binds, "/:/") || strings.Contains(lb, "docker.sock") || strings.HasPrefix(binds, "/:") {
			r.add(45, "挂载宿主敏感路径(/ 或 docker.sock)，容器逃逸面: "+binds)
		}
		if len(r.reasons) == 0 {
			continue
		}
		out = append(out, newPersist("容器", strings.TrimPrefix(name, "/"), image+" priv="+priv+" pid="+pidm+" net="+netm, "docker", r))
	}
	return out
}
