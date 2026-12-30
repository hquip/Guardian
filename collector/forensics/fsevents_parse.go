package forensics

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"guardian/collector/shared"
	"guardian/model"
)

type fsEvent struct {
	Path   string
	ID     uint64
	Flags  uint32
	NodeID uint64
}

const (
	maxFSEventPage = 8 << 20
	fsEventFile    = 0x00800000
)

func parseFSEvents(r io.Reader, limit int, emit func(fsEvent)) (int, error) {
	in := bufio.NewReader(r)
	if magic, _ := in.Peek(2); bytes.Equal(magic, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(in)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		r = gz
	} else {
		r = in
	}
	var header [12]byte
	var page []byte
	count := 0
	for {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return count, nil
			}
			return count, err
		}
		var width int
		switch string(header[:4]) {
		case "DLP1", "1PLD", "1SLD":
			width = 12
		case "DLP2", "2PLD", "2SLD":
			width = 20
		case "3SLD":
			width = 24
		default:
			return count, fmt.Errorf("未知 FSEvents 页签名 %q", header[:4])
		}
		size := binary.LittleEndian.Uint32(header[8:])
		if size < uint32(len(header)) || size > maxFSEventPage {
			return count, fmt.Errorf("无效 FSEvents 页大小：%d", size)
		}
		n := int(size) - len(header)
		if cap(page) < n {
			page = make([]byte, n)
		}
		page = page[:n]
		if _, err := io.ReadFull(r, page); err != nil {
			return count, err
		}
		for data := page; len(data) > 0; {
			if count >= limit {
				return count, errMacEventLimit
			}
			end := bytes.IndexByte(data, 0)
			if end < 0 || len(data)-end-1 < width {
				return count, io.ErrUnexpectedEOF
			}
			fields := data[end+1:]
			e := fsEvent{Path: string(data[:end]), ID: binary.LittleEndian.Uint64(fields), Flags: binary.LittleEndian.Uint32(fields[8:])}
			if width >= 20 {
				e.NodeID = binary.LittleEndian.Uint64(fields[12:])
			}
			count++
			emit(e)
			data = fields[width:]
		}
	}
}

func fsEventWritableRoot(p string) bool {
	p = strings.ToLower(path.Clean("/" + strings.TrimPrefix(p, "/")))
	p = strings.TrimPrefix(strings.TrimPrefix(p, "/system/volumes/data"), "/private")
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/var/tmp/") || strings.HasPrefix(p, "/users/shared/") || shared.MacUserTempPath(p)
}

func fseventFinding(e fsEvent, mtime string, executable bool) (model.EventLogItem, bool) {
	if e.Path == "" {
		return model.EventLogItem{}, false
	}
	p := path.Clean("/" + strings.TrimPrefix(e.Path, "/"))
	if strings.HasPrefix(p, "/System/Volumes/Data/") {
		p = strings.TrimPrefix(p, "/System/Volumes/Data")
	}
	key := strings.ToLower(p)
	secureKey := strings.TrimPrefix(key, "/private")
	var category string
	score := 30
	switch {
	case strings.HasPrefix(key, "/library/launchagents/") || strings.HasPrefix(key, "/library/launchdaemons/") ||
		strings.Contains(key, "/library/launchagents/") && !strings.HasPrefix(key, "/system/"):
		category = "启动项文件变动"
	case strings.Contains(key, "/com.apple.tcc/tcc.db") && (path.Base(key) == "tcc.db" || path.Base(key) == "tcc.db-wal" || path.Base(key) == "tcc.db-shm"):
		category = "TCC 数据库文件变动"
	case secureKey == "/etc/sudoers" || strings.HasPrefix(secureKey, "/etc/sudoers.d/") || secureKey == "/etc/crontab" ||
		strings.HasPrefix(secureKey, "/etc/periodic/") || strings.HasPrefix(secureKey, "/var/at/tabs/"):
		category = "sudo / 计划任务文件变动"
	case secureKey == "/etc/zshenv" || secureKey == "/etc/zshrc" || secureKey == "/etc/profile" || secureKey == "/etc/bashrc" ||
		isMacShellProfile(path.Base(key)):
		category = "Shell 配置文件变动"
	case fsEventWritableRoot(p):
		switch path.Ext(key) {
		case ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".command", ".dylib", ".bin", ".app", ".scpt", ".js", ".tool":
		default:
			if !executable && (e.Flags&fsEventFile == 0 || !strings.HasPrefix(path.Base(key), ".")) {
				return model.EventLogItem{}, false
			}
		}
		category, score = "临时或共享目录中的脚本、程序或隐藏文件变动", 35
	default:
		return model.EventLogItem{}, false
	}
	detail := fmt.Sprintf("%s (event ID %d, flags %#08x, 分片修改时间 %s)", p, e.ID, e.Flags, mtime)
	reason := "FSEvents 记录不含独立事件时间；分片时间仅供参考"
	if executable {
		reason += "；当前同名文件有可执行权限，不代表历史状态"
	}
	return macEvent("macOS FSEvents", "", category, detail, score, reason), true
}

func isMacShellProfile(base string) bool {
	switch base {
	case ".zshenv", ".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile":
		return true
	}
	return false
}
