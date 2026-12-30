//go:build linux

package collector

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func evaluateNode(ctx context.Context, client *http.Client, endpoint string, pids []int32) ([]byte, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", key)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	ws, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		!httpHeaderHasToken(resp.Header.Get("Connection"), "Upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(accept[:]) ||
		resp.Header.Get("Sec-WebSocket-Extensions") != "" || resp.Header.Get("Sec-WebSocket-Protocol") != "" {
		return nil, errors.New("V8 Inspector WebSocket 握手失败")
	}
	defer context.AfterFunc(ctx, func() { _ = ws.Close() })()
	guards := make([]string, 0, len(pids))
	for _, pid := range pids {
		guards = append(guards, fmt.Sprintf("process.pid === %d", pid))
	}
	expression := fmt.Sprintf("(%s) ? (%s) : null", strings.Join(guards, " || "), strings.TrimSpace(nodeProbe))
	msg, err := json.Marshal(map[string]any{
		"id": 1, "method": "Runtime.evaluate",
		"params": map[string]any{"expression": expression, "returnByValue": true, "silent": true, "timeout": 2000},
	})
	if err != nil {
		return nil, err
	}
	if err := writeInspectorFrame(ws, 1, msg); err != nil {
		return nil, err
	}
	for i := 0; i < 32; i++ {
		data, err := readInspectorMessage(ws)
		if err != nil {
			return nil, err
		}
		var reply struct {
			ID     int
			Error  json.RawMessage
			Result struct {
				ExceptionDetails json.RawMessage
				Result           struct{ Value json.RawMessage }
			}
		}
		if err := json.Unmarshal(data, &reply); err != nil {
			return nil, errors.New("V8 Inspector 返回无效的 CDP 响应")
		}
		if reply.ID != 1 {
			continue
		}
		if len(reply.Error) != 0 || len(reply.Result.ExceptionDetails) != 0 {
			return nil, errors.New("V8 Inspector 拒绝或无法执行运行时检查")
		}
		if len(reply.Result.Result.Value) == 0 || string(reply.Result.Result.Value) == "null" {
			return nil, errors.New("V8 Inspector 未返回与目标 PID 匹配的运行时结果")
		}
		return reply.Result.Result.Value, nil
	}
	return nil, errInspectorLimit
}

var errInspectorLimit = errors.New("V8 Inspector 响应达到读取上限")

func httpHeaderHasToken(value, token string) bool {
	for part := range strings.SplitSeq(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func writeInspectorFrame(w io.Writer, opcode byte, body []byte) error {
	header := []byte{0x80 | opcode}
	switch n := len(body); {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 65535:
		header = binary.BigEndian.AppendUint16(append(header, 0x80|126), uint16(n))
	default:
		header = binary.BigEndian.AppendUint64(append(header, 0x80|127), uint64(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	packet := append(header, mask[:]...)
	for i, b := range body {
		packet = append(packet, b^mask[i%4])
	}
	_, err := w.Write(packet)
	return err
}

func readInspectorMessage(ws io.ReadWriter) ([]byte, error) {
	var data []byte
	started := false
	for i := 0; i < 128; i++ {
		var header [8]byte
		if _, err := io.ReadFull(ws, header[:2]); err != nil {
			return nil, err
		}
		fin, opcode, length := header[0]&0x80 != 0, header[0]&0xf, uint64(header[1]&0x7f)
		if header[0]&0x70 != 0 || header[1]&0x80 != 0 || (opcode >= 8 && (!fin || length > 125)) {
			return nil, errors.New("V8 Inspector WebSocket 帧无效")
		}
		switch length {
		case 126:
			if _, err := io.ReadFull(ws, header[:2]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(header[:2]))
		case 127:
			if _, err := io.ReadFull(ws, header[:8]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(header[:8])
		}
		if length > uint64(runtimeResultLimit+4096-len(data)) {
			return nil, errInspectorLimit
		}
		body := make([]byte, int(length))
		if _, err := io.ReadFull(ws, body); err != nil {
			return nil, err
		}
		switch opcode {
		case 8:
			return nil, errors.New("V8 Inspector 在返回结果前关闭了 WebSocket")
		case 9:
			if err := writeInspectorFrame(ws, 10, body); err != nil {
				return nil, err
			}
			continue
		case 10:
			continue
		case 1:
			if started {
				return nil, errors.New("V8 Inspector WebSocket 文本分片无效")
			}
			started = true
		case 0:
			if !started {
				return nil, errors.New("V8 Inspector WebSocket 续帧无效")
			}
		default:
			return nil, errors.New("V8 Inspector WebSocket 帧类型不支持")
		}
		data = append(data, body...)
		if fin {
			return data, nil
		}
	}
	return nil, errInspectorLimit
}
