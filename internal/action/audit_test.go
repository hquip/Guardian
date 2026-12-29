package action

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

// isolateHome 把审计日志重定向到临时目录。
//
// 不做这一步测试会往使用者真实的 ~/.guardian/action-audit.log 里灌假记录——审计日志的
// 全部价值就在于「里面写的事真的发生过」，测试污染它等于毁掉这份证据。
func isolateHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// os.UserHomeDir 在 Windows 读 USERPROFILE，其余平台读 HOME，两个都设以便跨平台一致。
	t.Setenv("USERPROFILE", dir)
	t.Setenv("HOME", dir)
	return dir
}

func TestDoRecordsSuccessAndFailure(t *testing.T) {
	isolateHome(t)

	if err := Do("封禁 IP", "ip=203.0.113.7", "web 127.0.0.1", func() error { return nil }); err != nil {
		t.Fatalf("动作成功时 Do 不应返回错误: %v", err)
	}
	wantErr := errors.New("拒绝结束系统关键进程 PID=4")
	if err := Do("结束进程", "pid=4", "web 127.0.0.1", func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("Do 必须原样回传动作错误，否则调用方无法判断处置是否成功: %v", err)
	}

	entries, err := ReadAudit(0)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("成功与失败都要留痕，want 2 条记录 got %d", len(entries))
	}
	// 倒序：最新在前。
	if entries[0].Action != "结束进程" {
		t.Errorf("ReadAudit 应最新在前，got 首条 %q", entries[0].Action)
	}
	if entries[0].OK {
		t.Error("被护栏拦下的动作记成了成功")
	}
	if !strings.Contains(entries[0].Error, "PID=4") {
		t.Errorf("失败原因必须落盘，否则看不出为什么没执行: %q", entries[0].Error)
	}
	ok := entries[1]
	if !ok.OK || ok.Error != "" {
		t.Errorf("成功的动作被记成失败: ok=%v err=%q", ok.OK, ok.Error)
	}
	if ok.Target != "ip=203.0.113.7" || ok.Origin != "web 127.0.0.1" {
		t.Errorf("作用对象与来源丢失: target=%q origin=%q", ok.Target, ok.Origin)
	}
	for _, f := range []struct {
		name, val string
	}{{"time", ok.Time}, {"actor", ok.Actor}, {"version", ok.Version}} {
		if f.val == "" {
			t.Errorf("审计字段 %s 为空：事后无法回答「什么时候、谁、用哪个版本做的」", f.name)
		}
	}
	if ok.Unix == 0 || ok.PID == 0 {
		t.Errorf("unix=%d pid=%d 不该为零", ok.Unix, ok.PID)
	}
}

func TestAuditLogIsAppendOnly(t *testing.T) {
	isolateHome(t)
	for i := 0; i < 3; i++ {
		if err := Do("网络隔离", fmt.Sprintf("第 %d 次", i), "test", func() error { return nil }); err != nil {
			t.Fatalf("Do: %v", err)
		}
	}
	// 逐次写入必须累积而不是互相覆盖：只追加的日志才有时间顺序上的证据价值。
	entries, err := ReadAudit(0)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("重复处置被覆盖了，want 3 got %d", len(entries))
	}
	if n := ReadAuditLimit(t, 2); n != 2 {
		t.Errorf("limit 未生效，want 2 got %d", n)
	}
}

// ReadAuditLimit 取 limit 条并返回实际条数。
func ReadAuditLimit(t *testing.T, limit int) int {
	t.Helper()
	e, err := ReadAudit(limit)
	if err != nil {
		t.Fatalf("ReadAudit(%d): %v", limit, err)
	}
	return len(e)
}

func TestAuditConcurrentWritesStayWellFormed(t *testing.T) {
	isolateHome(t)
	const n = 40
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// 长参数掺进去：无锁 append 撑爆单次写的原子性时，交错正是从这种长度开始出现。
			target := "path=" + strings.Repeat("x", 300) + fmt.Sprint(i)
			_ = Do("隔离文件", target, "web 127.0.0.1", func() error { return nil })
		}(i)
	}
	wg.Wait()

	// 关键断言不是「条数对」而是「每一行都能独立解析成一条完整记录」：写入交错产生的
	// 半行日志看起来仍像日志，却已经不是证据了——审计文件损坏必须在这里被抓到。
	f, err := os.Open(AuditLogPath())
	if err != nil {
		t.Fatalf("打开审计日志: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	count := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("第 %d 行不是完整 JSON，并发写入把记录写坏了: %v\n%.120q", count+1, err, line)
		}
		if e.Action != "隔离文件" {
			t.Fatalf("第 %d 行内容错乱: action=%q", count+1, e.Action)
		}
		count++
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("扫描审计日志: %v", err)
	}
	if count != n {
		t.Errorf("并发处置丢记录，want %d got %d", n, count)
	}
}

func TestReadAuditSkipsCorruptLine(t *testing.T) {
	isolateHome(t)
	if err := Do("解封 IP", "ip=203.0.113.7", "test", func() error { return nil }); err != nil {
		t.Fatalf("Do: %v", err)
	}
	// 模拟断电留下的半行：整份日志不能因为一行坏掉就读不出来。
	f, err := os.OpenFile(AuditLogPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("追加坏行: %v", err)
	}
	if _, err := f.WriteString(`{"action":"删除服务","targ`); err != nil {
		t.Fatalf("写坏行: %v", err)
	}
	f.Close()

	entries, err := ReadAudit(0)
	if err != nil {
		t.Fatalf("坏行不该让 ReadAudit 整体失败: %v", err)
	}
	if len(entries) != 1 || entries[0].Action != "解封 IP" {
		t.Errorf("完好的记录应仍能读出，got %+v", entries)
	}
}

func TestAuditNeverBlocksAction(t *testing.T) {
	dir := isolateHome(t)
	// 把 ~/.guardian 变成一个普通文件，MkdirAll 必然失败，模拟磁盘满 / 家目录只读。
	if err := os.WriteFile(dir+string(os.PathSeparator)+".guardian", []byte("x"), 0o600); err != nil {
		t.Fatalf("构造不可写状态: %v", err)
	}
	ran := false
	err := Do("结束进程", "pid=1234", "test", func() error { ran = true; return nil })
	if !ran {
		t.Fatal("审计写不进去就不执行动作——应急现场必须优先止损，留痕失败不能阻断处置")
	}
	if err == nil {
		t.Error("留痕失败必须回传错误，否则使用者以为这次处置有记录")
	} else if !strings.Contains(err.Error(), "未留痕") {
		t.Errorf("错误信息应说清是审计失败而非动作失败: %v", err)
	}
}
