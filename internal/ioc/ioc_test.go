package ioc

import "testing"

// Clone 必须是深拷贝：这是 Web 端 copy-on-write 的前提。若 Clone 只是浅拷贝，
// 对副本 Merge 会写穿到正在被扫描 goroutine 读取的那批 map，导致 fatal error。
func TestCloneIsDeepCopy(t *testing.T) {
	orig := Parse("1.2.3.4\nevil.example\nabcdef1234567890abcdef1234567890\nsuspicious-keyword\n")
	before := orig.Stats()

	clone := orig.Clone()
	clone.Merge(Parse("10.0.0.1\nnew-c2.example\ndeadbeefdeadbeefdeadbeefdeadbeef\nanother-keyword\n"))

	if got := orig.Stats(); got != before {
		t.Errorf("Merge 副本后原集合被改动：%+v -> %+v", before, got)
	}
	if after := clone.Stats(); after.Total <= before.Total {
		t.Errorf("副本未收到并入项：total %d -> %d", before.Total, after.Total)
	}
	// 反向确认：副本新增的条目不能出现在原集合里。
	if _, ok := orig.IPs["10.0.0.1"]; ok {
		t.Error("原集合被写穿：出现了只并入副本的 IP")
	}
}

// 空集合 Clone 后应可直接 Merge，不能 panic（nil map 写入）。
func TestCloneOfEmptySetIsUsable(t *testing.T) {
	var empty Set
	c := empty.Clone()
	c.Merge(Parse("1.2.3.4\n"))
	if _, ok := c.IPs["1.2.3.4"]; !ok {
		t.Fatal("空集合 Clone 后 Merge 未生效")
	}
	if !empty.Empty() {
		t.Fatal("原空集合被改动")
	}
}
