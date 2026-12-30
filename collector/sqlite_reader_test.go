package collector

import (
	"encoding/binary"
	"testing"
	"time"
)

// testdata/*.db 由 testdata/gen_browser_fixtures.py 生成（python 自带的 sqlite3 模块）。
//
// 用真库而不是手写字节做样本，是这组测试成立的前提：手写字节只能证明解析器和「我以为的
// 格式」一致，证明不了它和 SQLite 实际写出来的一致。这个差别不是理论上的——本解析器
// 第一版就在真库上暴露了 INTEGER PRIMARY KEY 的值不在记录体里这条规则，
// 见 TestSQLiteRowidAliasFromRealFile。
//
// 下面几组对抗性输入则相反，必须手工造：SQLite 不会写出自指的溢出链或环形 b-tree，
// 而那正是攻击者改四个字节就能做到的事。

func TestSQLiteRealChromeFile(t *testing.T) {
	db, err := openSQLite("testdata/chrome_history.db")
	if err != nil {
		t.Fatal(err)
	}
	tbs, err := db.tables()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"urls", "downloads", "downloads_url_chains"} {
		if _, ok := tbs[want]; !ok {
			t.Fatalf("未找到表 %s，实际表：%v", want, tbs)
		}
	}
	// 列名要按 CREATE TABLE 的顺序解出来。downloads 有 26 个列，是「按列名取值」
	// 这个设计要扛的实际规模——写死序号的代码在这张表上迟早会错位。
	dlCols := tbs["downloads"].cols
	if len(dlCols) != 26 {
		t.Errorf("downloads 列数 = %d, want 26：%v", len(dlCols), dlCols)
	}
	if dlCols[0] != "id" || dlCols[3] != "target_path" || dlCols[25] != "original_mime_type" {
		t.Errorf("列名顺序错位：%v", dlCols)
	}

	rows, truncated, err := db.readTable("urls", 0)
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("419 行不该触发截断")
	}
	// 419 行撑出了 interior page。只有叶子页的库测不到那条分支，而漏掉最右子页
	// 之类的错误只会让行数少一批——不报错，只是静默丢数据。
	if len(rows) != 419 {
		t.Fatalf("urls 行数 = %d, want 419（少了说明 b-tree 有子树没走到）", len(rows))
	}
	// 遍历顺序必须是 rowid 升序：截断发生时它决定保留哪一批行。
	for i, r := range rows {
		id, ok := r.Num("id")
		if !ok || id != int64(i+1) {
			t.Fatalf("第 %d 行 id = %d（ok=%v），遍历顺序不是 rowid 升序", i, id, ok)
			break
		}
	}

	byURL := map[string]sqliteRow{}
	for _, r := range rows {
		byURL[r.Str("url")] = r
	}
	// 超长标题跨多个溢出页：maxLocal/minLocal 算错的话这里会短一截或多出垃圾字节，
	// 而两种结果都不会报错。
	long := byURL["https://example.com/long"]
	if got := len([]rune(long.Str("title"))); got != 6000 {
		t.Errorf("溢出页标题长度 = %d 字符, want 6000", got)
	}
	if v, ok := byURL["https://www.baidu.com/"].Num("visit_count"); !ok || v != 42 {
		t.Errorf("visit_count = %d(ok=%v), want 42", v, ok)
	}
}

// TestSQLiteRowidAliasFromRealFile 声明为 INTEGER PRIMARY KEY 的列，值在 cell 的
// rowid 上而不在记录体里。
//
// 这条是真库测出来的，不是读规范读出来的：第一版解析器把这类列一律解成 NULL，
// downloads.id 全是 0。它不报错，只是让「下载的文件」和「文件从哪个 URL 下来的」
// 这两张表永远关联不上——而空的关联结果在报告里和「没有可疑下载」长得一模一样。
func TestSQLiteRowidAliasFromRealFile(t *testing.T) {
	db, err := openSQLite("testdata/chrome_history.db")
	if err != nil {
		t.Fatal(err)
	}
	rows, _, err := db.readTable("downloads", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("downloads 行数 = %d, want 5", len(rows))
	}
	for i, r := range rows {
		id, ok := r.Num("id")
		if !ok || id != int64(i+1) {
			t.Errorf("第 %d 行 id = %d(ok=%v)，rowid 别名列未回填", i, id, ok)
		}
	}
	// 复合主键 (id, chain_index) 不是 rowid 别名，那张表的 id 是实打实存进记录体的。
	// 两者都要对，否则关联出来的是错位的结果。
	chains, _, err := db.readTable("downloads_url_chains", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, r := range chains {
		id, _ := r.Num("id")
		got[id] = r.Str("url")
	}
	if got[2] != "http://45.61.136.11/tools/mimikatz.exe" {
		t.Errorf("chain[2] = %q，与 downloads.id 关联不上", got[2])
	}
}

func TestSQLiteRealFirefoxFile(t *testing.T) {
	// 这个库的页大小是 1024 而不是 4096：同样的解析代码要在两种页大小上都对，
	// 否则说明某处把 4096 写死进了阈值。
	db, err := openSQLite("testdata/firefox_places.db")
	if err != nil {
		t.Fatal(err)
	}
	if db.pageSize != 1024 {
		t.Fatalf("页大小 = %d, want 1024", db.pageSize)
	}
	rows, _, err := db.readTable("moz_places", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 299 {
		t.Fatalf("moz_places 行数 = %d, want 299", len(rows))
	}
	var found bool
	for _, r := range rows {
		id, _ := r.Num("id")
		if id != 4 {
			continue
		}
		found = true
		// 30 字符的前缀 + 900 个汉字，UTF-8 下 2730 字节，在 1024 的页上要跨 3 页溢出。
		if got := len([]rune(r.Str("url"))); got != 930 {
			t.Errorf("小页上的溢出 URL 长度 = %d 字符, want 930", got)
		}
	}
	if !found {
		t.Error("moz_places 里没有 id=4 的行")
	}

	annos, _, err := db.readTable("moz_annos", 0)
	if err != nil {
		t.Fatal(err)
	}
	var dest string
	for _, r := range annos {
		if attr, _ := r.Num("anno_attribute_id"); attr == 1 {
			dest = r.Str("content")
		}
	}
	if dest != "file:///home/zhangsan/Downloads/frpc.zip" {
		t.Errorf("下载落地路径注解 = %q", dest)
	}
}

func TestSQLiteTableNotFound(t *testing.T) {
	db, err := openSQLite("testdata/chrome_history.db")
	if err != nil {
		t.Fatal(err)
	}
	// Firefox 的表名在 Chrome 库里不存在。这个错误要能被区分出来，
	// 因为「这不是 Chrome 库」和「这个 Chrome 库里没有历史记录」是两回事。
	if _, _, err := db.readTable("moz_places", 0); err != errSQLiteNoTable {
		t.Errorf("err = %v, want errSQLiteNoTable", err)
	}
}

func TestSQLiteRejectsNonSQLite(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"空文件", nil},
		{"太短", []byte("SQLite format 3\x00")},
		{"魔数不对", append([]byte("NOT a sqlite file!!!"), make([]byte, 200)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newSQLiteDB(tc.data); err == nil {
				t.Error("非 SQLite 内容被当成有效库接受了")
			}
		})
	}
}

func TestSQLiteRejectsBadPageSize(t *testing.T) {
	base := realChromeBytes(t)
	for _, tc := range []struct {
		name string
		val  uint16
	}{
		{"非 2 的幂", 5000},
		{"小于 512", 256},
		{"零", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(nil), base...)
			binary.BigEndian.PutUint16(b[16:18], tc.val)
			if _, err := newSQLiteDB(b); err != errSQLiteFormat {
				t.Errorf("err = %v, want errSQLiteFormat；页大小失真会让后面所有页寻址算错", err)
			}
		})
	}
}

func TestSQLiteRejectsNonUTF8Encoding(t *testing.T) {
	b := realChromeBytes(t)
	binary.BigEndian.PutUint32(b[56:60], 2) // 2 = UTF-16le
	// 明确报错而不是硬解：产出乱码等于在报告里放进无法核对的内容，
	// 而这份报告是要拿去定案的。
	if _, err := newSQLiteDB(b); err != errSQLiteEncode {
		t.Errorf("err = %v, want errSQLiteEncode", err)
	}
}

// TestSQLiteHostileFilesTerminate 对抗性构造必须在有限时间内返回，且不 panic。
//
// 浏览器数据库位于用户目录，攻击者可写。自指的溢出链、环形 b-tree、声称几百 MB 的
// cell，都只要改几个字节就能造出来。这里不关心解析结果对不对——那些文件本来就没有
// 正确结果——只关心这个跑在事故现场的进程不会挂死或吃满内存。
func TestSQLiteHostileFilesTerminate(t *testing.T) {
	const ps = 512
	for _, tc := range []struct {
		name  string
		build func() []byte
	}{
		{"溢出链自指", func() []byte {
			pages := make([][]byte, 3)
			for i := range pages {
				pages[i] = make([]byte, ps)
			}
			// 第 1 页：一个 leaf cell，声称 payload 很长，溢出指针指向第 2 页。
			leaf := pages[0]
			leaf[100] = 0x0d
			binary.BigEndian.PutUint16(leaf[103:105], 1)
			binary.BigEndian.PutUint16(leaf[108:110], 200) // cell 起点
			cell := leaf[200:]
			n := putVarint(cell, 100000) // payload 长度：远超本页
			n += putVarint(cell[n:], 1)  // rowid
			// 本页放得下的部分之后紧跟 4 字节溢出页号。
			binary.BigEndian.PutUint32(cell[n+minLocalFor(ps):], 2)
			// 第 2 页：溢出页，next 指向自己。
			binary.BigEndian.PutUint32(pages[1][0:4], 2)
			return craftSQLite(ps, pages)
		}},
		{"b-tree 成环", func() []byte {
			pages := make([][]byte, 2)
			for i := range pages {
				pages[i] = make([]byte, ps)
			}
			pages[0][100] = 0x05                             // interior
			binary.BigEndian.PutUint16(pages[0][103:105], 0) // 无 cell
			binary.BigEndian.PutUint32(pages[0][108:112], 2) // 最右子页 → 第 2 页
			pages[1][0] = 0x05                               //
			binary.BigEndian.PutUint16(pages[1][3:5], 0)     //
			binary.BigEndian.PutUint32(pages[1][8:12], 1)    // 最右子页 → 第 1 页，成环
			return craftSQLite(ps, pages)
		}},
		{"payload 长度谎报", func() []byte {
			pages := [][]byte{make([]byte, ps)}
			leaf := pages[0]
			leaf[100] = 0x0d
			binary.BigEndian.PutUint16(leaf[103:105], 1)
			binary.BigEndian.PutUint16(leaf[108:110], 200)
			cell := leaf[200:]
			n := putVarint(cell, 1<<40) // 声称 1TB
			putVarint(cell[n:], 1)
			return craftSQLite(ps, pages)
		}},
		{"cell 指针指向页外", func() []byte {
			pages := [][]byte{make([]byte, ps)}
			pages[0][100] = 0x0d
			binary.BigEndian.PutUint16(pages[0][103:105], 40)
			for i := 0; i < 40; i++ {
				binary.BigEndian.PutUint16(pages[0][108+i*2:110+i*2], uint16(60000))
			}
			return craftSQLite(ps, pages)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.build()
			done := make(chan struct{})
			go func() {
				defer close(done)
				db, err := newSQLiteDB(data)
				if err != nil {
					return
				}
				// 直接从第 1 页遍历：这些文件没有合法的 sqlite_master。
				_, _, _ = db.readTableAt(1, []string{"a", "b", "c"}, "", 0)
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("解析未在 10 秒内结束——这个进程要在事故现场跑，挂死是不可接受的")
			}
		})
	}
}

func TestParseCreateTableColumns(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		want []string
	}{
		{"嵌套括号里的逗号不是分隔符",
			`CREATE TABLE t(a VARCHAR(255), b NUMERIC(10,2), c TEXT)`,
			[]string{"a", "b", "c"}},
		{"表级约束不是列",
			`CREATE TABLE t(a INTEGER, b TEXT, PRIMARY KEY (a, b), UNIQUE(b), FOREIGN KEY(a) REFERENCES x(id))`,
			[]string{"a", "b"}},
		{"带引号的标识符",
			`CREATE TABLE t("select" TEXT, [group] INTEGER, ` + "`order`" + ` TEXT)`,
			[]string{"select", "group", "order"}},
		{"默认值里的括号",
			`CREATE TABLE t(a INTEGER DEFAULT (1+2), b TEXT DEFAULT 'x,y')`,
			[]string{"a", "b"}},
		{"不是 CREATE TABLE", `CREATE INDEX i ON t(a)`, []string{"a"}},
		{"没有括号", `garbage`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := parseCreateTableColumns(tc.sql)
			if len(got) != len(tc.want) {
				t.Fatalf("列 = %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("列 = %v, want %v", got, tc.want)
				}
			}
		})
	}
}

func TestSQLiteRowidAlias(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		want string
	}{
		{"列级 INTEGER PRIMARY KEY", `CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT)`, "id"},
		{"带 AUTOINCREMENT", `CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT, x TEXT)`, "id"},
		{"表级单列主键", `CREATE TABLE t(id INTEGER, x TEXT, PRIMARY KEY(id))`, "id"},
		// 下面几条如果误判成别名，会用 rowid 覆盖掉记录体里的真值——
		// 那比读不出来更糟，因为覆盖出来的是一个看着合理的错数字。
		{"INT 不是 INTEGER", `CREATE TABLE t(id INT PRIMARY KEY, x TEXT)`, ""},
		{"复合主键不是别名", `CREATE TABLE t(a INTEGER, b INTEGER, PRIMARY KEY(a,b))`, ""},
		{"WITHOUT ROWID 表没有 rowid",
			`CREATE TABLE t(id INTEGER PRIMARY KEY, x TEXT) WITHOUT ROWID`, ""},
		{"默认值字符串里的假阳性",
			`CREATE TABLE t(note TEXT DEFAULT 'INTEGER PRIMARY KEY', x TEXT)`, ""},
		{"TEXT 主键不是别名", `CREATE TABLE t(guid TEXT PRIMARY KEY, x TEXT)`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cols := parseCreateTableColumns(tc.sql)
			if got := sqliteRowidAlias(tc.sql, cols); got != tc.want {
				t.Errorf("rowid 别名 = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSQLiteVarint(t *testing.T) {
	for _, want := range []int64{0, 1, 127, 128, 300, 16383, 16384, 1 << 30, 1 << 48, 1<<62 - 1} {
		buf := make([]byte, 9)
		n := putVarint(buf, want)
		got, m := sqliteVarint(buf[:n])
		if got != want || m != n {
			t.Errorf("varint(%d) 往返 = %d(用 %d 字节, 编码用了 %d)", want, got, m, n)
		}
	}
	// 截断的 varint 必须报「数据不够」而不是返回一个凑出来的数字。
	if _, n := sqliteVarint([]byte{0x81}); n != 0 {
		t.Error("截断的 varint 应返回 n=0")
	}
	if _, n := sqliteVarint(nil); n != 0 {
		t.Error("空输入的 varint 应返回 n=0")
	}
}

func TestSQLiteSerialSize(t *testing.T) {
	for _, tc := range []struct {
		typ  int64
		want int
	}{
		{0, 0}, {1, 1}, {2, 2}, {3, 3}, {4, 4}, {5, 6}, {6, 8}, {7, 8}, {8, 0}, {9, 0},
		{10, -1}, {11, -1}, // 内部保留类型，出现即说明文件不可信
		{12, 0}, {13, 0}, {14, 1}, {15, 1}, {24, 6}, {25, 6},
	} {
		if got := sqliteSerialSize(tc.typ); got != tc.want {
			t.Errorf("sqliteSerialSize(%d) = %d, want %d", tc.typ, got, tc.want)
		}
	}
}

// ---- 测试辅助 ----

func realChromeBytes(t *testing.T) []byte {
	t.Helper()
	db, err := openSQLite("testdata/chrome_history.db")
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), db.data...)
}

// craftSQLite 拼一个带合法文件头的 SQLite 文件，页内容由调用方给定。
// 用于造 SQLite 自己绝不会写出来的结构（自指链、环）。
func craftSQLite(pageSize int, pages [][]byte) []byte {
	out := make([]byte, 0, pageSize*len(pages))
	for _, p := range pages {
		b := make([]byte, pageSize)
		copy(b, p)
		out = append(out, b...)
	}
	copy(out, sqliteMagic)
	binary.BigEndian.PutUint16(out[16:18], uint16(pageSize))
	out[18], out[19] = 1, 1 // 读写格式版本
	out[20] = 0             // 页尾保留字节
	binary.BigEndian.PutUint32(out[56:60], 1)
	return out
}

// putVarint 按 SQLite 的规则编码变长整数，返回写入的字节数。测试专用。
//
// 9 字节形式是个特例，不能用「每字节 7 位」一路推下去：前 8 字节各贡献 7 位（共 56 位），
// 第 9 字节贡献完整的 8 位，凑够 64 位。第一版这个辅助函数按 7 位写第 9 字节，于是
// 大数往返对不上——报错的是解析器，错的却是编码器。测试辅助写错和被测代码写错一样贵。
func putVarint(b []byte, v int64) int {
	u := uint64(v)
	if u > 0x00FFFFFFFFFFFFFF { // 超过 56 位，只能用 9 字节形式
		b[8] = byte(u)
		w := u >> 8
		for i := 7; i >= 0; i-- {
			b[i] = byte(w&0x7f) | 0x80
			w >>= 7
		}
		return 9
	}
	var tmp [9]byte
	n := 0
	for {
		tmp[n] = byte(u & 0x7f)
		n++
		u >>= 7
		if u == 0 {
			break
		}
	}
	for i := 0; i < n; i++ {
		c := tmp[n-1-i]
		if i < n-1 {
			c |= 0x80
		}
		b[i] = c
	}
	return n
}

func minLocalFor(usable int) int { return ((usable-12)*32)/255 - 23 }
