package collector

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"strings"
)

// 最小 SQLite 只读解析器：按表名读出所有行，仅此而已。不支持 SQL、索引、写入、事务。
//
// 为什么自己写：浏览器历史（Chrome/Edge 的 History、Firefox 的 places.sqlite）都是
// SQLite 文件，而本工具必须保持六平台 CGO_ENABLED=0 交叉编译——这排除了 go-sqlite3；
// 引入 modernc.org/sqlite 则会把一个只有两个直接依赖的取证工具变成依赖树很宽的东西。
// 需要的功能其实只有「遍历表的每一行」，格式又是公开且稳定的（SQLite 承诺向后兼容），
// 自己实现是可控的那一边。
//
// 安全边界是这份代码的重点，比功能更重要：这些文件位于用户目录、攻击者可写。
// 文件里的每一个长度、页号、偏移都是不可信输入——一个伪造的 payload size 能让扫描
// 进程分配几 GB 内存，一条自指的 overflow 链能让它永远转下去。而这个工具是在事故
// 现场跑的，把应急人员的机器跑挂，比漏掉一条浏览记录严重得多。所以下面每处用到
// 文件内数值的地方都先校验，并且对页的访问次数设了硬上限。

var (
	errSQLiteFormat  = errors.New("不是有效的 SQLite 文件")
	errSQLiteNoTable = errors.New("表不存在")
	errSQLiteEncode  = errors.New("非 UTF-8 编码的 SQLite 库，本解析器不支持")
	errSQLiteTooBig  = errors.New("数据库超过大小上限，未解析")
)

const (
	sqliteMagic = "SQLite format 3\x00"
	// sqliteMaxFileSize 单个库的读取上限。浏览器历史通常在几 MB 到几十 MB，
	// 重度使用也很少超过 200MB。整文件读进内存是有意的取舍——mmap 能省内存但要
	// 分平台实现，而这里的输入体积可预期。超限时明确报错，由调用方声明成盲区。
	sqliteMaxFileSize = 512 << 20
	// sqliteMaxRows 单表返回的行数上限，防止超大表把内存吃光。
	// 调用方拿到 truncated 标记后必须如实声明「只看了前 N 行」。
	sqliteMaxRows = 200000
	// sqliteMaxPageVisits b-tree 遍历的页访问次数硬上限，用于终止环形结构。
	// 正常库的访问次数约等于页数，取页数的若干倍再加常数，正常文件碰不到。
	sqliteMaxPageVisits = 1 << 20
)

type sqliteDB struct {
	data     []byte
	pageSize int
	usable   int // pageSize 减去页尾保留字节，是实际可用的页内空间
	pages    int
}

// sqliteVal 一个字段值。保留原始类型而不是一律转字符串：
// 时间戳、字节数要按整数参与比较和换算，转成字符串再转回来会引入解析错误。
type sqliteVal struct {
	Null bool
	Int  int64
	Real float64
	Text string
	Blob []byte
	// IsInt 标记该值确实来自整数列。仅看 Int != 0 无法区分「整数 0」和「NULL」，
	// 而浏览器库里 0 是有意义的值（未完成的下载、从未访问过的 URL）。
	IsInt  bool
	IsReal bool
}

// sqliteRow 一行记录，按列名索引。用列名而不是列序号：浏览器的表结构随版本增删列，
// 硬编码序号的代码会在某次浏览器更新后静默读到错位的字段——读出来的还是合法字符串，
// 只是意思全错了，而这种错误在报告里看不出来。
type sqliteRow map[string]sqliteVal

// Str 取文本值。列不存在或为 NULL 时返回空串。
func (r sqliteRow) Str(col string) string { return r[col].Text }

// Num 取整数值。列不存在、为 NULL 或不是整数时返回 0 和 false。
func (r sqliteRow) Num(col string) (int64, bool) {
	v, ok := r[col]
	if !ok || v.Null || !v.IsInt {
		return 0, false
	}
	return v.Int, true
}

// openSQLite 读入并校验一个 SQLite 文件。
//
// 整个文件一次性读进内存后再解析，不做流式：b-tree 的遍历本来就是随机访问，
// 流式读取会退化成大量随机 seek，而体积上限已经由 sqliteMaxFileSize 兜住。
func openSQLite(path string) (*sqliteDB, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > sqliteMaxFileSize {
		return nil, errSQLiteTooBig
	}
	if st.Size() < 100 {
		return nil, errSQLiteFormat
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return newSQLiteDB(data)
}

// newSQLiteDB 从已读入的字节构造。与 openSQLite 分开是为了让格式解析能用
// 内存里造的样本测试，不必每个用例都落一个临时文件。
func newSQLiteDB(data []byte) (*sqliteDB, error) {
	if len(data) < 100 || string(data[:16]) != sqliteMagic {
		return nil, errSQLiteFormat
	}
	// 页大小：1 是 65536 的特例编码（该值放不进 uint16）。
	ps := int(binary.BigEndian.Uint16(data[16:18]))
	if ps == 1 {
		ps = 65536
	}
	// 必须是 512..65536 之间的 2 的幂，否则后面的页寻址全是错的。
	if ps < 512 || ps > 65536 || ps&(ps-1) != 0 {
		return nil, errSQLiteFormat
	}
	reserved := int(data[20])
	usable := ps - reserved
	// 规范要求可用空间至少 480 字节；小于它的值只可能来自损坏或伪造的文件，
	// 而 usable 参与所有溢出阈值计算，取值失真会让后面的边界判断全部失效。
	if usable < 480 || usable > ps {
		return nil, errSQLiteFormat
	}
	if enc := binary.BigEndian.Uint32(data[56:60]); enc != 0 && enc != 1 {
		// 只支持 UTF-8。UTF-16 的库在浏览器里从未出现过，与其写一份没有真实样本
		// 可验证的转换代码，不如明确报错——静默产出乱码会让报告里出现无法核对的内容。
		return nil, errSQLiteEncode
	}
	db := &sqliteDB{data: data, pageSize: ps, usable: usable, pages: len(data) / ps}
	if db.pages < 1 {
		return nil, errSQLiteFormat
	}
	return db, nil
}

// page 返回页号 n（从 1 开始）的字节。越界返回 nil，由调用方按「结构损坏」处理。
func (db *sqliteDB) page(n uint32) []byte {
	if n == 0 || int(n) > db.pages {
		return nil
	}
	off := (int(n) - 1) * db.pageSize
	return db.data[off : off+db.pageSize]
}

// sqliteTableInfo 一张表在 sqlite_master 里的登记信息。
type sqliteTableInfo struct {
	name     string
	rootPage uint32
	cols     []string
	// rowidCol 充当 rowid 别名的列名，没有则为空。见 sqliteRowidAlias 的说明。
	rowidCol string
}

// tables 读 sqlite_master（恒定在第 1 页），列出所有表及其列名。
func (db *sqliteDB) tables() (map[string]sqliteTableInfo, error) {
	// sqlite_master 自身的列顺序是格式的一部分，不会变：type,name,tbl_name,rootpage,sql。
	// 它的 rootpage 是普通列而不是 rowid 别名，所以第三个参数传空。
	rows, _, err := db.readTableAt(1, []string{"type", "name", "tbl_name", "rootpage", "sql"}, "", sqliteMaxRows)
	if err != nil {
		return nil, err
	}
	out := make(map[string]sqliteTableInfo, len(rows))
	for _, r := range rows {
		if r.Str("type") != "table" {
			continue
		}
		root, ok := r.Num("rootpage")
		if !ok || root <= 0 || root > int64(db.pages) {
			continue
		}
		name, sql := r.Str("name"), r.Str("sql")
		cols := parseCreateTableColumns(sql)
		out[strings.ToLower(name)] = sqliteTableInfo{
			name:     name,
			rootPage: uint32(root),
			cols:     cols,
			rowidCol: sqliteRowidAlias(sql, cols),
		}
	}
	return out, nil
}

// readTable 按表名读出所有行。第二个返回值表示是否因行数上限被截断——
// 调用方必须把它如实转达给使用者，否则「只看了前 N 行」会被读成「全部内容」。
//
// 行的顺序是 rowid 升序，即插入顺序。这一点对截断有实际影响：截断保留的是最早的行，
// 而取证关心的往往是最新的，所以调用方拿到 truncated 就必须说出来，不能默认「够用了」。
func (db *sqliteDB) readTable(name string, maxRows int) ([]sqliteRow, bool, error) {
	tbs, err := db.tables()
	if err != nil {
		return nil, false, err
	}
	ti, ok := tbs[strings.ToLower(name)]
	if !ok {
		return nil, false, errSQLiteNoTable
	}
	if len(ti.cols) == 0 {
		return nil, false, errSQLiteFormat
	}
	return db.readTableAt(ti.rootPage, ti.cols, ti.rowidCol, maxRows)
}

// readTableAt 从指定根页遍历一棵 table b-tree，把每个 leaf cell 解成一行。
func (db *sqliteDB) readTableAt(root uint32, cols []string, rowidCol string, maxRows int) ([]sqliteRow, bool, error) {
	if maxRows <= 0 || maxRows > sqliteMaxRows {
		maxRows = sqliteMaxRows
	}
	var rows []sqliteRow
	truncated := false
	visits := 0
	seen := make(map[uint32]bool)

	// 显式栈而不是递归：b-tree 的深度同样来自文件内容，递归会把「深度伪造」
	// 变成爆栈崩溃，而爆栈是拦不住的。
	//
	// 子页按逆序压栈，这样弹出的顺序就是 rowid 升序——遍历顺序在正常情况下无所谓，
	// 但截断发生时它决定了保留哪一批行，随机顺序会让「前 N 行」变成没法解释的采样。
	stack := []uint32{root}
	for len(stack) > 0 && !truncated {
		pn := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visits++; visits > sqliteMaxPageVisits {
			truncated = true
			break
		}
		// 同一页只处理一次：环形的 b-tree 指针在正常文件里不存在，
		// 但伪造一个只需要改四个字节。
		if seen[pn] {
			continue
		}
		seen[pn] = true

		p := db.page(pn)
		if p == nil {
			continue
		}
		// 第 1 页的 b-tree 头在 100 字节的文件头之后。
		hdr := 0
		if pn == 1 {
			hdr = 100
		}
		if hdr+8 > len(p) {
			continue
		}
		typ := p[hdr]
		nCells := int(binary.BigEndian.Uint16(p[hdr+3 : hdr+5]))
		switch typ {
		case 0x0d: // leaf table
			ptrBase := hdr + 8
			for i := 0; i < nCells; i++ {
				po := ptrBase + i*2
				if po+2 > db.usable {
					break
				}
				off := int(binary.BigEndian.Uint16(p[po : po+2]))
				if off < 0 || off >= db.usable {
					continue
				}
				row, ok := db.parseLeafCell(p[off:db.usable], cols, rowidCol)
				if !ok {
					continue
				}
				rows = append(rows, row)
				if len(rows) >= maxRows {
					truncated = true
					break
				}
			}
		case 0x05: // interior table
			if hdr+12 > len(p) {
				continue
			}
			ptrBase := hdr + 12
			kids := make([]uint32, 0, nCells+1)
			for i := 0; i < nCells; i++ {
				po := ptrBase + i*2
				if po+2 > db.usable {
					break
				}
				off := int(binary.BigEndian.Uint16(p[po : po+2]))
				if off < 0 || off+4 > db.usable {
					continue
				}
				kids = append(kids, binary.BigEndian.Uint32(p[off:off+4]))
			}
			// 最右子页记在页头里，不在 cell 数组里，漏掉它会静默丢一整棵子树。
			kids = append(kids, binary.BigEndian.Uint32(p[hdr+8:hdr+12]))
			for i := len(kids) - 1; i >= 0; i-- {
				stack = append(stack, kids[i])
			}
		default:
			// 索引页或损坏页：表数据不在其中，跳过而不是报错——
			// 一张表读不动不该让整个库的采集失败。
		}
	}
	return rows, truncated, nil
}

// parseLeafCell 解析一个 leaf table cell：payload 长度、rowid、记录体。
func (db *sqliteDB) parseLeafCell(c []byte, cols []string, rowidCol string) (sqliteRow, bool) {
	payloadLen, n1 := sqliteVarint(c)
	if n1 == 0 || payloadLen < 0 {
		return nil, false
	}
	rowid, n2 := sqliteVarint(c[n1:])
	if n2 == 0 {
		return nil, false
	}
	body := c[n1+n2:]

	// 本页能放下多少 payload，取决于规范里的 maxLocal/minLocal 公式。算错的后果
	// 不是报错而是读到错位的字节——解出来仍是「看起来正常」的字符串，只是内容不对。
	maxLocal := db.usable - 35
	minLocal := ((db.usable-12)*32)/255 - 23
	local := int(payloadLen)
	if local > maxLocal {
		k := minLocal + (int(payloadLen)-minLocal)%(db.usable-4)
		if k <= maxLocal {
			local = k
		} else {
			local = minLocal
		}
	}
	if local < 0 || local > len(body) {
		return nil, false
	}
	payload := body[:local]

	if int(payloadLen) > local { // 有溢出页
		if local+4 > len(body) {
			return nil, false
		}
		next := binary.BigEndian.Uint32(body[local : local+4])
		rest, ok := db.readOverflow(next, int(payloadLen)-local)
		if !ok {
			return nil, false
		}
		full := make([]byte, 0, int(payloadLen))
		full = append(full, payload...)
		payload = append(full, rest...)
	}
	row, ok := parseSQLiteRecord(payload, cols)
	if !ok {
		return nil, false
	}
	// rowid 别名列的值不在记录体里——记录体里存的是 NULL，真值是 cell 的 rowid。
	// 这不是可以忽略的细节：Chrome 的 downloads.id 和 Firefox 的 moz_places.id
	// 都是这种列，而「下载文件」要靠 downloads.id 关联到 downloads_url_chains
	// 才能知道文件是从哪个 URL 下来的。不补这一步，那张表读出来的 id 全是 0，
	// 关联结果是空——而空结果在报告里长得和「没有可疑下载」一模一样。
	if rowidCol != "" {
		if v, exists := row[rowidCol]; !exists || v.Null {
			row[rowidCol] = sqliteVal{Int: rowid, IsInt: true}
		}
	}
	return row, true
}

// readOverflow 跟随溢出页链取回剩余的 payload。
func (db *sqliteDB) readOverflow(first uint32, need int) ([]byte, bool) {
	// need 来自 cell 里的 payload 长度字段，也就是来自一个攻击者可写的文件。
	// 用整个文件装得下的字节数当上限：溢出内容再多也不可能超过所有页的容量之和。
	// 少了这道校验，一个声称 400MB 的 cell 会让 100KB 的文件当场吃掉 400MB 内存——
	// 而这个工具是在事故现场跑的，把应急人员的机器跑挂比漏掉一条浏览记录严重得多。
	if need < 0 || need > db.pages*(db.usable-4) {
		return nil, false
	}
	out := make([]byte, 0, need)
	seen := make(map[uint32]bool)
	for pn := first; pn != 0 && need > 0; {
		// 溢出链成环时这里会永远转下去，而造一个环只需要让某页的 next 指回自己。
		if seen[pn] {
			return nil, false
		}
		seen[pn] = true
		p := db.page(pn)
		if p == nil || db.usable < 5 {
			return nil, false
		}
		chunk := db.usable - 4
		if chunk > need {
			chunk = need
		}
		out = append(out, p[4:4+chunk]...)
		need -= chunk
		pn = binary.BigEndian.Uint32(p[0:4])
	}
	if need > 0 {
		return nil, false // 链提前断了，说明记录不完整，不能当成正常数据用
	}
	return out, true
}

// parseSQLiteRecord 解析记录体：varint 头长度 + 一串 serial type + 数据区。
func parseSQLiteRecord(rec []byte, cols []string) (sqliteRow, bool) {
	hdrLen, n := sqliteVarint(rec)
	if n == 0 || hdrLen < int64(n) || hdrLen > int64(len(rec)) {
		return nil, false
	}
	types := make([]int64, 0, len(cols))
	for p := n; int64(p) < hdrLen; {
		t, m := sqliteVarint(rec[p:])
		if m == 0 || t < 0 {
			return nil, false
		}
		types = append(types, t)
		p += m
		if len(types) > len(cols)+64 {
			break // 头部声称的列数远超表定义，记录不可信
		}
	}
	row := make(sqliteRow, len(cols))
	body := rec[hdrLen:]
	pos := 0
	for i, t := range types {
		sz := sqliteSerialSize(t)
		if sz < 0 || pos+sz > len(body) {
			break // 数据区不够长：停在这里，已解出的列仍然可用
		}
		if i < len(cols) {
			row[cols[i]] = sqliteDecode(t, body[pos:pos+sz])
		}
		pos += sz
	}
	return row, true
}

// sqliteSerialSize 一个 serial type 占的字节数。-1 表示非法。
func sqliteSerialSize(t int64) int {
	switch {
	case t == 0, t == 8, t == 9: // NULL / 整数 0 / 整数 1，值编码在类型里，不占数据区
		return 0
	case t >= 1 && t <= 4:
		return int(t)
	case t == 5:
		return 6
	case t == 6, t == 7:
		return 8
	case t == 10, t == 11: // 内部保留类型，正常文件里不会出现
		return -1
	case t >= 12:
		return int((t - 12) / 2)
	}
	return -1
}

// sqliteDecode 按 serial type 解出值。
func sqliteDecode(t int64, b []byte) sqliteVal {
	switch {
	case t == 0:
		return sqliteVal{Null: true}
	case t == 8:
		return sqliteVal{Int: 0, IsInt: true}
	case t == 9:
		return sqliteVal{Int: 1, IsInt: true}
	case t >= 1 && t <= 6:
		// 有符号大端整数，长度 1/2/3/4/6/8。手工做符号扩展：从最高位开始累加，
		// 首字节 >= 0x80 时补前导 1。
		var v int64
		if len(b) > 0 && b[0]&0x80 != 0 {
			v = -1
		}
		for _, c := range b {
			v = v<<8 | int64(c)
		}
		return sqliteVal{Int: v, IsInt: true}
	case t == 7:
		if len(b) < 8 {
			return sqliteVal{Null: true}
		}
		return sqliteVal{Real: math.Float64frombits(binary.BigEndian.Uint64(b)), IsReal: true}
	case t >= 12 && t%2 == 0:
		return sqliteVal{Blob: b}
	case t >= 13:
		return sqliteVal{Text: string(b)}
	}
	return sqliteVal{Null: true}
}

// sqliteVarint 解 SQLite 的变长整数：大端 7 位一组，最多 9 字节，
// 第 9 字节贡献完整的 8 位。返回值与消耗的字节数，n==0 表示数据被截断。
func sqliteVarint(b []byte) (int64, int) {
	var u uint64
	for i := 0; i < 8; i++ {
		if i >= len(b) {
			return 0, 0
		}
		u = u<<7 | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return int64(u), i + 1
		}
	}
	if len(b) < 9 {
		return 0, 0
	}
	return int64(u<<8 | uint64(b[8])), 9
}

// parseCreateTableColumns 从 CREATE TABLE 语句里按顺序提取列名。
//
// 按列名而不是按序号取值，是为了扛住浏览器版本升级：Chrome 的 downloads 表这些年
// 加过十几个列，写死序号的代码会在某次更新后读到错位的字段——解出来仍是合法字符串，
// 只是含义全错，而这种错误在报告里看不出来。
//
// 这不是通用 SQL 解析器，只处理 CREATE TABLE 的列定义：按顶层逗号切分，取每段的
// 第一个标识符。需要绕开的是嵌套括号（VARCHAR(255)、DEFAULT (x)）以及
// PRIMARY KEY(a,b) / UNIQUE(...) 这类表级约束，后者不是列，必须跳过。
func parseCreateTableColumns(sql string) []string {
	var cols []string
	for _, seg := range splitCreateTableSegments(sql) {
		if name := firstSQLIdent(seg); name != "" && !sqliteTableConstraint(name) {
			cols = append(cols, name)
		}
	}
	return cols
}

// splitCreateTableSegments 把 CREATE TABLE 括号里的定义按顶层逗号切成若干段。
//
// 顶层的判断要同时看括号深度和引号：VARCHAR(255)、PRIMARY KEY(a,b) 里的逗号在深度
// >0 处，而 DEFAULT 'x,y'、列名 "a,b" 里的逗号在引号内。两种都不能当分隔符。
//
// 引号这一层不是防御性冗余。多切出一段就多出一个幽灵列名，而 parseSQLiteRecord 是按
// 位置把 serial type 映射到列名的——幽灵列会让它后面所有字段整体错位一格，解出来的
// 仍是合法字符串，只是全落在了别的列名下。这种错误不报错、不崩溃，只是让报告里的
// 每一条内容都对不上号。
func splitCreateTableSegments(sql string) []string {
	i := strings.IndexByte(sql, '(')
	j := strings.LastIndexByte(sql, ')')
	if i < 0 || j <= i {
		return nil
	}
	inner := sql[i+1 : j]

	var segs []string
	depth, start := 0, 0
	var quote byte // 0 表示不在引号内；否则是当前待匹配的收尾字符
	for k := 0; k < len(inner); k++ {
		c := inner[k]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '[':
			quote = ']'
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				segs = append(segs, inner[start:k])
				start = k + 1
			}
		}
	}
	return append(segs, inner[start:])
}

// sqliteRowidAlias 找出充当 rowid 别名的列，没有则返回空串。
//
// SQLite 里声明为 INTEGER PRIMARY KEY 的列不是普通列：它就是 rowid 本身，记录体里
// 存的位置永远是 NULL。不认这条规则的解析器会把 Chrome 的 downloads.id、Firefox 的
// moz_places.id 全读成 0——而这两个 id 正是把「下载了什么文件」和「文件从哪个 URL
// 下来的」两张表接起来的键。读成 0 不会报错，只会让关联结果永远为空。
//
// 判定按规范收紧到两种形态：列级的 `INTEGER PRIMARY KEY`，以及表级的
// `PRIMARY KEY(col)` 且该列声明为 INTEGER。类型必须恰好是 INTEGER——写成 INT、
// BIGINT 的列不是别名，值老老实实存在记录体里，误判成别名反而会用 rowid 覆盖真值。
// WITHOUT ROWID 表没有 rowid，一律返回空。
func sqliteRowidAlias(sql string, cols []string) string {
	if strings.Contains(strings.ToUpper(sql), "WITHOUT ROWID") {
		return ""
	}
	segs := splitCreateTableSegments(sql)
	declared := make(map[string]string, len(segs)) // 列名（小写）→ 声明类型（大写）
	var tablePK string

	for _, seg := range segs {
		name := firstSQLIdent(seg)
		if name == "" {
			continue
		}
		up := strings.ToUpper(strings.TrimSpace(seg))
		if sqliteTableConstraint(name) {
			// 表级约束：只关心单列的 PRIMARY KEY(col)。多列主键不是 rowid 别名。
			if strings.HasPrefix(up, "PRIMARY") {
				if a := strings.IndexByte(seg, '('); a >= 0 {
					if b := strings.LastIndexByte(seg, ')'); b > a {
						inner := strings.TrimSpace(seg[a+1 : b])
						if !strings.Contains(inner, ",") {
							// 去掉 ASC/DESC 之类的后缀修饰，只留列名。
							tablePK = strings.ToLower(firstSQLIdent(inner))
						}
					}
				}
			}
			continue
		}
		rest := strings.TrimSpace(seg[strings.Index(seg, name)+len(name):])
		declared[strings.ToLower(name)] = strings.ToUpper(rest)
		// 列级 INTEGER PRIMARY KEY。用 Fields 比对而不是子串匹配：
		// 子串匹配会把 `notes TEXT DEFAULT 'INTEGER PRIMARY KEY'` 这种误认成别名。
		f := strings.Fields(strings.ToUpper(rest))
		if len(f) >= 3 && f[0] == "INTEGER" && f[1] == "PRIMARY" && f[2] == "KEY" {
			return name
		}
	}
	if tablePK != "" {
		if strings.HasPrefix(declared[tablePK], "INTEGER") {
			for _, c := range cols {
				if strings.EqualFold(c, tablePK) {
					return c
				}
			}
		}
	}
	return ""
}

// sqliteTableConstraint 判断一段定义是表级约束而不是列。
func sqliteTableConstraint(first string) bool {
	switch strings.ToUpper(first) {
	case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
		return true
	}
	return false
}

// firstSQLIdent 取一段列定义里的第一个标识符，去掉 SQLite 允许的四种引号形式。
func firstSQLIdent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var quote byte
	switch s[0] {
	case '"', '\'', '`':
		quote = s[0]
	case '[':
		quote = ']'
	}
	if quote != 0 {
		if end := strings.IndexByte(s[1:], quote); end >= 0 {
			return s[1 : 1+end]
		}
		return ""
	}
	end := strings.IndexAny(s, " \t\r\n(")
	if end < 0 {
		return s
	}
	return s[:end]
}
