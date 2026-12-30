package forensics

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
)

var winLE = binary.LittleEndian

var decodeLNKANSI = func(data []byte) string {
	const extended = "€�‚ƒ„…†‡ˆ‰Š‹Œ�Ž��‘’“”•–—˜™š›œ�žŸ"
	mapping := []rune(extended)
	decoded := make([]rune, 0, len(data))
	for _, b := range data {
		r := rune(b)
		if b >= 0x80 && b < 0xa0 {
			r = mapping[b-0x80]
		}
		decoded = append(decoded, r)
	}
	return string(decoded)
}

var amcacheSuspectDirs = []string{
	`\temp\`, `\windows\temp\`, `\appdata\`, `\programdata\`, `\downloads\`,
	`\users\public\`, `\$recycle.bin\`, `\perflogs\`,
}

func AmcacheSuspicious(path string) bool {
	path = strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	_, ok := shared.MatchAny(path, amcacheSuspectDirs)
	return ok
}

func winUTF16(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for len(b) >= 2 {
		c := winLE.Uint16(b)
		if c == 0 {
			break
		}
		u = append(u, c)
		b = b[2:]
	}
	return string(utf16.Decode(u))
}

func WinBase(path string) string {
	return path[strings.LastIndexAny(path, `\/`)+1:]
}

func winArtifact(source, name, detail, timestamp string) model.ExecArtifactItem {
	return model.ExecArtifactItem{Source: source, Name: name, Detail: detail, Time: timestamp, RiskLevel: model.RiskInfo}
}

func winArtifactRisk(it *model.ExecArtifactItem, level model.RiskLevel, reason string) {
	if shared.RiskRank(level) > shared.RiskRank(it.RiskLevel) {
		it.RiskLevel = level
	}
	it.RiskReasons = append(it.RiskReasons, reason)
}

func winArtifactPathRisk(it *model.ExecArtifactItem, path string) {
	if hit, ok := shared.MatchAny(strings.ToLower(path), execSuspectNames); ok {
		winArtifactRisk(it, model.RiskMedium, "出现攻击/红队工具: "+hit)
	}
	if AmcacheSuspicious(path) {
		winArtifactRisk(it, model.RiskLow, "路径位于可疑目录")
	}
}

// ParseShimCache reports file metadata from AppCompatCache, not proof of execution.
func ParseShimCache(data []byte) []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
	add := func(path string, ft []byte) {
		if path == "" {
			return
		}
		it := winArtifact("ShimCache", WinBase(path), "AppCompatCache 文件记录（时间为文件修改时间）: "+path, shared.FiletimeToStr(ft))
		winArtifactPathRisk(&it, path)
		if it.RiskLevel != model.RiskInfo {
			out = append(out, it)
		}
	}
	if len(data) >= 128 && winLE.Uint32(data) == 0xbadc0fee {
		count := int(winLE.Uint32(data[4:]))
		// Windows 7 uses UNICODE_STRING with 32- or 64-bit offsets into the blob.
		type layout struct{ size, pointer, timestamp int }
		layouts := []layout{{48, 8, 16}, {32, 4, 8}}
		for _, l := range layouts {
			if count <= 0 || count > (len(data)-128)/l.size {
				continue
			}
			valid := 0
			for i := 0; i < count; i++ {
				entry := data[128+i*l.size:]
				n := int(winLE.Uint16(entry))
				offset := int(winLE.Uint32(entry[l.pointer:]))
				if l.pointer == 8 && winLE.Uint32(entry[12:]) != 0 {
					continue
				}
				if n == 0 || n%2 != 0 || n > int(winLE.Uint16(entry[2:])) || offset < 128+count*l.size || offset > len(data)-n {
					continue
				}
				valid++
				add(winUTF16(data[offset:offset+n]), entry[l.timestamp:])
			}
			if valid != 0 {
				break
			}
		}
		return out
	}
	win8 := len(data) >= 132 && (string(data[128:132]) == "00ts" || string(data[128:132]) == "10ts") &&
		(len(data) < 56 || string(data[48:52]) != "10ts" && string(data[52:56]) != "10ts")
	start := 0
	if win8 {
		start = 128
	}
	for i := start; i+12 <= len(data); {
		sig := string(data[i : i+4])
		if sig != "10ts" && sig != "00ts" {
			i++
			continue
		}
		n := int(winLE.Uint32(data[i+8:]))
		i += 12
		if n < 10 || n > len(data)-i {
			continue
		}
		entry := data[i : i+n]
		p := int(winLE.Uint16(entry))
		if p > 0 && p%2 == 0 && p <= n-10 {
			// Windows 8.x can place a package string and flags before the timestamp.
			t := 2 + p
			if (win8 || sig == "00ts") && n-t >= 22 {
				pkg := int(winLE.Uint16(entry[t:]))
				if pkg%2 == 0 && pkg <= n-t-22 {
					t += 10 + pkg
				}
			}
			add(winUTF16(entry[2:2+p]), entry[t:])
		}
		i += n
	}
	return out
}

type SRUMRow struct {
	AppPath                  string
	BytesSent, BytesReceived uint64
	Timestamp                string
}

func InspectSRUMHeader(data []byte) (pageSize uint32, ok bool) {
	if len(data) < 240 || winLE.Uint32(data[4:]) != 0xefcdab89 {
		return 0, false
	}
	switch size := winLE.Uint32(data[236:]); size {
	case 2048, 4096, 8192, 16384, 32768:
		return size, true
	}
	return 0, false
}

func ParseSRUMTextRows(rows []SRUMRow) []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
	for _, row := range rows {
		if row.AppPath == "" {
			continue
		}
		it := winArtifact("SRUM", WinBase(row.AppPath), fmt.Sprintf("SRUM 应用记录: %s；发送 %d 字节，接收 %d 字节", row.AppPath, row.BytesSent, row.BytesReceived), row.Timestamp)
		winArtifactPathRisk(&it, row.AppPath)
		path := strings.ToLower(strings.ReplaceAll(row.AppPath, "/", `\`))
		if row.BytesSent >= 100<<20 && !strings.Contains(path, `\windows\system32\`) && !strings.Contains(path, `\windows\syswow64\`) {
			winArtifactRisk(&it, model.RiskLow, "非系统路径应用单条 SRUM 记录的出站流量 ≥ 100 MiB")
		}
		if it.RiskLevel != model.RiskInfo {
			out = append(out, it)
		}
	}
	return out
}

type PrefetchInfo struct {
	Executable string
	Version    uint32
	Compressed bool
	RunCount   uint32
	LastRuns   []string
}

func ParsePrefetch(filename string, data []byte) (PrefetchInfo, bool) {
	if len(data) >= 4 && bytes.Equal(data[:3], []byte("MAM")) && data[3]&0x7f == 4 {
		return PrefetchInfo{Compressed: true}, false
	}
	if len(data) < 84 || string(data[4:8]) != "SCCA" {
		return PrefetchInfo{}, false
	}
	info := PrefetchInfo{Version: winLE.Uint32(data), Executable: winUTF16(data[16:76])}
	var runOffset, countOffset, runs int
	switch info.Version {
	case 17:
		runOffset, countOffset, runs = 120, 144, 1
	case 23:
		runOffset, countOffset, runs = 128, 152, 1
	case 26:
		runOffset, countOffset, runs = 128, 208, 8
	case 30:
		runOffset, countOffset, runs = 128, 208, 8
		// The shorter 0xD4 file-information layout moves the counter.
		if len(data) >= 88 && winLE.Uint32(data[84:]) == 84+0xd4 {
			countOffset = 200
		}
	default:
		return PrefetchInfo{}, false
	}
	if len(data) < countOffset+4 {
		return PrefetchInfo{}, false
	}
	if info.Executable == "" {
		info.Executable = prefetchName(filename)
	}
	info.RunCount = winLE.Uint32(data[countOffset:])
	for i := 0; i < runs; i++ {
		if t := shared.FiletimeToStr(data[runOffset+8*i:]); t != "" {
			info.LastRuns = append(info.LastRuns, t)
		}
	}
	return info, true
}

func prefetchName(filename string) string {
	name := WinBase(filename)
	if strings.HasSuffix(strings.ToLower(name), ".pf") {
		name = name[:len(name)-3]
	}
	if i := strings.LastIndexByte(name, '-'); i > 0 {
		return name[:i]
	}
	return name
}

func PrefetchToItem(filename, modTime string, data []byte) model.ExecArtifactItem {
	info, ok := ParsePrefetch(filename, data)
	it := winArtifact("Prefetch", prefetchName(filename), "Prefetch 存在（未解析，时间为文件修改时间）", modTime)
	if info.Compressed {
		it.Detail = "Prefetch MAM 压缩（未解压，时间为文件修改时间）"
	}
	if ok {
		it.Name = info.Executable
		it.Detail = fmt.Sprintf("Prefetch v%d；运行 %d 次", info.Version, info.RunCount)
		if len(info.LastRuns) > 0 {
			it.Time = info.LastRuns[0]
			it.Detail += "；最近运行: " + strings.Join(info.LastRuns, "、")
		} else {
			it.Time = ""
		}
	}
	winArtifactPathRisk(&it, it.Name)
	return it
}

const lnkSignature = "\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

type LNKInfo struct {
	Target, Description, RelativePath, WorkingDir, Arguments, IconLocation string
	Created, Accessed, Modified                                            string
}

func lnkPath(b []byte, offset uint32, unicode bool) string {
	if offset == 0 || uint64(offset) >= uint64(len(b)) {
		return ""
	}
	b = b[offset:]
	if unicode {
		return winUTF16(b)
	}
	if end := bytes.IndexByte(b, 0); end >= 0 {
		return decodeLNKANSI(b[:end])
	}
	return ""
}

func ParseLNK(data []byte) (LNKInfo, bool) {
	if len(data) < 76 || string(data[:20]) != lnkSignature {
		return LNKInfo{}, false
	}
	info := LNKInfo{Created: shared.FiletimeToStr(data[28:]), Accessed: shared.FiletimeToStr(data[36:]), Modified: shared.FiletimeToStr(data[44:])}
	flags := winLE.Uint32(data[20:])
	data = data[76:]
	if flags&1 != 0 {
		if len(data) < 2 || int(winLE.Uint16(data)) > len(data)-2 {
			return LNKInfo{}, false
		}
		data = data[2+int(winLE.Uint16(data)):]
	}
	if flags&2 != 0 {
		if len(data) < 28 {
			return LNKInfo{}, false
		}
		size, header := int(winLE.Uint32(data)), int(winLE.Uint32(data[4:]))
		if size < 28 || size > len(data) || header < 28 || header > size {
			return LNKInfo{}, false
		}
		link := data[:size]
		base, suffix := lnkPath(link, winLE.Uint32(link[16:]), false), lnkPath(link, winLE.Uint32(link[24:]), false)
		if header >= 36 {
			if s := lnkPath(link, winLE.Uint32(link[28:]), true); s != "" {
				base = s
			}
			if s := lnkPath(link, winLE.Uint32(link[32:]), true); s != "" {
				suffix = s
			}
		}
		if off := int(winLE.Uint32(link[20:])); base == "" && off >= header && off <= len(link)-20 {
			net := link[off:]
			if n := int(winLE.Uint32(net)); n >= 20 && n <= len(net) {
				net = net[:n]
				netName := winLE.Uint32(net[8:])
				base = lnkPath(net, netName, false)
				if netName > 20 && len(net) >= 28 {
					if s := lnkPath(net, winLE.Uint32(net[20:]), true); s != "" {
						base = s
					}
				}
			}
		}
		info.Target = base
		if base == "" {
			info.Target = suffix
		} else if suffix != "" {
			b := strings.TrimRight(base, `\`)
			s := strings.Trim(suffix, `\`)
			if s != "" && !strings.HasSuffix(strings.ToLower(b), `\`+strings.ToLower(s)) && !strings.EqualFold(b, s) {
				info.Target = b + `\` + s
			}
		}
		data = data[size:]
	}
	for i, dst := range []*string{&info.Description, &info.RelativePath, &info.WorkingDir, &info.Arguments, &info.IconLocation} {
		if flags&(4<<i) == 0 {
			continue
		}
		if len(data) < 2 {
			return LNKInfo{}, false
		}
		n := int(winLE.Uint16(data))
		if flags&0x80 != 0 {
			n *= 2
		}
		if n > len(data)-2 {
			return LNKInfo{}, false
		}
		if flags&0x80 != 0 {
			*dst = winUTF16(data[2 : 2+n])
		} else {
			*dst = decodeLNKANSI(data[2 : 2+n])
		}
		data = data[2+n:]
	}
	if info.Target == "" {
		info.Target = info.RelativePath
	}
	return info, true
}

func LNKToItem(name, modTime string, data []byte) model.ExecArtifactItem {
	it := winArtifact("RecentLNK", name, "LNK 存在（未解析）: "+name, modTime)
	if info, ok := ParseLNK(data); ok {
		it = lnkInfoItem("RecentLNK", name, modTime, info)
	}
	if winExecutable(name) && it.RiskLevel == model.RiskInfo {
		winArtifactRisk(&it, model.RiskLow, "快捷方式名称指向脚本/可执行文件")
	}
	return it
}

func lnkInfoItem(source, name, modTime string, info LNKInfo) model.ExecArtifactItem {
	it := winArtifact(source, name, "快捷方式: "+name, modTime)
	if info.Target != "" {
		it.Name = info.Target
		it.Detail += "；目标: " + info.Target
	}
	if info.Arguments != "" {
		it.Detail += "；参数: " + info.Arguments
	}
	if info.Modified != "" {
		it.Detail += "；目标修改时间: " + info.Modified
	}
	winArtifactPathRisk(&it, info.Target+" "+info.Arguments)
	switch strings.TrimSuffix(strings.ToLower(WinBase(info.Target)), ".exe") {
	case "powershell", "pwsh", "cmd", "mshta", "rundll32", "wscript", "cscript", "certutil", "bitsadmin", "regsvr32":
		winArtifactRisk(&it, model.RiskLow, "快捷方式指向可执行命令的系统工具")
	}
	for _, arg := range strings.Fields(strings.ToLower(info.Arguments)) {
		switch strings.Trim(arg, `"'`) {
		case "-enc", "-encodedcommand":
			winArtifactRisk(&it, model.RiskMedium, "快捷方式含编码命令参数")
		}
	}
	if strings.HasPrefix(info.Target, `\\`) || strings.Contains(info.Arguments, `\\`) {
		winArtifactRisk(&it, model.RiskLow, "快捷方式指向 UNC 网络路径")
	}
	return it
}

const cfbSignature = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

func ParseJumpList(filename, appName, modTime string, data []byte) []model.ExecArtifactItem {
	items, _ := parseJumpList(filename, appName, modTime, data)
	return items
}

func parseJumpList(filename, appName, modTime string, data []byte) ([]model.ExecArtifactItem, bool) {
	var out []model.ExecArtifactItem
	valid := false
	label := filename
	if appName != "" {
		label = appName + " (" + filename + ")"
	}
	executionApp := appName == "cmd" || strings.Contains(appName, "powershell") || strings.Contains(appName, "mstsc")
	add := func(b []byte) {
		if info, ok := ParseLNK(b); ok && (info.Target != "" || info.Arguments != "") {
			it := lnkInfoItem("JumpList", label, modTime, info)
			if executionApp && it.RiskLevel == model.RiskInfo {
				winArtifactRisk(&it, model.RiskLow, "远程/执行类应用的 JumpList 活动记录")
			}
			out = append(out, it)
		}
	}
	switch {
	case bytes.HasPrefix(data, []byte(cfbSignature)):
		valid = readJumpListStreams(data, add)
	case strings.HasSuffix(strings.ToLower(filename), ".customdestinations-ms"):
		valid = len(data) >= 4 && winLE.Uint32(data[len(data)-4:]) == 0xbabffbab
		for {
			i := bytes.Index(data, []byte(lnkSignature))
			if i < 0 {
				break
			}
			add(data[i:])
			data = data[i+len(lnkSignature):]
		}
	}
	parsed := valid || len(out) != 0
	if len(out) == 0 && appName != "" {
		it := winArtifact("JumpList", appName, "JumpList: "+label+"（未提取到快捷方式目标）", modTime)
		if executionApp {
			winArtifactRisk(&it, model.RiskLow, "远程/执行类应用的 JumpList 活动记录")
		}
		out = append(out, it)
	}
	return out, parsed
}

const cfbEnd = uint32(0xfffffffe)

func cfbReadChain(first uint32, size int, table []uint32, sector func(uint32) []byte) []byte {
	if size == 0 {
		return nil
	}
	var out []byte
	for steps, id := 0, first; id != cfbEnd; steps, id = steps+1, table[id] {
		if steps >= len(table) || uint64(id) >= uint64(len(table)) {
			return nil
		}
		s := sector(id)
		if len(s) == 0 {
			return nil
		}
		if len(s) >= size-len(out) {
			return append(out, s[:size-len(out)]...)
		}
		out = append(out, s...)
	}
	return out
}

// Automatic Jump Lists store Shell Links in CFB streams, often in noncontiguous mini sectors.
func readJumpListStreams(data []byte, add func([]byte)) bool {
	if len(data) < 512 || winLE.Uint16(data[28:]) != 0xfffe || winLE.Uint16(data[32:]) != 6 {
		return false
	}
	shift := winLE.Uint16(data[30:])
	if shift != 9 && shift != 12 {
		return false
	}
	size := 1 << shift
	n := len(data)/size - 1
	if n <= 0 {
		return false
	}
	sector := func(id uint32) []byte {
		if uint64(id) >= uint64(n) {
			return nil
		}
		start := (int(id) + 1) * size
		return data[start : start+size]
	}
	fatCount := int(winLE.Uint32(data[44:]))
	if fatCount < 1 || fatCount > (n+size/4-1)/(size/4) {
		return false
	}
	var fat []uint32
	addFAT := func(b []byte) {
		for ; len(b) >= 4 && len(fat) < fatCount*size/4; b = b[4:] {
			if s := sector(winLE.Uint32(b)); s != nil {
				for ; len(s) >= 4; s = s[4:] {
					fat = append(fat, winLE.Uint32(s))
				}
			}
		}
	}
	addFAT(data[76:512])
	difatCount := int(winLE.Uint32(data[72:]))
	if difatCount < 0 || difatCount > n {
		return false
	}
	for i, id := 0, winLE.Uint32(data[68:]); i < difatCount && len(fat) < fatCount*size/4; i++ {
		s := sector(id)
		if s == nil {
			return false
		}
		addFAT(s[:size-4])
		id = winLE.Uint32(s[size-4:])
	}
	if len(fat) != fatCount*size/4 {
		return false
	}
	dir := cfbReadChain(winLE.Uint32(data[48:]), len(data), fat, sector)
	if len(dir) < 128 || dir[66] != 5 {
		return false
	}
	miniSize := winLE.Uint64(dir[120:])
	miniCount := uint64(winLE.Uint32(data[64:]))
	var miniStream []byte
	var miniFAT []uint32
	if miniSize <= uint64(len(data)) && miniCount <= uint64(n) {
		miniStream = cfbReadChain(winLE.Uint32(dir[116:]), int(miniSize), fat, sector)
		for b := cfbReadChain(winLE.Uint32(data[60:]), int(miniCount)*size, fat, sector); len(b) >= 4; b = b[4:] {
			miniFAT = append(miniFAT, winLE.Uint32(b))
		}
	}
	miniSector := func(id uint32) []byte {
		if uint64(id) >= uint64(len(miniStream)/64) {
			return nil
		}
		start := int(id) * 64
		return miniStream[start : start+64]
	}
	budget := len(data)
	for dir = dir[128:]; len(dir) >= 128; dir = dir[128:] {
		if dir[66] != 2 {
			continue
		}
		id, length := winLE.Uint32(dir[116:]), winLE.Uint64(dir[120:])
		if length < 76 || length > uint64(budget) {
			continue
		}
		budget -= int(length)
		table, readSector := fat, sector
		if length < uint64(winLE.Uint32(data[56:])) {
			table, readSector = miniFAT, miniSector
		}
		if b := cfbReadChain(id, int(length), table, readSector); uint64(len(b)) == length {
			add(b)
		}
	}
	return true
}

func winExecutable(path string) bool {
	switch WinSuffix(path) {
	case ".exe", ".dll", ".com", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".scr":
		return true
	}
	return false
}

func WinSuffix(path string) string {
	base := WinBase(path)
	if i := strings.LastIndexByte(base, '.'); i >= 0 {
		return strings.ToLower(base[i:])
	}
	return ""
}

func ParseZoneIdentifier(filePath, content, modTime string) (model.ExecArtifactItem, bool) {
	values := map[string]string{}
	inZone := true
	for _, line := range strings.Split(strings.TrimPrefix(content, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inZone = strings.EqualFold(line, "[ZoneTransfer]")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && inZone {
			values[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	zone, err := strconv.Atoi(values["zoneid"])
	if err != nil || zone < 0 {
		return model.ExecArtifactItem{}, false
	}
	it := winArtifact("Zone.Identifier", WinBase(filePath), fmt.Sprintf("%s；ZoneId=%d", filePath, zone), modTime)
	for _, field := range []string{"HostUrl", "ReferrerUrl"} {
		if value := values[strings.ToLower(field)]; value != "" {
			it.Detail += "；" + field + "=" + value
		}
	}
	if zone >= 3 {
		level := model.RiskLow
		switch WinSuffix(filePath) {
		case ".zip", ".rar", ".7z", ".iso", ".lnk":
			level = model.RiskMedium
		}
		if winExecutable(filePath) {
			level = model.RiskMedium
		}
		winArtifactRisk(&it, level, "文件带互联网/受限区域下载来源标记")
	}
	winArtifactPathRisk(&it, filePath)
	return it, true
}

func ParseUSNJournalOutput(output string) []model.ExecArtifactItem {
	var out []model.ExecArtifactItem
	add := func(name, reason, stamp string) {
		flags := strings.ToUpper(reason)
		var mask uint64
		if parts := strings.FieldsFunc(flags, func(r rune) bool { return r == ' ' || r == '(' || r == ':' }); len(parts) != 0 {
			mask, _ = strconv.ParseUint(strings.ToLower(parts[0]), 0, 32)
		}
		if strings.Contains(flags, "FILE_DELETE") {
			mask |= 0x200
		}
		if strings.Contains(flags, "RENAME_OLD_NAME") {
			mask |= 0x1000
		}
		if strings.Contains(flags, "RENAME_NEW_NAME") {
			mask |= 0x2000
		}
		if it, ok := usnItem(name, reason, stamp, uint32(mask)); ok {
			out = append(out, it)
		}
	}
	headerKey := func(s string) string {
		return strings.NewReplacer(" ", "", "_", "", "\ufeff", "").Replace(strings.ToLower(strings.TrimSpace(s)))
	}
	reader := csv.NewReader(strings.NewReader(output))
	reader.FieldsPerRecord = -1
	var nameCol, reasonCol, timeCol = -1, -1, -1
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if nameCol < 0 || reasonCol < 0 {
			for i, s := range row {
				switch headerKey(s) {
				case "filename", "文件名":
					nameCol = i
				case "reason", "原因":
					reasonCol = i
				case "timestamp", "时间戳":
					timeCol = i
				}
			}
			continue
		}
		if nameCol < len(row) && reasonCol < len(row) {
			stamp := ""
			if timeCol >= 0 && timeCol < len(row) {
				stamp = row[timeCol]
			}
			add(row[nameCol], row[reasonCol], stamp)
		}
	}
	if nameCol >= 0 && reasonCol >= 0 {
		return out
	}
	var name, reason, stamp string
	flush := func() {
		if name != "" && reason != "" {
			add(name, reason, stamp)
		}
		name, reason, stamp = "", "", ""
	}
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch headerKey(k) {
		case "usn":
			flush()
		case "filename", "文件名":
			if name != "" {
				flush()
			}
			name = v
		case "reason", "原因":
			reason = v
		case "timestamp", "时间戳":
			stamp = v
		}
	}
	flush()
	return out
}

func usnItem(name, reason, stamp string, mask uint32) (model.ExecArtifactItem, bool) {
	if name == "" {
		return model.ExecArtifactItem{}, false
	}
	it := winArtifact("USN日志", name, "NTFS USN: "+reason, stamp)
	if winExecutable(name) {
		if mask&0x200 != 0 {
			winArtifactRisk(&it, model.RiskLow, "USN 记录到脚本/可执行文件被删除")
		}
		if mask&(0x1000|0x2000) != 0 {
			winArtifactRisk(&it, model.RiskLow, "USN 记录到脚本/可执行文件重命名")
		}
	}
	winArtifactPathRisk(&it, name)
	return it, it.RiskLevel != model.RiskInfo
}

const (
	winUSNReadBudget = 8 << 20
	winUSNReadBuffer = 128 << 10
	winUSNRecentSpan = (winUSNReadBudget - winUSNReadBuffer) / 2
)

func recentUSNStart(first, next uint64) uint64 {
	if next <= first || next-first <= winUSNRecentSpan {
		return first
	}
	// Journal offsets are not output byte counts: v3 can expand on-disk
	// records (128-bit file IDs), and each read adds a continuation USN.
	const block = 4096
	return (next - winUSNRecentSpan + block - 1) &^ (block - 1)
}

func parseUSNRecords(data []byte) (items []model.ExecArtifactItem, count int, valid bool) {
	for len(data) != 0 {
		if len(data) < 8 {
			return items, count, false
		}
		n := int(winLE.Uint32(data))
		if n < 8 || n > len(data) {
			return items, count, false
		}
		row := data[:n]
		data = data[n:]
		var stamp, reason, fname int
		switch winLE.Uint16(row[4:]) {
		case 2:
			stamp, reason, fname = 32, 40, 56
		case 3:
			stamp, reason, fname = 48, 56, 72
		default:
			continue
		}
		if len(row) < fname+4 {
			return items, count, false
		}
		size, off := int(winLE.Uint16(row[fname:])), int(winLE.Uint16(row[fname+2:]))
		if off < fname+4 || size%2 != 0 || off > len(row)-size {
			return items, count, false
		}
		count++
		mask := winLE.Uint32(row[reason:])
		if it, ok := usnItem(winUTF16(row[off:off+size]), fmt.Sprintf("Reason=0x%08x", mask), shared.FiletimeToStr(row[stamp:]), mask); ok {
			items = append(items, it)
		}
	}
	return items, count, true
}

type MFTRecordInfo struct {
	Filename              string
	SICreated, SIModified time.Time
	FNCreated, FNModified time.Time
	InUse, IsDir          bool
}

func ParseMFTRecord(record []byte) (MFTRecordInfo, bool) {
	return parseMFTRecord(record, false)
}

func prepareMFTRecord(record []byte, raw bool) ([]byte, int, int) {
	if len(record) < 48 || string(record[:4]) != "FILE" {
		return nil, 0, 0
	}
	first, used := int(winLE.Uint16(record[20:])), int(winLE.Uint32(record[24:]))
	if first < 48 || used < first+4 || used > len(record) {
		return nil, 0, 0
	}
	if count := int(winLE.Uint16(record[6:])); count > 1 {
		off := int(winLE.Uint16(record[4:]))
		if off < 8 || off+2*count > first || len(record)%(count-1) != 0 {
			return nil, 0, 0
		}
		sector := len(record) / (count - 1)
		if sector < 512 {
			return nil, 0, 0
		}
		// DeviceIoControl may supply already restored sector tails.
		r := bytes.Clone(record)
		for i := 1; i < count; i++ {
			end := i*sector - 2
			if bytes.Equal(r[end:end+2], r[off:off+2]) {
				copy(r[end:end+2], r[off+2*i:off+2*i+2])
			} else if raw {
				return nil, 0, 0
			}
		}
		record = r
	} else if raw {
		return nil, 0, 0
	}
	return record, first, used
}

func parseMFTRecord(record []byte, raw bool) (MFTRecordInfo, bool) {
	record, first, used := prepareMFTRecord(record, raw)
	if record == nil {
		return MFTRecordInfo{}, false
	}
	flags := winLE.Uint16(record[22:])
	info := MFTRecordInfo{InUse: flags&1 != 0, IsDir: flags&2 != 0}
	var hasSI, hasFN bool
	var namespace byte = 2
	for offset := first; offset+4 <= used; {
		attr := record[offset:used]
		kind := winLE.Uint32(attr)
		if kind == 0xffffffff {
			return info, hasFN && (hasSI || !info.InUse)
		}
		if len(attr) < 16 {
			break
		}
		size := int(winLE.Uint32(attr[4:]))
		if size < 16 || size > len(attr) {
			break
		}
		if (kind == 0x10 || kind == 0x30) && attr[8] == 0 && size >= 24 {
			start, length := int(winLE.Uint16(attr[20:])), int(winLE.Uint32(attr[16:]))
			if start < 24 || start > size || length > size-start || length < 0 {
				return MFTRecordInfo{}, false
			}
			value := attr[start : start+length]
			if kind == 0x10 && length >= 16 {
				info.SICreated, _ = shared.FiletimeToTime(value)
				info.SIModified, _ = shared.FiletimeToTime(value[8:])
				hasSI = true
			}
			if kind == 0x30 && length >= 66 && int(value[64])*2 <= length-66 && (!hasFN || namespace == 2 && value[65] != 2) {
				info.Filename = winUTF16(value[66 : 66+int(value[64])*2])
				info.FNCreated, _ = shared.FiletimeToTime(value[8:])
				info.FNModified, _ = shared.FiletimeToTime(value[16:])
				namespace, hasFN = value[65], info.Filename != ""
			}
		}
		offset += size
	}
	return MFTRecordInfo{}, false
}

func mftRecordFinding(info MFTRecordInfo) (model.ExecArtifactItem, bool) {
	if info.IsDir || info.Filename == "" {
		return model.ExecArtifactItem{}, false
	}
	executable := winExecutable(info.Filename)
	if info.InUse {
		if _, tool := shared.MatchAny(strings.ToLower(info.Filename), execSuspectNames); !executable && !tool {
			return model.ExecArtifactItem{}, false
		}
		return DetectMFTTimestomp(info)
	}
	it := winArtifact("$MFT", info.Filename, "NTFS FILE 记录未在用；无法据此确定删除时间", "")
	if executable {
		winArtifactRisk(&it, model.RiskLow, "$MFT 保留已删除的脚本/可执行文件记录")
	}
	winArtifactPathRisk(&it, info.Filename)
	return it, it.RiskLevel != model.RiskInfo
}

type mftVolumeScan struct {
	items   []model.ExecArtifactItem
	live    map[uint64]int
	scanned uint64
}

func (s *mftVolumeScan) addFinding(info MFTRecordInfo, sequence uint16) {
	item, ok := mftRecordFinding(info)
	if !ok {
		return
	}
	item.Detail = fmt.Sprintf("FILE #%d；%s", s.scanned, item.Detail)
	if info.InUse {
		if s.live == nil {
			s.live = make(map[uint64]int)
		}
		s.live[uint64(sequence)<<48|s.scanned] = len(s.items)
	}
	s.items = append(s.items, item)
}

func (s *mftVolumeScan) enrichFinding(index uint64, path string) bool {
	pos, ok := s.live[index]
	if !ok || !strings.EqualFold(WinBase(path), s.items[pos].Name) {
		return false
	}
	s.items[pos].Detail = path + "；" + s.items[pos].Detail
	return true
}

type mftRun struct{ lcn, clusters int64 }

func mftDataRuns(record []byte, totalClusters int64) []mftRun {
	record, first, used := prepareMFTRecord(record, false)
	for offset := first; offset+16 <= used; {
		attr := record[offset:used]
		size := int(winLE.Uint32(attr[4:]))
		if size < 16 || size > len(attr) {
			break
		}
		if winLE.Uint32(attr) == 0x80 && attr[8] == 1 && attr[9] == 0 && size >= 64 && winLE.Uint64(attr[16:]) == 0 {
			runOffset := int(winLE.Uint16(attr[32:]))
			if runOffset < 64 || runOffset >= size {
				break
			}
			return parseMFTRuns(attr[runOffset:size], totalClusters)
		}
		offset += size
	}
	return nil
}

func parseMFTRuns(data []byte, totalClusters int64) []mftRun {
	var runs []mftRun
	var lcn int64
	var logicalClusters int64
	read := func(value []byte) uint64 {
		var n uint64
		for i, b := range value {
			n |= uint64(b) << (8 * i)
		}
		return n
	}
	for len(data) > 0 && data[0] != 0 {
		n, d := int(data[0]&15), int(data[0]>>4)
		if n == 0 || d == 0 || n > 8 || d > 8 || len(data) < 1+n+d {
			return nil
		}
		clusters := int64(read(data[1 : 1+n]))
		delta := int64(read(data[1+n:1+n+d])<<(64-8*d)) >> (64 - 8*d)
		if delta < -lcn || delta >= totalClusters-lcn || clusters <= 0 || clusters > totalClusters-logicalClusters {
			return nil
		}
		lcn += delta
		if clusters > totalClusters-lcn {
			return nil
		}
		runs = append(runs, mftRun{lcn, clusters})
		logicalClusters += clusters
		data = data[1+n+d:]
	}
	if len(data) == 0 {
		return nil
	}
	return runs
}

func DetectMFTTimestomp(info MFTRecordInfo) (model.ExecArtifactItem, bool) {
	if info.Filename == "" {
		return model.ExecArtifactItem{}, false
	}
	ts := ""
	if !info.SICreated.IsZero() {
		ts = info.SICreated.Local().Format("2006-01-02 15:04:05")
	}
	it := winArtifact("$MFT", info.Filename, fmt.Sprintf("NTFS $SI 创建/修改: %s / %s；$FN 创建/修改: %s / %s",
		info.SICreated, info.SIModified, info.FNCreated, info.FNModified), ts)
	if !info.SICreated.IsZero() && !info.FNCreated.IsZero() && info.FNCreated.Sub(info.SICreated) > time.Hour {
		winArtifactRisk(&it, model.RiskLow, "$SI 创建时间比 $FN 早超过一小时（需结合复制、重命名等行为核实）")
	}
	winArtifactPathRisk(&it, info.Filename)
	return it, it.RiskLevel != model.RiskInfo
}
