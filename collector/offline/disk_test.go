package offline

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"guardian/model"
)

var diskLE = binary.LittleEndian

func mbrEntry(b []byte, i int, typ byte, first, count uint32) {
	entry := b[446+16*i:]
	entry[4] = typ
	diskLE.PutUint32(entry[8:], first)
	diskLE.PutUint32(entry[12:], count)
	diskLE.PutUint16(b[510:], 0xaa55)
}

func gptImage(volume []byte, sector int) []byte {
	const first = 64
	length := (len(volume) + sector - 1) / sector
	tableLen := 128 * 128
	tableSectors := tableLen / sector
	total := first + length + tableSectors + 16
	img := make([]byte, total*sector)
	mbrEntry(img, 0, 0xee, 1, uint32(total-1))
	table := make([]byte, tableLen)
	copy(table, []byte{0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
	for i := 16; i < 32; i++ {
		table[i] = byte(i)
	}
	diskLE.PutUint64(table[32:], first)
	diskLE.PutUint64(table[40:], uint64(first+length-1))
	for i, ch := range utf16.Encode([]rune("Linux 证据")) {
		diskLE.PutUint16(table[56+2*i:], ch)
	}
	writeHeader := func(lba, alternate, tableLBA int) {
		header := img[lba*sector:][:sector]
		copy(header, "EFI PART")
		diskLE.PutUint32(header[8:], 0x10000)
		diskLE.PutUint32(header[12:], 92)
		diskLE.PutUint64(header[24:], uint64(lba))
		diskLE.PutUint64(header[32:], uint64(alternate))
		diskLE.PutUint64(header[40:], uint64(tableSectors+2))
		diskLE.PutUint64(header[48:], uint64(total-tableSectors-2))
		diskLE.PutUint64(header[72:], uint64(tableLBA))
		diskLE.PutUint32(header[80:], 128)
		diskLE.PutUint32(header[84:], 128)
		diskLE.PutUint32(header[88:], crc32.ChecksumIEEE(table))
		diskLE.PutUint32(header[16:], crc32.ChecksumIEEE(header[:92]))
		copy(img[tableLBA*sector:], table)
	}
	writeHeader(1, total-1, 2)
	writeHeader(total-1, 1, total-tableSectors-1)
	copy(img[first*sector:], volume)
	return img
}

func mbrDiskImage(volume []byte, extended bool) []byte {
	length := uint32((len(volume) + 511) / 512)
	const start = 32
	img := make([]byte, int(start+length+16)*512)
	if extended {
		mbrEntry(img, 0, 0x0f, start, length+8)
		mbrEntry(img[start*512:], 0, 0x83, 1, length)
		copy(img[(start+1)*512:], volume)
	} else {
		mbrEntry(img, 0, 0x07, start, length)
		copy(img[start*512:], volume)
	}
	return img
}

func makeExtVolume(t *testing.T, fsType string, planted, htree bool) []byte {
	t.Helper()
	mke2fs, err := exec.LookPath("mke2fs")
	if err != nil {
		t.Skip("mke2fs not available")
	}
	root := t.TempDir()
	put := func(name, value string) {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		writeFixture(t, p, []byte(value))
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
	shadow := "root:*:0:0:99999:7:::\nalice:!:0:0:99999:7:::\n"
	preload := "# no global loaders\n"
	cron := "7 1 * * * root /usr/bin/true\n"
	history := strings.Repeat("echo ordinary-history-marker-with-enough-data-to-span-indirect-block-boundaries\n", 900)
	auth := time.Now().Format(time.RFC3339) + " host sshd[1]: Accepted publickey for alice from 192.0.2.5 port 42 ssh2\n"
	put("etc/ssh/sshd_config", "PermitRootLogin no\nPermitEmptyPasswords no\n")
	put("etc/rc.local", "#!/bin/sh\nexit 0\n")
	put("etc/crontab", "SHELL=/bin/sh\n")
	put("root/.ssh/authorized_keys", "# fixture comment\n")
	if planted {
		passwd += "fixture-admin:x:0:0:Fixture:/root:/bin/bash\nservice:x:800:800:Fixture:/var/lib/service:/tmp/fixture-shell\n"
		shadow += "fixture-admin::0:0:99999:7:::\nservice:!:0:0:99999:7:::\n"
		preload = "/tmp/fixture-hook.so # marker only\n"
		cron = "* * * * * root /tmp/fixture-tool --audit-marker 'bash -i'\n"
		history += fmt.Sprintf("#%d\nprintf 'fixture marker: bash -i /dev/tcp/<redacted>'\n", time.Now().Unix())
		put("home/alice/.zsh_history", fmt.Sprintf(": %d:0;printf 'fixture marker: bash -i'\n", time.Now().Unix()))
		put("root/.ssh/authorized_keys", "environment=\"FIXTURE=yes\" ssh-ed25519 TESTFIXTURE root\n")
		put("etc/ssh/sshd_config", "PermitEmptyPasswords yes\n")
		put("etc/ssh/sshd_config.d/10-fixture.conf", "PermitEmptyPasswords yes\n")
		put("etc/ssh/sshd_config.d/10-fixture.conf.bak", "PermitEmptyPasswords yes\n")
		put("etc/ssh/sshd_config.d/10-fixture.conf.dpkg-old", "PermitEmptyPasswords yes\n")
		auth += strings.Repeat(time.Now().Format(time.RFC3339)+" host sshd[2]: Failed password for fixture from 192.0.2.5 port 42 ssh2\n", 20)
	}
	put("etc/passwd", passwd)
	put("etc/shadow", shadow)
	put("etc/ld.so.preload", preload)
	put("etc/cron.d/fixture", cron)
	put("home/alice/.bash_history", history)
	put("home/alice/.ssh/authorized_keys", "ssh-ed25519 TESTFIXTURE alice\n")
	put("var/log/auth.log", auth)
	if htree {
		for i := range 220 {
			put(fmt.Sprintf("home/entry-%03d-with-sufficient-directory-entry-width", i), "")
		}
	}
	image := filepath.Join(t.TempDir(), "volume.img")
	f, err := os.Create(image)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(16 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mke2fs, "-q", "-t", fsType, "-F", "-b", "1024", "-d", root, image).CombinedOutput(); err != nil {
		t.Fatalf("mke2fs: %v: %s", err, out)
	}
	if htree {
		if checker, err := exec.LookPath("e2fsck"); err == nil {
			out, err := exec.Command(checker, "-fDy", image).CombinedOutput()
			if exit, ok := err.(*exec.ExitError); err != nil && (!ok || exit.ExitCode() > 1) {
				t.Fatalf("e2fsck: %v: %s", err, out)
			}
			if debug, err := exec.LookPath("debugfs"); err == nil {
				out, err := exec.Command(debug, "-R", "htree_dump /home", image).CombinedOutput()
				if err != nil || !bytes.Contains(out, []byte("Root node dump")) {
					t.Fatalf("test image directory not indexed: %v: %s", err, out)
				}
			}
		}
	}
	b, err := os.ReadFile(image)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func checkDiskCoverage(t *testing.T, sources []model.SourceStatus) {
	t.Helper()
	for _, s := range sources {
		if s.Incomplete() || !s.Valid() {
			t.Errorf("unexpected incomplete source: %+v", s)
		}
	}
}

func TestAnalyzeDiskImageGPTCleanExt4(t *testing.T) {
	volume := makeExtVolume(t, "ext4", false, true)
	for _, sector := range []int{512, 4096} {
		t.Run(fmt.Sprint(sector), func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "clean.img")
			writeFixture(t, f, gptImage(volume, sector))
			result, sources := AnalyzeDiskImage(f, 1)
			checkDiskCoverage(t, sources)
			if len(result.Partitions) != 1 {
				t.Fatalf("partitions=%+v; sources=%+v", result.Partitions, sources)
			}
			p := result.Partitions[0]
			if p.Scheme != "gpt" || p.SectorSize != int64(sector) || p.StartLBA != 64 || p.Name != "Linux 证据" ||
				p.TypeGUID != "0FC63DAF-8483-4772-8E79-3D69D8477DE4" || p.Filesystem != "ext4" {
				t.Errorf("unexpected partition: %+v", p)
			}
			if len(result.Findings) != 0 || len(result.Accounts) != 2 || len(result.EventLogs) != 1 ||
				!slices.ContainsFunc(result.Persistence, func(p model.PersistenceItem) bool {
					return p.User == "alice" && strings.HasSuffix(p.Location, "/home/alice/.ssh/authorized_keys")
				}) {
				t.Errorf("unexpected clean result: %+v", result)
			}
		})
	}
}

func TestLinuxArtifactsRotatedAuthLogs(t *testing.T) {
	now := time.Now()
	a := linuxArtifacts{
		readFile: func(name string) ([]byte, int64, error) {
			switch name {
			case "/var/log/auth.log.1":
				return []byte(now.Format(time.RFC3339) + " host sshd[1]: Accepted password for auth-rotated from 192.0.2.5 port 42 ssh2\n" +
					now.Format(time.RFC3339) + " host sshd[1]: Failed password for old-auth from 192.0.2.5 port 42 ssh2\n"), 0, nil
			case "/var/log/secure.1":
				return []byte(now.Format(time.RFC3339) + " host sshd[1]: Accepted password for secure-rotated from 192.0.2.6 port 42 ssh2\n" +
					now.Format(time.RFC3339) + " host sshd[1]: Failed password for old-secure from 192.0.2.6 port 42 ssh2\n"), 0, nil
			case "/var/log/auth.log":
				return []byte(now.Add(time.Minute).Format(time.RFC3339) + " host sshd[1]: Failed password for current-auth from 192.0.2.5 port 42 ssh2\n"), 0, nil
			default:
				return nil, 0, os.ErrNotExist
			}
		},
		listChildren: func(string, bool) ([]string, error) { return nil, os.ErrNotExist },
	}
	var result DiskAnalysisResult
	a.analyze(now.Add(-time.Hour), &result)
	for _, filename := range []string{"/var/log/auth.log.1", "/var/log/secure.1"} {
		if !slices.ContainsFunc(a.sources, func(s model.SourceStatus) bool {
			return s.Source == ":"+filename && s.Status == model.SourceRead
		}) {
			t.Errorf("missing read status for %s", filename)
		}
	}
	for _, user := range []string{"auth-rotated", "secure-rotated"} {
		if !slices.ContainsFunc(result.EventLogs, func(e model.EventLogItem) bool { return strings.Contains(e.Detail, user) }) {
			t.Errorf("missing rotated log event for %s: %+v", user, result.EventLogs)
		}
	}
	if !slices.ContainsFunc(result.EventLogs, func(e model.EventLogItem) bool {
		return e.Time == now.Add(time.Minute).Format(time.RFC3339) && strings.Contains(e.Detail, "current-auth")
	}) {
		t.Errorf("latest failure sample missing: %+v", result.EventLogs)
	}
}

func TestAnalyzeDiskImageMBRExtendedIntrusion(t *testing.T) {
	img := filepath.Join(t.TempDir(), "intrusion.img")
	writeFixture(t, img, mbrDiskImage(makeExtVolume(t, "ext4", true, false), true))
	result, sources := AnalyzeDiskImage(img, 1)
	checkDiskCoverage(t, sources)
	if len(result.Partitions) != 1 || result.Partitions[0].Scheme != "mbr" ||
		result.Partitions[0].Index != 5 || result.Partitions[0].TypeMBR != 0x83 {
		t.Fatalf("partitions=%+v; sources=%+v", result.Partitions, sources)
	}
	if !slices.ContainsFunc(result.Accounts, func(a model.AccountItem) bool {
		return a.Username == "fixture-admin" && a.UID == 0 && a.PasswdStatus == "空口令" && a.RiskLevel == model.RiskHigh
	}) || !slices.ContainsFunc(result.Accounts, func(a model.AccountItem) bool {
		return a.Username == "service" && a.RiskLevel == model.RiskHigh
	}) {
		t.Errorf("missing suspicious accounts: %+v", result.Accounts)
	}
	for _, suffix := range []string{"/etc/ld.so.preload", "/etc/cron.d/fixture", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-fixture.conf", "/root/.ssh/authorized_keys"} {
		if !slices.ContainsFunc(result.Persistence, func(p model.PersistenceItem) bool {
			return strings.HasSuffix(p.Location, suffix) && p.RiskLevel == model.RiskHigh
		}) {
			t.Errorf("missing high-risk artifact %s: %+v", suffix, result.Persistence)
		}
	}
	for _, shell := range []string{"bash", "zsh"} {
		if !slices.ContainsFunc(result.CmdHistory, func(it model.CmdHistoryItem) bool {
			return it.User == "alice" && it.Shell == shell && it.Time != "" && it.RiskLevel == model.RiskHigh
		}) {
			t.Errorf("missing %s history: %+v", shell, result.CmdHistory)
		}
	}
	if slices.ContainsFunc(sources, func(s model.SourceStatus) bool {
		return strings.HasSuffix(s.Source, ".conf.bak") || strings.HasSuffix(s.Source, ".conf.dpkg-old")
	}) || slices.ContainsFunc(result.Persistence, func(p model.PersistenceItem) bool {
		return strings.HasSuffix(p.Location, ".conf.bak") || strings.HasSuffix(p.Location, ".conf.dpkg-old")
	}) {
		t.Error("SSH backup files were analyzed as active snippets")
	}
	if !slices.ContainsFunc(result.EventLogs, func(e model.EventLogItem) bool { return e.RiskScore == 70 }) ||
		len(result.Findings) < 8 {
		t.Errorf("missing auth burst or high-risk findings: %+v", result)
	}
}

func TestAnalyzeDiskImageRawExtLegacy(t *testing.T) {
	for _, kind := range []string{"ext2", "ext3"} {
		t.Run(kind, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "legacy.img")
			writeFixture(t, filename, makeExtVolume(t, kind, true, false))
			result, sources := AnalyzeDiskImage(filename, 1)
			checkDiskCoverage(t, sources)
			if len(result.Partitions) != 1 || result.Partitions[0].Scheme != "raw" || result.Partitions[0].Filesystem != kind ||
				!slices.ContainsFunc(result.CmdHistory, func(i model.CmdHistoryItem) bool { return i.Shell == "bash" && i.RiskScore >= 60 }) {
				t.Errorf("legacy image failed: partitions=%+v history=%+v", result.Partitions, result.CmdHistory)
			}
		})
	}
}

func diskNTFSAttr(kind uint32, value []byte) []byte {
	attr := make([]byte, (24+len(value)+7)&^7)
	diskLE.PutUint32(attr, kind)
	diskLE.PutUint32(attr[4:], uint32(len(attr)))
	diskLE.PutUint32(attr[16:], uint32(len(value)))
	diskLE.PutUint16(attr[20:], 24)
	copy(attr[24:], value)
	return attr
}

func diskMFTFileName(name string, stamp time.Time) []byte {
	n := make([]byte, 66)
	diskLE.PutUint64(n, 5|1<<48)
	diskLE.PutUint64(n[8:], filetimeTicks(stamp))
	diskLE.PutUint64(n[16:], filetimeTicks(stamp))
	n[64], n[65] = byte(len(name)), 1
	for _, ch := range utf16.Encode([]rune(name)) {
		n = diskLE.AppendUint16(n, ch)
	}
	return diskNTFSAttr(0x30, n)
}

func diskMFTRecord(flags uint16, attrs ...[]byte) []byte {
	r := make([]byte, 1024)
	copy(r, "FILE")
	diskLE.PutUint16(r[4:], 48)
	diskLE.PutUint16(r[6:], 3)
	diskLE.PutUint16(r[16:], 1)
	diskLE.PutUint16(r[20:], 56)
	diskLE.PutUint16(r[22:], flags)
	diskLE.PutUint32(r[28:], uint32(len(r)))
	pos := 56
	for _, a := range attrs {
		pos += copy(r[pos:], a)
	}
	diskLE.PutUint32(r[pos:], 0xffffffff)
	diskLE.PutUint32(r[24:], uint32(pos+8))
	diskLE.PutUint16(r[48:], 0x0101)
	for i := 1; i < 3; i++ {
		end := i*512 - 2
		copy(r[48+2*i:], r[end:end+2])
		diskLE.PutUint16(r[end:], 0x0101)
	}
	return r
}

func diskNTFSVolume(now time.Time, corrupt bool) []byte {
	const cluster = 4096
	b := make([]byte, 64*cluster)
	copy(b[3:], "NTFS    ")
	diskLE.PutUint16(b[11:], 512)
	b[13] = 8
	diskLE.PutUint64(b[40:], 64*8)
	diskLE.PutUint64(b[48:], 4)
	b[64] = 0xf6
	diskLE.PutUint16(b[510:], 0xaa55)
	put := func(idx int, data []byte) { copy(b[4*cluster+idx*1024:], data) }
	data := make([]byte, 72)
	diskLE.PutUint32(data, 0x80)
	diskLE.PutUint32(data[4:], uint32(len(data)))
	data[8] = 1
	diskLE.PutUint16(data[32:], 64)
	diskLE.PutUint64(data[48:], 20*1024)
	copy(data[64:], []byte{0x11, 5, 4, 0})
	put(0, diskMFTRecord(1, diskMFTFileName("$MFT", now), data))
	put(5, diskMFTRecord(3, diskMFTFileName(".", now)))
	si := make([]byte, 48)
	old := filetimeTicks(now.AddDate(0, 0, -20))
	diskLE.PutUint64(si, old)
	diskLE.PutUint64(si[8:], old)
	put(16, diskMFTRecord(1, diskNTFSAttr(0x10, si), diskMFTFileName("mimikatz.exe", now), diskNTFSAttr(0x80, []byte("fixture"))))
	put(17, diskMFTRecord(0, diskMFTFileName("deleted.txt", now)))
	put(18, diskMFTRecord(1, diskMFTFileName("normal.txt", now)))
	if corrupt {
		b[4*cluster+18*1024+510] ^= 0xff
	}
	return b
}

func TestAnalyzeDiskImageNTFSTimeline(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name   string
		data   []byte
		scheme string
		status model.SourceState
		count  int
	}{
		{"primary NTFS", mbrDiskImage(diskNTFSVolume(now, false), false), "mbr", model.SourceRead, 3},
		{"raw NTFS with corrupt record", diskNTFSVolume(now, true), "raw", model.SourcePartial, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "ntfs.img")
			writeFixture(t, file, tc.data)
			result, sources := AnalyzeDiskImage(file, 1)
			if len(result.Partitions) != 1 || result.Partitions[0].Scheme != tc.scheme || result.Partitions[0].Filesystem != "ntfs" ||
				len(sources) != 2 || sources[1].Status != tc.status || len(result.FileTimeline) != tc.count {
				t.Fatalf("partitions=%+v sources=%+v files=%+v", result.Partitions, sources, result.FileTimeline)
			}
			if got := result.FileTimeline[0]; got.Name != "mimikatz.exe" || !got.Timestomp || got.TrustUnix <= got.ModUnix ||
				got.RiskLevel != model.RiskHigh || !strings.Contains(strings.Join(got.RiskReasons, " "), "T1070.006") {
				t.Errorf("missing timestomp finding: %+v", got)
			}
			if got := result.FileTimeline[1]; got.Name != "deleted.txt" || len(got.RiskReasons) == 0 || got.Timestomp {
				t.Errorf("missing deleted file evidence: %+v", got)
			}
		})
	}
}

func TestAnalyzeDiskImageSourceFailures(t *testing.T) {
	zero := make([]byte, 8192)
	encrypted := slices.Clone(zero)
	copy(encrypted[3:], "-FVE-FS-")
	badExt := slices.Clone(zero)
	diskLE.PutUint16(badExt[1080:], 0xef53)
	overflow := make([]byte, 16*512)
	mbrEntry(overflow, 0, 0x83, 8, 0xffffffff)
	badGPT := gptImage(zero, 512)
	badGPT[512+16] ^= 1
	badGPT[len(badGPT)-512+16] ^= 1
	backupGPT := gptImage(encrypted, 4096)
	backupGPT[4096+16] ^= 1
	for _, tc := range []struct {
		name        string
		data        []byte
		sourceIndex int
		want        model.SourceState
		reason      string
	}{
		{"missing", nil, 0, model.SourceError, "file"},
		{"truncated image", []byte("short"), 0, model.SourceError, "boot sector"},
		{"bad MBR bounds", overflow, 0, model.SourceError, "MBR partition"},
		{"bad GPT checksums", badGPT, 0, model.SourceError, "checksum"},
		{"backup GPT", backupGPT, 0, model.SourcePartial, "backup GPT"},
		{"unsupported MBR partition", mbrDiskImage(zero, false), 1, model.SourceFormatUnsupported, "unsupported"},
		{"encrypted raw volume", encrypted, 1, model.SourceFormatUnsupported, "bitlocker"},
		{"invalid ext geometry", badExt, 1, model.SourceError, "geometry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "disk.img")
			if tc.data != nil {
				writeFixture(t, file, tc.data)
			}
			result, sources := AnalyzeDiskImage(file, 0)
			if len(sources) <= tc.sourceIndex {
				t.Fatalf("unexpected coverage: %+v", sources)
			}
			s := sources[tc.sourceIndex]
			if !s.Valid() || !s.Incomplete() || s.Status != tc.want || !strings.Contains(s.Detail, tc.reason) || len(result.Findings) != 0 {
				t.Errorf("unexpected source=%+v findings=%+v", s, result.Findings)
			}
		})
	}
}

func TestExtBlockMapping(t *testing.T) {
	const blockSize = 1024
	data := make([]byte, 12*blockSize)
	put := func(block, index int, n uint32) { diskLE.PutUint32(data[block*blockSize+index*4:], n) }
	put(1, 0, 9)
	put(2, 0, 3)
	put(3, 0, 10)
	put(4, 0, 5)
	put(5, 0, 6)
	put(6, 0, 11)
	v := extVolume{r: bytes.NewReader(data), blockSize: blockSize, blocks: 12, cache: make(map[uint64][]byte)}
	in := extInode{}
	for i, n := range []uint32{1, 2, 4} {
		diskLE.PutUint32(in.mapping[(12+i)*4:], n)
	}
	for logical, physical := range map[uint64]uint64{12: 9, 12 + 256: 10, 12 + 256 + 256*256: 11, 13: 0} {
		if got, err := v.dataBlock(in, logical); got != physical || err != nil {
			t.Errorf("indirect block %d: got %d, %v; want %d", logical, got, err, physical)
		}
	}
	in = extInode{flags: extExtents}
	root, leaf := in.mapping[:], data[7*blockSize:8*blockSize]
	for _, b := range [][]byte{root, leaf} {
		diskLE.PutUint16(b, 0xf30a)
		diskLE.PutUint16(b[2:], 1)
		diskLE.PutUint16(b[4:], uint16((len(b)-12)/12))
	}
	diskLE.PutUint16(root[6:], 1)
	diskLE.PutUint32(root[16:], 7)
	diskLE.PutUint16(leaf[16:], 2)
	diskLE.PutUint32(leaf[20:], 9)
	if got, err := v.dataBlock(in, 1); got != 10 || err != nil {
		t.Errorf("external extent leaf: got %d, %v", got, err)
	}
	diskLE.PutUint16(leaf[16:], 14)
	clear(v.cache)
	if _, err := v.dataBlock(in, 1); err == nil {
		t.Error("accepted extent extending past volume")
	}
}
