package offline

import (
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"sort"
	"strings"
	"syscall"
)

const (
	extFormatMask = 0xf000
	extDirectory  = 0x4000
	extRegular    = 0x8000
	extSymlink    = 0xa000
	extExtents    = 0x80000
	extInline     = 0x10000000
	extEncrypted  = 0x800
	extCasefold   = 0x40000000
)

type extVolume struct {
	r                                                                               io.ReaderAt
	blockSize, blocks, first, perGroup, inodesPerGroup, inodes, inodeSize, descSize uint64
	incompat, roCompat, compat                                                      uint32
	firstMeta, backup1, backup2                                                     uint32
	cache                                                                           map[uint64][]byte
}

type extInode struct {
	size    uint64
	mtime   int64
	mode    uint16
	flags   uint32
	blocks  uint64
	xattr   uint64
	mapping [60]byte
}

func openExt(r io.ReaderAt, size int64) (*extVolume, error) {
	var sb [1024]byte
	if err := diskRead(r, sb[:], 1024); err != nil {
		return nil, fmt.Errorf("ext superblock: %w", err)
	}
	if u16(sb[56:]) != 0xef53 {
		return nil, errors.New("invalid ext superblock")
	}
	if u32(sb[100:])&0x400 != 0 && ^crc32.Checksum(sb[:1020], crc32.MakeTable(crc32.Castagnoli)) != u32(sb[1020:]) {
		return nil, errors.New("ext superblock checksum mismatch")
	}
	v := &extVolume{
		r: r, first: uint64(u32(sb[20:])), blocks: uint64(u32(sb[4:])),
		perGroup: uint64(u32(sb[32:])), inodesPerGroup: uint64(u32(sb[40:])),
		inodes: uint64(u32(sb[:])), inodeSize: 128, descSize: 32,
		compat: u32(sb[92:]), incompat: u32(sb[96:]), roCompat: u32(sb[100:]),
		firstMeta: u32(sb[260:]), backup1: u32(sb[588:]), backup2: u32(sb[592:]),
		cache: make(map[uint64][]byte),
	}
	const supportedIncompat = 0x2 | 0x4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400 | 0x2000 | 0x4000 | 0x8000 | 0x10000 | 0x20000
	if extra := v.incompat &^ supportedIncompat; extra != 0 {
		return nil, fmt.Errorf("%w: ext incompatibility flags %#x", errDiskUnsupported, extra)
	}
	if v.roCompat&0x200 != 0 {
		return nil, fmt.Errorf("%w: ext bigalloc", errDiskUnsupported)
	}
	logBlock := u32(sb[24:])
	if logBlock > 6 {
		return nil, errors.New("invalid ext block size")
	}
	v.blockSize = uint64(1024) << logBlock
	if u32(sb[76:]) != 0 {
		v.inodeSize = uint64(u16(sb[88:]))
	}
	if v.incompat&0x80 != 0 {
		v.blocks |= uint64(u32(sb[336:])) << 32
		v.descSize = uint64(u16(sb[254:]))
		if v.descSize < 64 {
			return nil, errors.New("invalid ext 64-bit group descriptor size")
		}
	}
	if v.first != boolToUint(v.blockSize == 1024) || v.blocks <= v.first ||
		v.blocks > uint64(size)/v.blockSize || v.perGroup == 0 || v.perGroup > 8*v.blockSize ||
		v.inodes < 2 || v.inodesPerGroup == 0 || v.inodesPerGroup > 8*v.blockSize ||
		v.inodeSize < 128 || v.inodeSize > v.blockSize || v.inodeSize&(v.inodeSize-1) != 0 ||
		v.descSize > v.blockSize || v.descSize&(v.descSize-1) != 0 ||
		(v.inodes-1)/v.inodesPerGroup > (v.blocks-v.first-1)/v.perGroup {
		return nil, errors.New("invalid or truncated ext filesystem geometry")
	}
	root, err := v.inode(2)
	if err != nil {
		return nil, fmt.Errorf("ext root inode: %w", err)
	}
	if root.mode&extFormatMask != extDirectory || root.size == 0 {
		return nil, errors.New("invalid ext root directory")
	}
	return v, nil
}

func boolToUint(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func (v *extVolume) block(n uint64) ([]byte, error) {
	if n == 0 || n >= v.blocks {
		return nil, fmt.Errorf("ext block %d outside volume", n)
	}
	if b, ok := v.cache[n]; ok {
		return b, nil
	}
	b := make([]byte, v.blockSize)
	if err := diskRead(v.r, b, int64(n*v.blockSize)); err != nil {
		return nil, fmt.Errorf("ext block %d: %w", n, err)
	}
	if len(v.cache) >= 128 {
		clear(v.cache)
	}
	v.cache[n] = b
	return b, nil
}

func extPowerOf(n, prime uint64) bool {
	for n > 1 && n%prime == 0 {
		n /= prime
	}
	return n == 1
}

func (v *extVolume) groupHasSuper(group uint64) bool {
	if group == 0 {
		return true
	}
	if v.compat&0x200 != 0 {
		return group == uint64(v.backup1) || group == uint64(v.backup2)
	}
	return v.roCompat&1 == 0 || extPowerOf(group, 3) || extPowerOf(group, 5) || extPowerOf(group, 7)
}

func (v *extVolume) inode(num uint64) (extInode, error) {
	if num == 0 || num > v.inodes {
		return extInode{}, fmt.Errorf("invalid ext inode %d", num)
	}
	group, index := (num-1)/v.inodesPerGroup, (num-1)%v.inodesPerGroup
	perBlock := v.blockSize / v.descSize
	descIndex := group / perBlock
	descBlock := v.first + 1 + descIndex
	if v.incompat&0x10 != 0 && descIndex >= uint64(v.firstMeta) {
		metaGroup := descIndex * perBlock
		descBlock = v.first + metaGroup*v.perGroup + boolToUint(v.groupHasSuper(metaGroup))
	}
	b, err := v.block(descBlock)
	if err != nil {
		return extInode{}, err
	}
	desc := b[(group%perBlock)*v.descSize:]
	table := uint64(u32(desc[8:]))
	if v.descSize >= 64 {
		table |= uint64(u32(desc[40:])) << 32
	}
	if table == 0 || table >= v.blocks || (v.inodesPerGroup*v.inodeSize+v.blockSize-1)/v.blockSize > v.blocks-table {
		return extInode{}, fmt.Errorf("invalid ext inode table for group %d", group)
	}
	off := index * v.inodeSize
	b, err = v.block(table + off/v.blockSize)
	if err != nil {
		return extInode{}, err
	}
	b = b[off%v.blockSize:][:v.inodeSize]
	in := extInode{mode: u16(b), size: uint64(u32(b[4:])), mtime: int64(int32(u32(b[16:]))),
		blocks: uint64(u32(b[28:])), flags: u32(b[32:]), xattr: uint64(u32(b[104:]))}
	switch in.mode & extFormatMask {
	case extRegular, extDirectory:
		in.size |= uint64(u32(b[108:])) << 32
	}
	if v.incompat&0x80 != 0 {
		in.xattr |= uint64(u16(b[118:])) << 32
	}
	if v.roCompat&0x8 != 0 {
		in.blocks |= uint64(u16(b[116:])) << 32
		if in.flags&0x40000 != 0 {
			in.blocks *= v.blockSize / 512
		}
	}
	if len(b) >= 140 && u16(b[128:]) >= 12 {
		in.mtime += int64(u32(b[136:])&3) << 32
	}
	copy(in.mapping[:], b[40:100])
	return in, nil
}

func (v *extVolume) extentBlock(buf []byte, logical uint64, maxDepth int) (uint64, error) {
	if len(buf) < 12 || u16(buf) != 0xf30a {
		return 0, errors.New("invalid ext extent header")
	}
	count, maxEntries, depth := int(u16(buf[2:])), int(u16(buf[4:])), int(u16(buf[6:]))
	if depth > 5 || (maxDepth >= 0 && depth != maxDepth) || maxEntries > (len(buf)-12)/12 ||
		count > maxEntries || (count == 0 && depth != 0) || maxEntries == 0 {
		return 0, errors.New("invalid ext extent tree geometry")
	}
	var prevEnd uint64
	for i := range count {
		e := buf[12+12*i:]
		start := uint64(u32(e))
		if i > 0 && start < prevEnd {
			return 0, errors.New("unordered or overlapping ext extents")
		}
		if depth == 0 {
			length := uint64(u16(e[4:]))
			unwritten := length > 32768
			if unwritten {
				length -= 32768
			}
			physical := uint64(u16(e[6:]))<<32 | uint64(u32(e[8:]))
			if length == 0 || start+length > 1<<32 || physical == 0 || physical >= v.blocks || length > v.blocks-physical {
				return 0, errors.New("invalid ext extent range")
			}
			prevEnd = start + length
		} else {
			prevEnd = start + 1
		}
	}
	i := sort.Search(count, func(i int) bool { return uint64(u32(buf[12+12*i:])) > logical }) - 1
	if i < 0 {
		return 0, nil
	}
	e := buf[12+12*i:]
	if depth == 0 {
		length := uint64(u16(e[4:]))
		delta := logical - uint64(u32(e))
		if length > 32768 || delta >= length {
			return 0, nil
		}
		return (uint64(u16(e[6:]))<<32 | uint64(u32(e[8:]))) + delta, nil
	}
	physical := uint64(u16(e[8:]))<<32 | uint64(u32(e[4:]))
	child, err := v.block(physical)
	if err != nil {
		return 0, err
	}
	return v.extentBlock(child, logical, depth-1)
}

func (v *extVolume) dataBlock(in extInode, logical uint64) (uint64, error) {
	if in.flags&(extInline|extEncrypted|extCasefold) != 0 {
		return 0, fmt.Errorf("%w: ext inode flags %#x", errDiskUnsupported, in.flags&(extInline|extEncrypted|extCasefold))
	}
	if in.flags&extExtents != 0 {
		return v.extentBlock(in.mapping[:], logical, -1)
	}
	if logical < 12 {
		return uint64(u32(in.mapping[4*logical:])), nil
	}
	logical -= 12
	ptrs := v.blockSize / 4
	for levels, span := 1, ptrs; levels <= 3; levels, span = levels+1, span*ptrs {
		if logical >= span {
			logical -= span
			continue
		}
		pointer := uint64(u32(in.mapping[4*(11+levels):]))
		for range levels {
			if pointer == 0 {
				return 0, nil
			}
			b, err := v.block(pointer)
			if err != nil {
				return 0, err
			}
			span /= ptrs
			pointer = uint64(u32(b[4*(logical/span):]))
			logical %= span
		}
		return pointer, nil
	}
	return 0, errors.New("ext logical block exceeds triple-indirect address range")
}

func (v *extVolume) contents(in extInode, limit uint64) ([]byte, error) {
	if in.flags&(extInline|extEncrypted) != 0 {
		return nil, fmt.Errorf("%w: ext inode flags %#x", errDiskUnsupported, in.flags&(extInline|extEncrypted))
	}
	end := min(in.size, limit)
	b := make([]byte, end)
	for off := uint64(0); off < end; off += v.blockSize {
		n, err := v.dataBlock(in, off/v.blockSize)
		if err != nil {
			return b[:off], err
		}
		if n == 0 {
			continue
		}
		data, err := v.block(n)
		if err != nil {
			return b[:off], err
		}
		copy(b[off:], data)
	}
	if in.size > limit {
		return b, fmt.Errorf("file size %d exceeds read limit %d bytes", in.size, limit)
	}
	return b, nil
}

func (v *extVolume) walkDir(in extInode, visit func(string, uint64) bool) error {
	if in.mode&extFormatMask != extDirectory {
		return syscall.ENOTDIR
	}
	if in.flags&(extInline|extEncrypted|extCasefold) != 0 {
		return fmt.Errorf("%w: ext directory flags %#x", errDiskUnsupported, in.flags)
	}
	if in.size == 0 || in.size%v.blockSize != 0 {
		return errors.New("invalid ext directory size")
	}
	const limit = 64 << 20
	for off := uint64(0); off < min(in.size, limit); off += v.blockSize {
		n, err := v.dataBlock(in, off/v.blockSize)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("hole in ext directory at offset %#x", off)
		}
		b, err := v.block(n)
		if err != nil {
			return err
		}
		// Htree nodes are encoded as unused dirents; scanning every logical
		// block preserves all leaves without relying on a name hash variant.
		for pos := 0; pos < len(b); {
			entry := b[pos:]
			if len(entry) < 8 {
				return errors.New("truncated ext directory entry")
			}
			num, length := uint64(u32(entry)), int(u16(entry[4:]))
			if v.blockSize == 65536 {
				switch length {
				case 0, 65535:
					length = 65536
				default:
					length = (length & 65532) | (length&3)<<16
				}
			}
			if length < 8 || length%4 != 0 || length > len(entry) {
				return errors.New("invalid ext directory entry length")
			}
			pos += length
			if num == 0 {
				continue
			}
			nameLen := int(entry[6])
			if v.incompat&2 == 0 {
				nameLen = int(u16(entry[6:]))
			}
			if num > v.inodes || nameLen == 0 || nameLen > 255 || nameLen > length-8 {
				return errors.New("invalid ext directory entry")
			}
			name := string(entry[8 : 8+nameLen])
			if strings.ContainsAny(name, "/\x00") {
				return errors.New("invalid ext directory name")
			}
			if name != "." && name != ".." && visit(name, num) {
				return nil
			}
		}
	}
	if in.size > limit {
		return errors.New("ext directory exceeds traversal limit")
	}
	return nil
}

func (v *extVolume) lookup(path string) (extInode, error) {
	root, err := v.inode(2)
	if err != nil {
		return extInode{}, err
	}
	stack := []extInode{root}
	pending := strings.Split(path, "/")
	links, components := 0, 0
	for len(pending) != 0 {
		name := pending[0]
		pending = pending[1:]
		if name == "" || name == "." {
			continue
		}
		components++
		if components > 1024 {
			return extInode{}, errors.New("ext path resolution limit exceeded")
		}
		if name == ".." {
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		var num uint64
		err := v.walkDir(stack[len(stack)-1], func(n string, inode uint64) bool {
			if n == name {
				num = inode
				return true
			}
			return false
		})
		switch {
		case err != nil:
			return extInode{}, err
		case num == 0:
			return extInode{}, fs.ErrNotExist
		}
		in, err := v.inode(num)
		if err != nil {
			return extInode{}, err
		}
		if in.mode&extFormatMask != extSymlink {
			stack = append(stack, in)
			continue
		}
		links++
		if links > 40 || in.size == 0 || in.size > 4096 {
			return extInode{}, errors.New("invalid or cyclic ext symbolic link")
		}
		if in.flags&extEncrypted != 0 {
			return extInode{}, fmt.Errorf("%w: encrypted ext symbolic link", errDiskUnsupported)
		}
		var data []byte
		if in.size <= 60 && in.blocks == boolToUint(in.xattr != 0)*(v.blockSize/512) && in.flags&extExtents == 0 {
			data = in.mapping[:in.size]
		} else if data, err = v.contents(in, 4096); err != nil {
			return extInode{}, err
		}
		target := string(data)
		if strings.ContainsRune(target, 0) {
			return extInode{}, errors.New("invalid ext symbolic link target")
		}
		if strings.HasPrefix(target, "/") {
			stack = stack[:1]
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return stack[len(stack)-1], nil
}
