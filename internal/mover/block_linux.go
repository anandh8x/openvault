package mover

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
		"syscall"
	"time"
	"unsafe"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
	"golang.org/x/sys/unix"
)

const (
	discardIoctl      = 0x1277
	maxDiscardSpan    = 32 * 1024 * 1024
	maxWindowBytes    = 1 << 20
)

var zeroWindow = make([]byte, maxWindowBytes)

func randomID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func testBlockMap() map[string]string {
	raw := os.Getenv("OPENVAULT_TEST_BLOCK_MAP")
	if raw == "" {
		return nil
	}
	m := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func ioctlPtr(fd int, req uintptr, ptr unsafe.Pointer) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(ptr))
	if errno != 0 {
		return errno
	}
	return nil
}

func diskGeometry(fd int) (uint64, uint32, error) {
	var size uint64
	if err := ioctlPtr(fd, uintptr(unix.BLKGETSIZE64), unsafe.Pointer(&size)); err != nil {
		// Regular files (local test hook) do not implement BLKGETSIZE64; use file size.
		var st syscall.Stat_t
		if serr := syscall.Fstat(fd, &st); serr == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG {
			return uint64(st.Size), 512, nil
		}
		return 0, 0, err
	}
	var sec uint32 = 512
	_ = ioctlPtr(fd, uintptr(unix.BLKSSZGET), unsafe.Pointer(&sec))
	if sec == 0 {
		sec = 512
	}
	return size, sec, nil
}

func sysfsDevNode(sysName string) (string, error) {
	base := "/sys/block/" + sysName
	devData, err := os.ReadFile(filepath.Join(base, "dev"))
	if err != nil {
		return "", err
	}
	var major, minor uint64
	fmt.Sscanf(strings.TrimSpace(string(devData)), "%d:%d", &major, &minor)
	candidates := []string{"/dev/" + sysName}
	if filepath.Base(sysName) != sysName {
		candidates = append(candidates, "/dev/block/"+strings.TrimSpace(string(devData)))
	}
	for _, p := range candidates {
		var st syscall.Stat_t
		if err := syscall.Stat(p, &st); err == nil {
			if uint64(st.Rdev) == uint64(unix.Mkdev(uint32(major), uint32(minor))) {
				return p, nil
			}
		}
	}
	// Partition names (vdX1, nvme0n1p1) also live directly under /dev.
	p := "/dev/" + sysName
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("no device node found for %s (major:minor %d:%d)", sysName, major, minor)
}

func findSysBlockBySerial(block string) (string, []string, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return "", nil, err
	}
	matches := []string{}
	seen := []string{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		data, err := os.ReadFile("/sys/block/" + name + "/serial")
		if err != nil {
			continue
		}
		serial := strings.TrimSpace(string(data))
		seen = append(seen, name+":"+serial)
		if serial == block {
			matches = append(matches, name)
		}
	}
	if len(matches) != 1 {
		return "", seen, fmt.Errorf("expected exactly 1 block with serial %q, found %d (present: %v)", block, len(matches), seen)
	}
	p, err := sysfsDevNode(matches[0])
	return p, seen, err
}

func resolveBlock(block string) (string, error) {
	if block == "boot" {
		return "", errors.New("refusing to open rescue VM's own boot block")
	}
	if len(block) == 0 || strings.Contains(block, "/") || strings.ContainsRune(block, 0) {
		return "", errors.New("invalid block name")
	}
	if m := testBlockMap(); m != nil {
		if p, ok := m[block]; ok {
			return p, nil
		}
	}
	if len(block) > 20 {
		return "", fmt.Errorf("block name %q exceeds 20-byte serial limit", block)
	}
	return resolveBlockRetry(block, 30*time.Second)
}

func resolveBlockRetry(block string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		p, seen, err := findSysBlockBySerial(block)
		if err == nil && p != "" {
			// Confirm device node exists and is a block node (or test regular file).
			if _, serr := os.Stat(p); serr == nil {
				return p, nil
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return "", err
			}
			return "", fmt.Errorf("timed out waiting for block serial %q (present serials: %v)", block, seen)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *Server) openBlock(req *vault.Request, write bool) (*vault.Reply, error) {
	devPath, err := resolveBlock(req.Block)
	if err != nil {
		return nil, err
	}
	flags := unix.O_RDONLY | unix.O_CLOEXEC
	if write {
		flags = unix.O_RDWR | unix.O_CLOEXEC
	}
	fd, err := unix.Open(devPath, flags, 0)
	if err != nil {
		return nil, err
	}
	cap, _, err := diskGeometry(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	if req.ExpectedSize > 0 && cap < req.ExpectedSize {
		unix.Close(fd)
		return nil, fmt.Errorf("capacity %d smaller than expected %d", cap, req.ExpectedSize)
	}
	h := &blockHandle{
		id:       randomID(),
		file:     newOSFile(fd, devPath),
		devPath:  devPath,
		block:    req.Block,
		capacity: cap,
		expected: req.ExpectedSize,
		write:    write,
	}
	s.mu.Lock()
	s.handles[h.id] = h
	s.mu.Unlock()
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	return &vault.Reply{Seq: req.Seq, Handle: h.id, Size: limit, Capacity: h.capacity}, nil
}

func (s *Server) getHandle(id string) (*blockHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.handles[id]
	if !ok {
		return nil, errors.New("unknown block handle")
	}
	return h, nil
}

func (s *Server) readAt(req *vault.Request) (*vault.Reply, error) {
	h, err := s.getHandle(req.Handle)
	if err != nil {
		return nil, err
	}
	if req.Length == 0 || req.Length > maxWindowBytes {
		return nil, errors.New("read length must be 1..1MiB")
	}
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	if uint64(req.Offset)+uint64(req.Length) > limit {
		return nil, fmt.Errorf("read range [%d,%d) exceeds limit %d", req.Offset, uint64(req.Offset)+uint64(req.Length), limit)
	}
	buf := make([]byte, req.Length)
	if _, err := h.file.ReadAt(buf, int64(req.Offset)); err != nil && err != io.EOF {
		return nil, err
	}
	if bytes.Equal(buf, zeroWindow[:len(buf)]) {
		return &vault.Reply{Seq: req.Seq, Zero: true, Length: req.Length, Size: limit}, nil
	}
	return &vault.Reply{Seq: req.Seq, Data: buf, Length: req.Length}, nil
}

func (s *Server) writeAt(req *vault.Request) (*vault.Reply, error) {
	h, err := s.getHandle(req.Handle)
	if err != nil {
		return nil, err
	}
	if !h.write {
		return nil, errors.New("handle opened read-only")
	}
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	if len(req.Data) == 0 || uint64(req.Offset)+uint64(len(req.Data)) > limit {
		return nil, fmt.Errorf("invalid write offset=%d len=%d limit=%d", req.Offset, len(req.Data), limit)
	}
	if _, err := h.file.WriteAt(req.Data, int64(req.Offset)); err != nil {
		return nil, err
	}
	return &vault.Reply{Seq: req.Seq, Size: uint64(len(req.Data)), Length: uint32(len(req.Data))}, nil
}

func writeZerosRange(h *blockHandle, offset uint64, length uint64) error {
	remaining := length
	pos := offset
	for remaining > 0 {
		n := uint64(maxWindowBytes)
		if remaining < n {
			n = remaining
		}
		if _, err := h.file.WriteAt(zeroWindow[:n], int64(pos)); err != nil {
			return err
		}
		pos += n
		remaining -= n
	}
	return nil
}

func (s *Server) zeroAt(req *vault.Request) (*vault.Reply, error) {
	h, err := s.getHandle(req.Handle)
	if err != nil {
		return nil, err
	}
	if !h.write {
		return nil, errors.New("handle opened read-only")
	}
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	offset, length := req.Offset, uint64(req.Length)
	if length == 0 || offset+length > limit {
		return nil, fmt.Errorf("invalid zero range offset=%d length=%d limit=%d", offset, length, limit)
	}

	// Write unaligned head/tail bytes explicitly; discard aligned 4 KiB body.
	headEnd := (offset + 4095) &^ 4095
	if headEnd > offset+length {
		headEnd = offset + length
	}
	tailStart := (offset + length) &^ 4095
	if tailStart < headEnd {
		tailStart = headEnd
	}
	if offset < headEnd {
		if err := writeZerosRange(h, offset, headEnd-offset); err != nil {
			return nil, err
		}
	}
	if tailStart < offset+length {
		if err := writeZerosRange(h, tailStart, offset+length-tailStart); err != nil {
			return nil, err
		}
	}

	discarded := uint64(0)
	bodyLen := tailStart - headEnd
	if bodyLen > 0 {
		canDiscard := true
		for span := bodyLen; span > 0; {
			step := uint64(maxDiscardSpan)
			if span < step {
				step = span
			}
			var rng [2]uint64
			rng[0] = headEnd + (bodyLen - span)
			rng[1] = step
			err := ioctlPtr(int(h.file.Fd()), discardIoctl, unsafe.Pointer(&rng[0]))
			if err != nil {
				var errno syscall.Errno
				if errors.As(err, &errno) && (errno == syscall.EINVAL || errno == syscall.ENOTTY || errno == syscall.EOPNOTSUPP) {
					canDiscard = false
					break
				}
				return nil, fmt.Errorf("BLKDISCARD failed at %d len %d: %w", rng[0], rng[1], err)
			}
			discarded += step
			span -= step
		}
		if !canDiscard {
			if err := writeZerosRange(h, headEnd, bodyLen); err != nil {
				return nil, err
			}
			method := "write"
			if discarded > 0 {
				method = "mixed"
			}
			return &vault.Reply{Seq: req.Seq, Method: method, Size: discarded, Length: uint32(bodyLen - discarded)}, nil
		}
	}
	method := "discard"
	if bodyLen == 0 {
		method = "write"
	}
	return &vault.Reply{Seq: req.Seq, Method: method, Size: discarded}, nil
}

func (s *Server) closeHandle(id string) error {
	s.mu.Lock()
	h, ok := s.handles[id]
	if ok {
		delete(s.handles, id)
	}
	s.mu.Unlock()
	if ok {
		return h.file.Close()
	}
	return nil
}

func (s *Server) syncHandle(id string) error {
	h, err := s.getHandle(id)
	if err != nil {
		return err
	}
	return unix.Fdatasync(int(h.file.Fd()))
}

func (s *Server) CloseAll() (int, int) {
	s.mu.Lock()
	hs := make([]*blockHandle, 0, len(s.handles))
	for k, h := range s.handles {
		hs = append(hs, h)
		delete(s.handles, k)
	}
	mountIDs := make([]string, 0, len(s.mounts))
	for id := range s.mounts {
		mountIDs = append(mountIDs, id)
	}
	s.mu.Unlock()
	for _, h := range hs {
		h.file.Close()
	}
	closedM := 0
	for _, id := range mountIDs {
		if s.unmountOne(id, true) == nil {
			closedM++
		}
	}
	return len(hs), closedM
}

func (s *Server) inspect(req *vault.Request) (*vault.Reply, error) {
	devPath, err := resolveBlock(req.Block)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(devPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	cap, sec, err := diskGeometry(fd)
	if err != nil {
		return nil, err
	}

	partitions := []partitionEntry{}
	if m := testBlockMap(); m == nil {
		base := ""
		entries, _ := os.ReadDir("/sys/block")
		for _, e := range entries {
			serial, rerr := os.ReadFile("/sys/block/" + e.Name() + "/serial")
			if rerr == nil && strings.TrimSpace(string(serial)) == req.Block {
				base = e.Name()
				break
			}
		}
		if base != "" {
			partitions = readSysPartitions(base, cap, sec)
		}
	}
	if len(partitions) == 0 {
		partitions = append(partitions, partitionEntry{num: 0, offset: 0, size: cap, dev: devPath, hint: probeFSMagic(devPath, fd, 0)})
	}
	pbParts := make([]*vault.PartitionInfo, 0, len(partitions))
	scheme := "none"
	for _, p := range partitions {
		if p.num > 0 {
			scheme = "gpt"
		}
		pbParts = append(pbParts, &vault.PartitionInfo{
			Number: p.num, Offset: p.offset, Size: p.size, Device: p.dev, FsHint: p.hint,
		})
	}
	return &vault.Reply{Seq: req.Seq, Capacity: cap, Size: cap, Info: scheme, Partitions: pbParts}, nil
}

type partitionEntry struct {
	num    uint32
	offset uint64
	size   uint64
	dev    string
	hint   string
}

func readSysPartitions(base string, cap uint64, sec uint32) []partitionEntry {
	out := []partitionEntry{}
	sub, _ := os.ReadDir("/sys/block/" + base)
	for _, e := range sub {
		pdir := "/sys/block/" + base + "/" + e.Name()
		pnumB, err := os.ReadFile(pdir + "/partition")
		if err != nil {
			continue
		}
		startB, err1 := os.ReadFile(pdir + "/start")
		sizeB, err2 := os.ReadFile(pdir + "/size")
		if err1 != nil || err2 != nil {
			continue
		}
		pnum, _ := strconv.ParseUint(strings.TrimSpace(string(pnumB)), 10, 32)
		start, _ := strconv.ParseUint(strings.TrimSpace(string(startB)), 10, 64)
		size, _ := strconv.ParseUint(strings.TrimSpace(string(sizeB)), 10, 64)
		// Linux sysfs start/size are in 512-byte sectors regardless of logical sector size.
		offset := start * 512
		byteSize := size * 512
		if offset+byteSize > cap {
			continue
		}
		devP := e.Name()
		node, err := sysfsPartNode(base, e.Name())
		if err != nil {
			continue
		}
		devP = node
		hint := fsHintFromPath(node, offset)
		_ = sec
		out = append(out, partitionEntry{num: uint32(pnum), offset: offset, size: byteSize, dev: devP, hint: hint})
	}
	// Sort by partition number for deterministic output.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].num > out[j].num; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

func sysfsPartNode(base, partName string) (string, error) {
	devData, err := os.ReadFile("/sys/block/" + base + "/" + partName + "/dev")
	if err != nil {
		return "", err
	}
	var major, minor uint64
	fmt.Sscanf(strings.TrimSpace(string(devData)), "%d:%d", &major, &minor)
	p := "/dev/" + partName
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err == nil && uint64(st.Rdev) == uint64(unix.Mkdev(uint32(major), uint32(minor))) {
		return p, nil
	}
	return "", fmt.Errorf("partition node not found for %s", partName)
}

func probeFSMagic(path string, fd int, offset uint64) string {
	buf := make([]byte, 65616)
	n, _ := unix.Pread(fd, buf, int64(offset))
	b := buf[:n]
	return magicHint(b)
}

func fsHintFromPath(path string, offset uint64) string {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "unknown"
	}
	defer unix.Close(fd)
	buf := make([]byte, 65616)
	n, _ := unix.Pread(fd, buf, int64(offset))
	return magicHint(buf[:n])
}

func magicHint(b []byte) string {
	at := func(off int, n int) []byte {
		if off+n > len(b) {
			return nil
		}
		return b[off : off+n]
	}
	if bytes.Equal(at(1080, 2), []byte{0x53, 0xef}) {
		return "ext4"
	}
	if string(at(0, 4)) == "XFSB" {
		return "xfs"
	}
	if string(at(65600, 8)) == "_BHRfS_M" {
		return "btrfs"
	}
	if string(at(3, 8)) == "NTFS    " {
		return "ntfs"
	}
	if bytes.Equal(at(0, 6), []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}) {
		return "luks"
	}
	if string(at(82, 8)) == "FAT32   " || string(at(54, 8)) == "FAT16   " || string(at(54, 8)) == "FAT12   " {
		return "vfat"
	}
	if len(b) >= 512 && b[510] == 0x55 && b[511] == 0xaa {
		return "vfat?"
	}
	return "unknown"
}
