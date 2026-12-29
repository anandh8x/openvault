package mover

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"strings"
	"syscall"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
	"golang.org/x/sys/unix"
)

func cleanRelPath(raw []byte) (string, error) {
	if bytes.IndexByte(raw, 0) >= 0 {
		return "", errors.New("path contains NUL")
	}
	s := string(raw)
	if strings.HasPrefix(s, "/") {
		s = s[1:]
	}
	// Normalize and forbid traversal above mount root.
	clean := path.Clean("/" + s)
	rel := strings.TrimPrefix(clean, "/")
	return rel, nil
}

func (s *Server) openDirAt(root int, rel string) (int, error) {
	return unix.Openat2(root, rel, &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC),
		Resolve: uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS),
	})
}

func (s *Server) openFileAt(root int, rel string) (int, error) {
	return unix.Openat2(root, rel, &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK),
		Resolve: uint64(unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_SYMLINKS),
	})
}

func (s *Server) listDir(req *vault.Request) (*vault.Reply, error) {
	m, err := s.getMount(req.MountId)
	if err != nil {
		return nil, err
	}
	rel, err := cleanRelPath(req.Path)
	if err != nil {
		return nil, err
	}
	if rel == "" {
		rel = "."
	}
	fd, err := s.openDirAt(m.dirfd, rel)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	// Collect raw names via ReadDirent on this fd (no path resolution).
	rawNames := make([]string, 0, 128)
	direntBuf := make([]byte, 32768)
	for {
		n, rerr := unix.ReadDirent(fd, direntBuf)
		if rerr != nil {
			return nil, rerr
		}
		if n == 0 {
			break
		}
		_, _, rawNames = unix.ParseDirent(direntBuf[:n], -1, rawNames)
	}
	names := make([]string, 0, len(rawNames))
	for _, name := range rawNames {
		if name != "." && name != ".." && name != "" {
			names = append(names, name)
		}
	}
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j-1] > names[j]; j-- {
			names[j-1], names[j] = names[j], names[j-1]
		}
	}

	maxN := int(req.Length)
	if maxN <= 0 || maxN > 256 {
		maxN = 128
	}
	start := int(req.Offset)
	if start > len(names) {
		start = len(names)
	}
	endIdx := start + maxN
	if endIdx > len(names) {
		endIdx = len(names)
	}

	out := make([]*vault.Entry, 0, endIdx-start)
	for _, name := range names[start:endIdx] {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, fmt.Errorf("fstatat %s: %w", name, err)
		}
		kind := uint32(4)
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFREG:
			kind = 1
		case syscall.S_IFDIR:
			kind = 2
		case syscall.S_IFLNK:
			kind = 3
		}
		e := &vault.Entry{Name: []byte(name), Kind: kind, Size: uint64(st.Size), Mode: uint32(st.Mode)}
		if kind == 3 {
			lbuf := make([]byte, 4096)
			ln, lerr := unix.Readlinkat(fd, name, lbuf)
			if lerr == nil {
				e.Symlink = lbuf[:ln]
			}
		}
		out = append(out, e)
	}
	info := "eof"
	var next uint64
	if endIdx < len(names) {
		info = "more"
		next = uint64(endIdx)
	}
	return &vault.Reply{Entries: out, Info: info, NextOffset: next, Size: uint64(len(names))}, nil
}

func (s *Server) readFile(req *vault.Request) (*vault.Reply, error) {
	m, err := s.getMount(req.MountId)
	if err != nil {
		return nil, err
	}
	if req.Length == 0 || req.Length > 512*1024 {
		return nil, errors.New("read_file length must be 1..524288")
	}
	rel, err := cleanRelPath(req.Path)
	if err != nil {
		return nil, err
	}
	fd, err := s.openFileAt(m.dirfd, rel)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errors.New("refusing non-regular file")
	}
	buf := make([]byte, req.Length)
	n, err := syscall.Pread(fd, buf, int64(req.Offset))
	if err != nil {
		return nil, err
	}
	return &vault.Reply{Data: buf[:n], Length: uint32(n), Size: uint64(st.Size)}, nil
}
