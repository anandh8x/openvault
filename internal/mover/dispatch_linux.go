package mover

import (
	"errors"
	"syscall"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
)

func errnoOf(err error) int32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return int32(errno)
	}
	return int32(syscall.EIO)
}

func (s *Server) dispatch(req *vault.Request) *vault.Reply {
	rep, err := s.handleOp(req)
	if err != nil {
		return &vault.Reply{Seq: req.Seq, Error: err.Error(), Errno: errnoOf(err)}
	}
	if rep == nil {
		rep = &vault.Reply{}
	}
	rep.Seq = req.Seq
	return rep
}

func (s *Server) handleOp(req *vault.Request) (*vault.Reply, error) {
	switch req.Op {
	case vault.Op_PROBE:
		return &vault.Reply{Info: protocolMagic, Size: uint64(osGetuid()), Capacity: 0, Data: []byte(capInfo())}, nil
	case vault.Op_OPEN_RO:
		return s.openBlock(req, false)
	case vault.Op_OPEN_RW:
		return s.openBlock(req, true)
	case vault.Op_READ:
		return s.readAt(req)
	case vault.Op_WRITE:
		return s.writeAt(req)
	case vault.Op_ZERO:
		return s.zeroAt(req)
	case vault.Op_SYNC:
		err := s.syncHandle(req.Handle)
		return &vault.Reply{}, err
	case vault.Op_CLOSE:
		return &vault.Reply{}, s.closeHandle(req.Handle)
	case vault.Op_INSPECT:
		return s.inspect(req)
	case vault.Op_MOUNT_RO:
		return s.mountRO(req)
	case vault.Op_UNMOUNT:
		return s.unmountOp(req)
	case vault.Op_LIST:
		return s.listDir(req)
	case vault.Op_READ_FILE:
		return s.readFile(req)
	case vault.Op_SCAN:
		return s.scanSparse(req)
	case vault.Op_HASH:
		return s.hashDisk(req)
	case vault.Op_CLOSE_ALL:
		nh, nm := s.CloseAll()
		return &vault.Reply{Size: uint64(nh), Length: uint32(nm)}, nil
	default:
		return nil, errors.New("unsupported op")
	}
}

func osGetuid() int { return syscall.Getuid() }

func capInfo() string {
	st, err := syscall.Open("/proc/self/status", syscall.O_RDONLY, 0)
	if err != nil {
		return ""
	}
	defer syscall.Close(st)
	buf := make([]byte, 4096)
	n, _ := syscall.Read(st, buf)
	for line := 0; line < n; {
		next := line
		for next < n && buf[next] != '\n' {
			next++
		}
		s := string(buf[line:next])
		if len(s) > 7 && s[:7] == "CapEff\t" {
			return s[7:]
		}
		line = next + 1
	}
	return ""
}
