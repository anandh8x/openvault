package mover

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
	"golang.org/x/sys/unix"
)

func partitionDeviceNode(block string, partition uint32) (string, string, error) {
	if partition == 0 {
		p, err := resolveBlock(block)
		return p, "", err
	}
	// Find whole block's sysfs dir from serial.
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return "", "", err
	}
	base := ""
	for _, e := range entries {
		data, rerr := os.ReadFile("/sys/block/" + e.Name() + "/serial")
		if rerr == nil && strings.TrimSpace(string(data)) == block {
			base = e.Name()
			break
		}
	}
	if base == "" {
		if m := testBlockMap(); m != nil {
			if _, ok := m[block]; ok {
				return "", "", fmt.Errorf("test file block %s is not a partitioned disk", block)
			}
		}
		return "", "", fmt.Errorf("no block with serial %q for partition lookup", block)
	}
	sub, err := os.ReadDir("/sys/block/" + base)
	if err != nil {
		return "", "", err
	}
	for _, e := range sub {
		pdir := "/sys/block/" + base + "/" + e.Name()
		pb, rerr := os.ReadFile(pdir + "/partition")
		if rerr != nil {
			continue
		}
		var num uint32
		fmt.Sscanf(strings.TrimSpace(string(pb)), "%d", &num)
		if num == partition {
			node, nerr := sysfsPartNode(base, e.Name())
			return node, "", nerr
		}
	}
	return "", "", fmt.Errorf("partition %d not found on block %s", partition, block)
}

func (s *Server) mountRO(req *vault.Request) (*vault.Reply, error) {
	fs := req.Fs
	if fs == "" {
		fs = "ext4"
	}
	if fs != "ext4" && fs != "vfat" {
		return nil, fmt.Errorf("filesystem %q not supported for mounted rescue (use raw export); allowed: ext4, vfat", fs)
	}
	devNode, _, err := partitionDeviceNode(req.Block, req.Partition)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	for _, m := range s.mounts {
		if m.devPath == devNode {
			s.mu.Unlock()
			return nil, fmt.Errorf("device %s already mounted by openvault", devNode)
		}
	}
	s.mu.Unlock()

	mountID := randomID()
	mountDir := filepath.Join("/run/openvault/mnt", mountID)
	// Test override for local non-root testing.
	if rootOverride := os.Getenv("OPENVAULT_TEST_MOUNT_ROOT"); rootOverride != "" {
		mountDir = filepath.Join(rootOverride, mountID)
	}
	if err := os.MkdirAll(mountDir, 0o700); err != nil {
		return nil, err
	}

	data := ""
	if fs == "ext4" {
		data = "noload"
	}
	flags := uintptr(unix.MS_RDONLY | unix.MS_NODEV | unix.MS_NOSUID | unix.MS_NOEXEC)
	if err := unix.Mount(devNode, mountDir, fs, flags, data); err != nil {
		os.Remove(mountDir)
		return nil, fmt.Errorf("mount %s at %s (%s, noload) failed: %w", devNode, mountDir, fs, err)
	}
	dirfd, err := unix.Open(mountDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Unmount(mountDir, unix.MNT_DETACH)
		os.Remove(mountDir)
		return nil, err
	}

	s.mu.Lock()
	s.mounts[mountID] = &mountHandle{id: mountID, mountDir: mountDir, devPath: devNode, dirfd: dirfd, fs: fs}
	s.mu.Unlock()

	return &vault.Reply{MountId: mountID, Info: fs, Size: 0}, nil
}

func (s *Server) getMount(id string) (*mountHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.mounts[id]
	if !ok {
		return nil, errors.New("unknown mount_id")
	}
	return m, nil
}

func (s *Server) unmountOne(id string, forceDetach bool) error {
	s.mu.Lock()
	m, ok := s.mounts[id]
	if ok {
		delete(s.mounts, id)
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	if m.dirfd >= 0 {
		unix.Close(m.dirfd)
		m.dirfd = -1
	}
	err := unix.Unmount(m.mountDir, 0)
	if err != nil && forceDetach {
		_ = unix.Unmount(m.mountDir, unix.MNT_DETACH)
		err = nil
	}
	os.Remove(m.mountDir)
	return err
}

func (s *Server) unmountOp(req *vault.Request) (*vault.Reply, error) {
	if req.MountId == "" {
		s.mu.Lock()
		ids := make([]string, 0, len(s.mounts))
		for id := range s.mounts {
			ids = append(ids, id)
		}
		s.mu.Unlock()
		for _, id := range ids {
			_ = s.unmountOne(id, false)
		}
		return &vault.Reply{Size: uint64(len(ids))}, nil
	}
	if err := s.unmountOne(req.MountId, false); err != nil {
		return nil, err
	}
	return &vault.Reply{}, nil
}
