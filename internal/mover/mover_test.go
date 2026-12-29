package mover

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"golang.org/x/sys/unix"
	"path/filepath"
	"testing"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
)

func TestWireFramingRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	in := &vault.Reply{Seq: 42, Data: []byte("hello world"), Length: 11}
	if err := writeMessage(&buf, in); err != nil {
		t.Fatal(err)
	}
	out := &vault.Reply{}
	if err := readMessage(&buf, out); err != nil {
		t.Fatal(err)
	}
	if out.Seq != 42 || string(out.Data) != "hello world" {
		t.Fatalf("mismatch: %+v", out)
	}
}

func TestCleanRelPath(t *testing.T) {
	cases := map[string]string{
		"/etc/passwd":      "etc/passwd",
		"etc/passwd":       "etc/passwd",
		"../../etc/passwd": "etc/passwd",
		"a/b/../c":         "a/c",
		"/":                "",
		"":                 "",
	}
	for in, want := range cases {
		got, err := cleanRelPath([]byte(in))
		if err != nil || got != want {
			t.Fatalf("cleanRelPath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := cleanRelPath([]byte("a\x00b")); err == nil {
		t.Fatal("expected NUL path error")
	}
}

func TestBlockReadWriteZeroOnTestFile(t *testing.T) {
	tmp := t.TempDir()
	img := filepath.Join(tmp, "disk.img")
	size := int64(2 << 20) // 2 MiB regular file
	raw := make([]byte, size)
	copy(raw[4096:4096+16], []byte("0123456789abcdef"))
	if err := os.WriteFile(img, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m, _ := json.Marshal(map[string]string{"vb0": img})
	t.Setenv("OPENVAULT_TEST_BLOCK_MAP", string(m))

	s := NewServer("127.0.0.1:0", 0)
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		s.serveConn(c2)
	}()
	defer c1.Close()

	// Handshake first frame
	hello := &vault.Reply{}
	if err := readMessage(c1, hello); err != nil || hello.Seq != 0 || hello.Info != protocolMagic {
		t.Fatalf("bad hello: %+v %v", hello, err)
	}

	send := func(r *vault.Request) *vault.Reply {
		r.Seq++
		if err := writeMessage(c1, r); err != nil {
			t.Fatal(err)
		}
		rep := &vault.Reply{}
		if err := readMessage(c1, rep); err != nil {
			t.Fatal(err)
		}
		if rep.Seq != r.Seq {
			t.Fatalf("seq mismatch: %d vs %d", rep.Seq, r.Seq)
		}
		if rep.Error != "" {
			t.Fatalf("op %v failed: %s (errno %d)", r.Op, rep.Error, rep.Errno)
		}
		return rep
	}

	ro := send(&vault.Request{Op: vault.Op_OPEN_RO, Block: "vb0", ExpectedSize: uint64(size)})
	window := send(&vault.Request{Op: vault.Op_READ, Handle: ro.Handle, Offset: 0, Length: 65536})
	if window.Zero {
		t.Fatal("expected nonzero first window (has data at 4096)")
	}
	zeroWin := send(&vault.Request{Op: vault.Op_READ, Handle: ro.Handle, Offset: 65536, Length: 65536})
	if !zeroWin.Zero || len(zeroWin.Data) != 0 {
		t.Fatal("expected zero suppression on empty second window")
	}
	send(&vault.Request{Op: vault.Op_CLOSE, Handle: ro.Handle})

	// Refuse opening rescue's own boot
	bad := &vault.Request{Op: vault.Op_OPEN_RO, Block: "boot"}
	bad.Seq++
	writeMessage(c1, bad)
	badRep := &vault.Reply{}
	readMessage(c1, badRep)
	if badRep.Error == "" {
		t.Fatal("expected refusal to open rescue boot block")
	}
}

func TestListDirUnit(t *testing.T) {
	tmp := t.TempDir()
	os.Mkdir(filepath.Join(tmp, "sub"), 0o755)
	os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(tmp, "b.txt"), []byte("world"), 0o644)

	fd, err := unix.Open(tmp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer("127.0.0.1:0", 0)
	s.mounts["m1"] = &mountHandle{id: "m1", mountDir: tmp, dirfd: fd, fs: "ext4"}

	rep, err := s.listDir(&vault.Request{MountId: "m1", Path: []byte("/"), Offset: 0, Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("listDir root: size=%d len(entries)=%d info=%s", rep.Size, len(rep.Entries), rep.Info)
	for _, e := range rep.Entries {
		t.Logf("  entry: %s kind=%d size=%d mode=%o", string(e.Name), e.Kind, e.Size, e.Mode)
	}
	if len(rep.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(rep.Entries))
	}

	repSub, err := s.listDir(&vault.Request{MountId: "m1", Path: []byte("sub"), Offset: 0, Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("listDir sub: size=%d len(entries)=%d", repSub.Size, len(repSub.Entries))
}
