package mover

import (
	"bytes"
	"os"
	"crypto/sha256"
	"encoding/json"
	"testing"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
)

func TestScanAndHash(t *testing.T) {
	tmp := t.TempDir()
	p := tmp + "/disk.raw"
	size := 10 * 1024 * 1024 + 1234
	raw := make([]byte, size)
	copy(raw[5*scanChunkSize+7:], []byte("tiny marker at chunk 5"))
	copy(raw[6*1024*1024:], bytes.Repeat([]byte("Z"), 300000))
	writeFileBytes(t, p, raw)
	m, _ := json.Marshal(map[string]string{"vb0": p})
	t.Setenv("OPENVAULT_TEST_BLOCK_MAP", string(m))

	s := NewServer("127.0.0.1:0", 0)
	or, err := s.openBlock(&vault.Request{Block: "vb0", ExpectedSize: uint64(size)}, false)
	if err != nil {
		t.Fatal(err)
	}

	wantHash := sha256.Sum256(raw)
	hr, err := s.hashDisk(&vault.Request{Handle: or.Handle, ExpectedSize: uint64(size)})
	if err != nil || !bytes.Equal(hr.Data, wantHash[:]) {
		t.Fatalf("hash mismatch: %x vs %x (%v)", hr.Data, wantHash[:], err)
	}

	// Force small budget to test adaptive early cut across non-zero chunks
	reconstructed := make([]byte, size)
	offset := uint64(0)
	calls := 0
	for offset < uint64(size) {
		sr, err := s.scanSparse(&vault.Request{Handle: or.Handle, Offset: offset, Length: 8 * 1024 * 1024})
		if err != nil {
			t.Fatal(err)
		}
		if sr.Size == 0 && offset < uint64(size) {
			t.Fatal("zero progress from scan")
		}
		for _, sc := range sr.Chunks {
			ln := int(sc.RawLen)
			copy(reconstructed[sc.Index*scanChunkSize:], sc.Data[:ln])
		}
		offset += sr.Size
		calls++
	}
	if !bytes.Equal(reconstructed, raw) {
		t.Fatal("scan reconstruction did not match source bytes")
	}
	t.Logf("scan completed in %d calls covering %d bytes", calls, offset)
	_ = s.closeHandle(or.Handle)
}

func writeFileBytes(t *testing.T, path string, b []byte) {
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
