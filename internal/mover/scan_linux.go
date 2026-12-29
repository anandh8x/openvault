package mover

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
)

const (
	scanChunkSize   = 256 * 1024
	scanReadStep    = 4 * 1024 * 1024
	scanMaxSpan     = 64 * 1024 * 1024
	scanByteBudget  = 2500000 // max raw payload bytes of non-zero chunks per SCAN reply (< 4 MiB frame)
)

var zeroChunk256 = make([]byte, scanChunkSize)

func (s *Server) scanSparse(req *vault.Request) (*vault.Reply, error) {
	h, err := s.getHandle(req.Handle)
	if err != nil {
		return nil, err
	}
	if req.Length == 0 {
		return nil, errors.New("SCAN length must be > 0")
	}
	maxSpan := uint64(req.Length)
	if maxSpan > scanMaxSpan {
		maxSpan = scanMaxSpan
	}
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	if req.Offset >= limit {
		return &vault.Reply{Size: 0, Length: 0}, nil
	}
	if req.Offset+maxSpan > limit {
		maxSpan = limit - req.Offset
	}

	// Scan in 4 MiB reads, processing 256 KiB sub-chunks.
	out := make([]*vault.SparseChunk, 0, 256)
	budget := 0
	covered := uint64(0)
	buf := make([]byte, scanReadStep)

	for covered < maxSpan {
		step := uint64(scanReadStep)
		if maxSpan-covered < step {
			step = maxSpan - covered
		}
		n, rerr := h.file.ReadAt(buf[:step], int64(req.Offset+covered))
		if rerr != nil && rerr != io.EOF {
			return nil, rerr
		}
		if uint64(n) != step {
			return nil, fmt.Errorf("short mover scan read: got %d expected %d", n, step)
		}
		// Iterate 256 KiB sub-chunks within this read step.
		for sub := uint64(0); sub < step; {
			absPos := req.Offset + covered + sub
			rawLen := uint64(scanChunkSize)
			rem := limit - absPos
			if rem < rawLen {
				rawLen = rem
			}
			piece := buf[sub : sub+rawLen]
			isZero := bytes.Equal(piece, zeroChunk256[:rawLen])
			if !isZero {
				addCost := len(piece) + 32
				if len(out) > 0 && budget+addCost > scanByteBudget {
					// Stop before this sub-chunk; return exact logical bytes covered so far.
					return &vault.Reply{Size: covered + sub, Length: uint32(len(out)), Chunks: out}, nil
				}
				cp := make([]byte, len(piece))
				copy(cp, piece)
				out = append(out, &vault.SparseChunk{Index: absPos / scanChunkSize, RawLen: uint32(rawLen), Data: cp})
				budget += addCost
			}
			sub += rawLen
		}
		covered += step
	}
	return &vault.Reply{Size: covered, Length: uint32(len(out)), Chunks: out}, nil
}

func (s *Server) hashDisk(req *vault.Request) (*vault.Reply, error) {
	h, err := s.getHandle(req.Handle)
	if err != nil {
		return nil, err
	}
	limit := h.expected
	if limit == 0 {
		limit = h.capacity
	}
	if req.ExpectedSize > 0 && req.ExpectedSize <= limit {
		limit = req.ExpectedSize
	}
	hasher := sha256.New()
	buf := make([]byte, scanReadStep)
	var done uint64
	for done < limit {
		step := uint64(scanReadStep)
		if limit-done < step {
			step = limit - done
		}
		n, rerr := h.file.ReadAt(buf[:step], int64(done))
		if n > 0 {
			hasher.Write(buf[:n])
			done += uint64(n)
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return nil, rerr
		}
	}
	return &vault.Reply{Data: hasher.Sum(nil), Size: done}, nil
}
