package mover

import (
	"context"
	"crypto/sha256"
	"os"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	vault "github.com/anandh8x/openvault/internal/gen/vault"
	"google.golang.org/protobuf/proto"
)

const (
	maxFrameBytes = 8 << 20
	protocolMagic = "openvault-wire/1"
)

type blockHandle struct {
	id       string
	file     fileWrapper
	devPath  string
	block    string
	capacity uint64
	expected uint64
	write    bool
}

type mountHandle struct {
	id       string
	mountDir string
	devPath  string
	dirfd    int
	fs       string
}

func selfBinarySHA() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum[:])
}

type Server struct {
	binSHA      string
	addr        string
	idleTimeout time.Duration

	mu      sync.Mutex
	handles map[string]*blockHandle
	mounts  map[string]*mountHandle

	activeConns int32
	lastActive  atomic.Int64
}

func NewServer(addr string, idleTimeout time.Duration) *Server {
	return &Server{
		binSHA:      selfBinarySHA(),
		addr:        addr,
		idleTimeout: idleTimeout,
		handles:     make(map[string]*blockHandle),
		mounts:      make(map[string]*mountHandle),
	}
}

func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	s.lastActive.Store(time.Now().UnixNano())
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	if s.idleTimeout > 0 {
		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if atomic.LoadInt32(&s.activeConns) == 0 && time.Since(time.Unix(0, s.lastActive.Load())) > s.idleTimeout {
						log.Println("idle timeout reached, shutting down mover")
						ln.Close()
						return
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		s.CloseAll()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		atomic.AddInt32(&s.activeConns, 1)
		s.lastActive.Store(time.Now().UnixNano())
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer atomic.AddInt32(&s.activeConns, -1)
			defer s.lastActive.Store(time.Now().UnixNano())
			defer conn.Close()
			s.serveConn(conn)
		}()
	}
}

func (s *Server) serveConn(conn net.Conn) {
	if err := writeMessage(conn, &vault.Reply{Seq: 0, Info: protocolMagic, Data: []byte(s.binSHA)}); err != nil {
		return
	}
	for {
		req := &vault.Request{}
		if err := readMessage(conn, req); err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("conn read ended: %v", err)
			}
			return
		}
		rep := s.dispatch(req)
		if err := writeMessage(conn, rep); err != nil {
			return
		}
	}
}

func writeMessage(w io.Writer, msg proto.Message) error {
	body, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	if len(body) > maxFrameBytes {
		return errors.New("frame exceeds max size")
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	for written := 0; written < len(frame); {
		n, err := w.Write(frame[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func readMessage(r io.Reader, msg proto.Message) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxFrameBytes {
		return errors.New("invalid frame length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return proto.Unmarshal(buf, msg)
}
