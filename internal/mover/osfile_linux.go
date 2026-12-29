package mover

import (
	"os"
)

type fileWrapper interface {
	ReadAt(p []byte, off int64) (int, error)
	WriteAt(p []byte, off int64) (int, error)
	Close() error
	Fd() uintptr
}

type osFileWrap struct {
	f *os.File
}

func newOSFile(fd int, name string) fileWrapper {
	return &osFileWrap{f: os.NewFile(uintptr(fd), name)}
}

func (w *osFileWrap) ReadAt(p []byte, off int64) (int, error)  { return w.f.ReadAt(p, off) }
func (w *osFileWrap) WriteAt(p []byte, off int64) (int, error) { return w.f.WriteAt(p, off) }
func (w *osFileWrap) Close() error                              { return w.f.Close() }
func (w *osFileWrap) Fd() uintptr                               { return w.f.Fd() }
