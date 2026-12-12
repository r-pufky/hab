package internal

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// MemFileStore is thread-safe memory FileStore for testing without disk I/O.
type MemFileStore struct {
	mu    sync.RWMutex
	cwd   string
	files map[string]memFile
}

type memFile struct {
	data []byte
	perm fs.FileMode
}

func NewMemFileStore() *MemFileStore {
	return &MemFileStore{
		cwd:   "/virtual",
		files: make(map[string]memFile),
	}
}

// Abs returns an absolute representation of path.
func (m *MemFileStore) Abs(path string) (string, error) {
	if filepath.IsAbs(path) {
		return filepath.Clean(path), nil
	}
	m.mu.RLock()
	cwd := m.cwd
	m.mu.RUnlock()

	return filepath.Join(cwd, path), nil
}

// Stat returns a FileInfo describing the named file.
func (m *MemFileStore) Stat(path string) (int64, fs.FileMode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	f, ok := m.files[path]
	if !ok {
		return 0, 0, os.ErrNotExist
	}
	return int64(len(f.data)), f.perm, nil
}

// ReadPrefix reads the first n bytes of a file.
func (m *MemFileStore) ReadPrefix(path string, n int) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	f, ok := m.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	if len(f.data) < n {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, n)
	copy(out, f.data[:n])
	return out, nil
}

// ReadFile reads the named file and returns the contents.
func (m *MemFileStore) ReadFile(path string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	f, ok := m.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	out := make([]byte, len(f.data))
	copy(out, f.data)
	return out, nil
}

// WriteAtomic minimizes risk of non-atomic file writes.
func (m *MemFileStore) WriteAtomic(path string, data []byte, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	copied := make([]byte, len(data))
	copy(copied, data)
	m.files[path] = memFile{data: copied, perm: perm}
	return nil
}

// failingAbsStore wraps FileStore to test error handling when Abs fails.
type failingAbsStore struct {
	FileStore
	absErr error
}

func (f *failingAbsStore) Abs(string) (string, error) {
	return "", f.absErr
}
