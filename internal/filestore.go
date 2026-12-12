package internal

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// FileStore abstracts filesystem operations so operations can run against disk
// or memory.
type FileStore interface {
	// Stat returns a FileInfo describing the named file.
	Stat(path string) (size int64, perm fs.FileMode, err error)

	// ReadPrefix reads the first n bytes of a file.
	ReadPrefix(path string, n int) ([]byte, error)

	// ReadFile reads the named file and returns the contents.
	ReadFile(path string) ([]byte, error)

	// WriteAtomic minimizes risk of non-atomic file writes.
	WriteAtomic(path string, data []byte, perm fs.FileMode) error
}

// OSFileStore implements FileStore using the local OS filesystem with atomic
// temp-file replacement.
type OSFileStore struct{}

// Stat returns a FileInfo describing the named file.
func (OSFileStore) Stat(path string) (int64, fs.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	return info.Size(), info.Mode().Perm(), nil
}

// ReadPrefix reads the first n bytes of a file.
func (OSFileStore) ReadPrefix(path string, n int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, n)
	_, err = io.ReadFull(f, buf)
	return buf, err
}

// ReadFile reads the named file and returns the contents.
func (OSFileStore) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// WriteAtomic minimizes risk of non-atomic file writes.
func (OSFileStore) WriteAtomic(targetPath string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".pqenc-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmpFile.Name()

	cleanup := true
	defer func() {
		if cleanup {
			tmpFile.Close()
			os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}

	cleanup = false
	return nil
}

// MemFileStore is thread-safe memory FileStore for testing without disk I/O.
type MemFileStore struct {
	mu    sync.RWMutex
	files map[string]memFile
}

type memFile struct {
	data []byte
	perm fs.FileMode
}

func NewMemFileStore() *MemFileStore {
	return &MemFileStore{files: make(map[string]memFile)}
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
