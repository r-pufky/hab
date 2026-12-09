// Manage storage. Abstracts FS operations so tests can run in memory.

package store

import (
	"os"
	"path/filepath"
)

type Store interface {
	// ReadFile reads entire contents of path and returns the bytes or an error.
	ReadFile(path string) ([]byte, error)

	// WriteAtomic writes data to path with the given file permissions using an
	// atomic replace strategy so partial writes do not corrupt target files.
	WriteAtomic(path string, data []byte, perm os.FileMode) error

	// Rename renames (moves) oldPath to newPath. If newPath already exists
	// and is not a directory, Rename replaces it.
	Rename(oldPath, newPath string) error

	// Remove deletes the file at path, returning an error if deletion fails.
	Remove(path string) error

	// Stat returns file metadata for path or an error if the entry cannot be
	// inspected.
	Stat(path string) (os.FileInfo, error)

	// Glob returns all file paths matching pattern or an error if the pattern
	// is malformed or traversal fails.
	Glob(pattern string) ([]string, error)
}

var (
	_ Store = (*OSStore)(nil)
	_ Store = (*MemStore)(nil)
)

// OSStore implements Store for OS.
type OSStore struct{}

// ReadFile reads entire contents of path and returns the bytes or an error.
func (s *OSStore) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// WriteAtomic writes data to path with the given file permissions using an
// atomic replace strategy so partial writes do not corrupt target files.
func (s *OSStore) WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".hab-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Rename renames (moves) oldPath to newPath. If newPath already exists
// and is not a directory, Rename replaces it.
func (s *OSStore) Rename(oldPath, newPath string) error {
	return os.Rename(oldPath, newPath)
}

// Remove deletes the file at path, returning an error if deletion fails.
func (s *OSStore) Remove(path string) error {
	return os.Remove(path)
}

// Stat returns file metadata for path or an error if the entry cannot be
// inspected.
func (s *OSStore) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

// Glob returns all file paths matching pattern or an error if the pattern
// is malformed or traversal fails.
func (s *OSStore) Glob(pattern string) ([]string, error) {
	return filepath.Glob(pattern)
}
