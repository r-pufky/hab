// In-memory implementation of store interface. For testing use only.

package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Minimal mock file info data.
type memFileInfo struct {
	name string
	size int64
	mode os.FileMode
}

func (m memFileInfo) Name() string       { return m.name }
func (m memFileInfo) Size() int64        { return m.size }
func (m memFileInfo) Mode() os.FileMode  { return m.mode }
func (m memFileInfo) ModTime() time.Time { return time.Time{} }
func (m memFileInfo) IsDir() bool        { return false }
func (m memFileInfo) Sys() any           { return nil }

// MemStore implements Store for in-memory.
type MemStore struct {
	mu        sync.RWMutex
	files     map[string][]byte
	modes     map[string]os.FileMode
	statErr   map[string]error
	writeErr  error
	renameErr error
	remErr    error
	globErr   error
}

func NewMemStore() *MemStore {
	return &MemStore{
		files:   make(map[string][]byte),
		modes:   make(map[string]os.FileMode),
		statErr: make(map[string]error),
	}
}

// SetFile stores a defensive copy of data under name with the specified file
// permissions, creating or overwriting the in-memory file entry.
func (s *MemStore) SetFile(path string, data []byte, perm os.FileMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = append([]byte(nil), data...)
	s.modes[path] = perm
}

// HasFile reports whether an entry with name currently exists in the in-memory
// store.
func (s *MemStore) HasFile(path string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.files[path]
	return ok
}

// ReadFile reads entire contents of path and returns the bytes or an error.
func (s *MemStore) ReadFile(path string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.files[path]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), b...), nil
}

// WriteAtomic writes data to path with the given file permissions using an
// atomic replace strategy so partial writes do not corrupt target files.
func (s *MemStore) WriteAtomic(path string, data []byte, perm os.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return s.writeErr
	}
	s.files[path] = append([]byte(nil), data...)
	s.modes[path] = perm
	return nil
}

// Remove deletes the file at path, returning an error if deletion fails.
func (s *MemStore) Remove(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.remErr != nil {
		return s.remErr
	}
	delete(s.files, path)
	delete(s.modes, path)
	return nil
}

// Rename renames (moves) oldPath to newPath. If newPath already exists
// and is not a directory, Rename replaces it.
func (s *MemStore) Rename(oldPath, newPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renameErr != nil {
		return s.renameErr
	}

	if oldPath == newPath {
		if _, ok := s.files[oldPath]; !ok {
			return &fs.PathError{Op: "rename", Path: oldPath, Err: fs.ErrNotExist}
		}
		return nil
	}

	data, ok := s.files[oldPath]
	if !ok {
		return &fs.PathError{Op: "rename", Path: oldPath, Err: fs.ErrNotExist}
	}

	mode := s.modes[oldPath]
	s.files[newPath] = data
	if mode != 0 {
		s.modes[newPath] = mode
	} else {
		delete(s.modes, newPath)
	}
	delete(s.files, oldPath)
	delete(s.modes, oldPath)
	return nil
}

// Stat returns file metadata for path or an error if the entry cannot be
// inspected.
func (s *MemStore) Stat(path string) (os.FileInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err, ok := s.statErr[path]; ok {
		return nil, err
	}
	b, ok := s.files[path]
	if !ok {
		return nil, &fs.PathError{Op: "stat", Path: path, Err: fs.ErrNotExist}
	}
	mode := s.modes[path]
	if mode == 0 {
		mode = 0o600
	}
	return memFileInfo{
		name: filepath.Base(path),
		size: int64(len(b)),
		mode: mode,
	}, nil
}

// Glob returns all file paths matching pattern or an error if the pattern
// is malformed or traversal fails.
func (s *MemStore) Glob(pattern string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.globErr != nil {
		return nil, s.globErr
	}
	var matches []string
	for k := range s.files {
		matched, err := filepath.Match(pattern, k)
		if err != nil {
			return nil, err
		}
		if matched {
			matches = append(matches, k)
		}
	}
	return matches, nil
}
