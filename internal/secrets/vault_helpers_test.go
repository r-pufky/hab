package secrets

import (
	"io/fs"

	"github.com/r-pufky/hab/internal/store"
)

// failReader yields valid bytes up to failAfter reads, then returns err.
type failReader struct {
	reads     int
	failAfter int
	err       error
}

func (f *failReader) Read(p []byte) (int, error) {
	if f.reads >= f.failAfter {
		return 0, f.err
	}
	f.reads++
	for i := range p {
		p[i] = byte(i + f.reads)
	}
	return len(p), nil
}

// errStore wraps store.Store to inject deterministic ReadFile or WriteAtomic errors.
type errStore struct {
	store.Store
	readErr     error
	writeErr    error
	renameErr   error
	writes      int
	failWriteAt int // 0-indexed write call to fail; negative disables
}

func (e *errStore) ReadFile(name string) ([]byte, error) {
	if e.readErr != nil {
		return nil, e.readErr
	}
	return e.Store.ReadFile(name)
}

func (e *errStore) WriteAtomic(name string, data []byte, perm fs.FileMode) error {
	if e.failWriteAt >= 0 {
		idx := e.writes
		e.writes++
		if idx == e.failWriteAt {
			return e.writeErr
		}
	} else if e.writeErr != nil {
		return e.writeErr
	}
	return e.Store.WriteAtomic(name, data, perm)
}

func (e *errStore) Rename(oldPath, newPath string) error {
	if e.renameErr != nil {
		return e.renameErr
	}
	return e.Store.Rename(oldPath, newPath)
}
