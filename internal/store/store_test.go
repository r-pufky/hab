package store

import (
	"bytes"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
)

// WriteAtomic is the only non-transparent call to os. Filepath cannot be
// mocked without monkey patching. Use tempDir.
func TestOSStoreWriteAtomic(t *testing.T) {
	store := OSStore{}
	dir := t.TempDir()
	target := filepath.Join(dir, "secrets.toml")
	content := []byte("[proxmox]\nendpoint = \"https://hv1.internal:8006\"\n")

	if err := store.WriteAtomic(target, content, 0o600); err != nil {
		t.Fatalf("OSStore.WriteAtomic: %v", err)
	}

	got, err := store.ReadFile(target)
	if err != nil {
		t.Fatalf("OSStore.ReadFile: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("OSStore.ReadFile = %q, want %q", got, content)
	}

	info, err := store.Stat(target)
	if err != nil {
		t.Fatalf("OSStore.Stat: %v", err)
	}
	if info.Name() != "secrets.toml" || info.Size() != int64(len(content)) {
		t.Fatalf(
			"OSStore.Stat = (name=%q, size=%d), want (secrets.toml, %d)",
			info.Name(),
			info.Size(),
			len(content),
		)
	}

	// Atomic overwrite and verify no temp files remain.
	updated := []byte("[proxmox]\ndefault_node = \"hv2\"\n")
	if err := store.WriteAtomic(target, updated, 0o600); err != nil {
		t.Fatalf("OSStore.WriteAtomic overwrite: %v", err)
	}
	gotUpdated, err := store.ReadFile(target)
	if err != nil || !bytes.Equal(gotUpdated, updated) {
		t.Fatalf("after overwrite: got=%q, err=%v", gotUpdated, err)
	}

	tmpMatches, err := store.Glob(filepath.Join(dir, ".pve-ctl-*.tmp"))
	if err != nil {
		t.Fatalf("OSStore.Glob: %v", err)
	}
	if len(tmpMatches) != 0 {
		t.Fatalf("expected no leftover temp files, got %v", tmpMatches)
	}

	// Remove file and verify missing-file errors.
	if err := store.Remove(target); err != nil {
		t.Fatalf("OSStore.Remove: %v", err)
	}
	if _, err := store.ReadFile(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadFile after Remove err = %v, want fs.ErrNotExist", err)
	}
	if _, err := store.Stat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat after Remove err = %v, want fs.ErrNotExist", err)
	}
	if err := store.Remove(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Remove missing file err = %v, want fs.ErrNotExist", err)
	}

	// WriteAtomic failure when parent directory does not exist.
	missingDirTarget := filepath.Join(dir, "nonexistent", "secrets.toml")
	if err := store.WriteAtomic(missingDirTarget, content, 0o600); err == nil {
		t.Fatal("expected WriteAtomic error for missing parent directory")
	}
}
