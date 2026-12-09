package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestMemStoreNewMemStore(t *testing.T) {
	s := NewMemStore()
	if s == nil {
		t.Fatal("NewMemStore() returned nil")
	}
	if s.files == nil || s.modes == nil || s.statErr == nil {
		t.Fatal("NewMemStore() did not initialize internal maps")
	}
}

func TestMemStoreSetAndHasFile(t *testing.T) {
	s := NewMemStore()
	path := filepath.Join("/mem", "hab", "secrets.toml")

	if s.HasFile(path) {
		t.Fatal("HasFile=true with no file set, want false")
	}

	orig := []byte(`token = "initial"`)
	s.SetFile(path, orig, 0o640)

	if !s.HasFile(path) {
		t.Fatal("HasFile=false after file set, want true")
	}
	if got := string(s.files[path]); got != `token = "initial"` {
		t.Fatalf("\nGot: %q, Want: token = \"initial\"\n", got)
	}
	if got, want := s.modes[path], os.FileMode(0o640); got != want {
		t.Fatalf("\nGot: %v, Want: %v\n", got, want)
	}

	// Overwrite existing file.
	s.SetFile(path, []byte(`token = "overwritten"`), 0o600)
	if got := string(s.files[path]); got != `token = "overwritten"` {
		t.Fatalf("\nGot: %q, Want: token = \"overwritten\"\n", got)
	}
	if got, want := s.modes[path], os.FileMode(0o600); got != want {
		t.Fatalf("\nGot: %v, Want: %v\n", got, want)
	}
}

func TestMemStoreReadFile(t *testing.T) {
	s := NewMemStore()
	missing := filepath.Join("/mem", "hab", "missing.toml")
	existing := filepath.Join("/mem", "hab", "secrets.toml")

	_, err := s.ReadFile(missing)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("\nGot: %v, Want: fs.ErrNotExist\n", err)
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr.Op != "open" || pathErr.Path != missing {
		t.Fatalf("\nGot: %+v, Want: op=open path=%q\n", pathErr, missing)
	}

	s.SetFile(existing, []byte("secret-data"), 0o600)

	got, err := s.ReadFile(existing)
	if err != nil {
		t.Fatalf("\nGot: err=%v\n", err)
	}
	if string(got) != "secret-data" {
		t.Fatalf("\nGot: %q, Want: secret-data\n", got)
	}

	// Mutating returned slice must not affect subsequent memfile reads.
	got[0] = 'Z'
	gotAgain, err := s.ReadFile(existing)
	if err != nil {
		t.Fatalf("\nGot (mutate read error): %v\n", err)
	}
	if string(gotAgain) != "secret-data" {
		t.Fatalf("\nGot: %q, Want: secret-data (after caller mutation)\n", gotAgain)
	}
}

func TestMemStoreWriteAtomic(t *testing.T) {
	s := NewMemStore()
	path := filepath.Join("/mem", "hab", "secrets.toml")

	orig := []byte(`token = "v1"`)
	if err := s.WriteAtomic(path, orig, 0o640); err != nil {
		t.Fatalf("\nInitial write err: %v\n", err)
	}
	orig[0] = 'X' // Mutate slice to verify memfile isolation.

	got, err := s.ReadFile(path)
	if err != nil {
		t.Fatalf("\nCannot read file: %v\n", err)
	}
	if string(got) != `token = "v1"` {
		t.Fatalf("\nGot: %q, Want: token = \"v1\"\n", got)
	}
	if gotMode, wantMode := s.modes[path], os.FileMode(0o640); gotMode != wantMode {
		t.Fatalf("\nGot: %v, Want: %v\n", gotMode, wantMode)
	}

	// Overwrite with new data and mode.
	if err := s.WriteAtomic(path, []byte(`token = "v2"`), 0o600); err != nil {
		t.Fatalf("\nOverwrite err: %v\n", err)
	}
	got, err = s.ReadFile(path)
	if err != nil || string(got) != `token = "v2"` {
		t.Fatalf("\nGot: (%q, %v), Want: token = \"v2\"\n", got, err)
	}
	if gotMode, wantMode := s.modes[path], os.FileMode(0o600); gotMode != wantMode {
		t.Fatalf("\nGot: %v, Want: %v\n", gotMode, wantMode)
	}

	// Write failures must fail without mutating existing file.
	wantErr := errors.New("write failure")
	s.writeErr = wantErr
	err = s.WriteAtomic(path, []byte(`token = "failed"`), 0o400)
	if !errors.Is(err, wantErr) {
		t.Fatalf("\nGot: %v, Want: %v\n", err, wantErr)
	}
	got, readErr := s.ReadFile(path)
	if readErr != nil || string(got) != `token = "v2"` {
		t.Fatalf("\nGot: (%q, %v), Want: token = \"v2\"\n", got, readErr)
	}
}

func TestMemStoreRename(t *testing.T) {
	s := NewMemStore()
	dir := filepath.Join("/mem", "hab")
	src := filepath.Join(dir, "seed.enc.tmp")
	dst := filepath.Join(dir, "seed.enc")
	missing := filepath.Join(dir, "missing.enc.tmp")

	// Missing source returns fs.ErrNotExist with PathError{Op: "rename"}.
	err := s.Rename(missing, dst)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("\nGot: %v, Want: fs.ErrNotExist\n", err)
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr.Op != "rename" || pathErr.Path != missing {
		t.Fatalf("\nGot: %+v, Want: op=rename path=%q\n", pathErr, missing)
	}

	// Valid rename moves file content and mode, and removes source entry.
	s.SetFile(src, []byte("rotated-seed-bytes"), 0o640)
	if err := s.Rename(src, dst); err != nil {
		t.Fatalf("\nRename(src, dst) err: %v\n", err)
	}
	if s.HasFile(src) {
		t.Fatal("HasFile(src)=true after Rename, want false")
	}
	if _, ok := s.modes[src]; ok {
		t.Fatal("modes entry for src still present after Rename")
	}
	got, err := s.ReadFile(dst)
	if err != nil {
		t.Fatalf("\nReadFile(dst) err: %v\n", err)
	}
	if string(got) != "rotated-seed-bytes" {
		t.Fatalf("\nGot: %q, Want: rotated-seed-bytes\n", got)
	}
	if gotMode, wantMode := s.modes[dst], os.FileMode(0o640); gotMode != wantMode {
		t.Fatalf("\nGot mode: %v, Want mode: %v\n", gotMode, wantMode)
	}

	// Overwriting an existing destination replaces content and mode.
	s.SetFile(src, []byte("newer-seed-bytes"), 0o600)
	if err := s.Rename(src, dst); err != nil {
		t.Fatalf("\nRename overwrite err: %v\n", err)
	}
	if s.HasFile(src) {
		t.Fatal("HasFile(src)=true after overwrite Rename, want false")
	}
	got, err = s.ReadFile(dst)
	if err != nil || string(got) != "newer-seed-bytes" {
		t.Fatalf("\nGot: (%q, %v), Want: newer-seed-bytes\n", got, err)
	}
	if gotMode, wantMode := s.modes[dst], os.FileMode(0o600); gotMode != wantMode {
		t.Fatalf("\nGot overwrite mode: %v, Want mode: %v\n", gotMode, wantMode)
	}

	// Self-rename on existing file is a no-op that preserves data and mode.
	if err := s.Rename(dst, dst); err != nil {
		t.Fatalf("\nSelf-rename err: %v\n", err)
	}
	got, err = s.ReadFile(dst)
	if err != nil || string(got) != "newer-seed-bytes" {
		t.Fatalf("\nAfter self-rename got: (%q, %v), Want: newer-seed-bytes\n", got, err)
	}
	if gotMode, wantMode := s.modes[dst], os.FileMode(0o600); gotMode != wantMode {
		t.Fatalf("\nAfter self-rename mode: %v, Want mode: %v\n", gotMode, wantMode)
	}

	// Self-rename on missing path returns fs.ErrNotExist.
	if err := s.Rename(missing, missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("\nSelf-rename missing got: %v, Want: fs.ErrNotExist\n", err)
	}

	// Rename failure fault injection leaves files and modes untouched.
	s.SetFile(src, []byte("before-fail"), 0o640)
	wantErr := errors.New("rename failure")
	s.renameErr = wantErr
	if err := s.Rename(src, dst); !errors.Is(err, wantErr) {
		t.Fatalf("\nGot: %v, Want: %v\n", err, wantErr)
	}
	if !s.HasFile(src) {
		t.Fatal("HasFile(src)=false after failed Rename, want true")
	}
	got, err = s.ReadFile(dst)
	if err != nil || string(got) != "newer-seed-bytes" {
		t.Fatalf("\nAfter failed Rename dst got: (%q, %v), Want: newer-seed-bytes\n", got, err)
	}
}

func TestMemStoreRemove(t *testing.T) {
	s := NewMemStore()
	path := filepath.Join("/mem", "hab", "secrets.toml")
	missing := filepath.Join("/mem", "hab", "nonexistent.toml")

	if err := s.Remove(missing); err != nil {
		t.Fatalf("\nGot: %v, Want: nil", err)
	}

	s.SetFile(path, []byte("payload"), 0o600)
	if err := s.Remove(path); err != nil {
		t.Fatalf("\nGot: %v, Want: nil", err)
	}
	if s.HasFile(path) {
		t.Fatal("HasFile=true after Remove, want false")
	}
	if _, ok := s.modes[path]; ok {
		t.Fatal("modes entry still present after Remove")
	}

	// Remove failures must error without deleting file.
	s.SetFile(path, []byte("keep-me"), 0o600)
	wantErr := errors.New("remove failure")
	s.remErr = wantErr

	if err := s.Remove(path); !errors.Is(err, wantErr) {
		t.Fatalf("\nGot: %v, Want: %v\n", err, wantErr)
	}
	if !s.HasFile(path) {
		t.Fatal("HasFile=false after failed Remove, want true")
	}
}

func TestMemStoreStat(t *testing.T) {
	s := NewMemStore()
	dir := filepath.Join("/mem", "hab")
	missing := filepath.Join(dir, "missing.dat")
	file := filepath.Join(dir, "secrets.toml")
	zeroModeFile := filepath.Join(dir, "zero-mode.dat")

	// Missing entry ➔ fs.ErrNotExist with PathError{Op: "stat"}.
	_, err := s.Stat(missing)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("\nGot: %v, Want: fs.ErrNotExist\n", err)
	}
	var pathErr *fs.PathError
	if !errors.As(err, &pathErr) || pathErr.Op != "stat" || pathErr.Path != missing {
		t.Fatalf("\nGot: %+v, Want: op=stat path=%q\n", pathErr, missing)
	}

	// Existing file with explicit mode and memFileInfo methods.
	content := []byte("123456")
	s.SetFile(file, content, 0o640)

	info, err := s.Stat(file)
	if err != nil {
		t.Fatalf("\nStat(file) err: %v\n", err)
	}
	if got, want := info.Name(), "secrets.toml"; got != want {
		t.Fatalf("\nName() = %q, want %q\n", got, want)
	}
	if got, want := info.Size(), int64(len(content)); got != want {
		t.Fatalf("\nSize() = %d, want %d\n", got, want)
	}
	if got, want := info.Mode(), os.FileMode(0o640); got != want {
		t.Fatalf("\nMode() = %v, want %v\n", got, want)
	}
	if got, want := info.ModTime(), (time.Time{}); !got.Equal(want) {
		t.Fatalf("\nModTime() = %v, want zero time\n", got)
	}
	if info.IsDir() {
		t.Fatal("IsDir() = true, want false")
	}
	if info.Sys() != nil {
		t.Fatalf("\nSys() = %v, want nil\n", info.Sys())
	}

	// File defaults to 0o600 if undefined.
	s.mu.Lock()
	s.files[zeroModeFile] = []byte("abc")
	s.modes[zeroModeFile] = 0
	s.mu.Unlock()

	zeroInfo, err := s.Stat(zeroModeFile)
	if err != nil {
		t.Fatalf("\nStat(zeroModeFile) err: %v\n", err)
	}
	if got, want := zeroInfo.Mode(), os.FileMode(0o600); got != want {
		t.Fatalf("\nStat(zeroModeFile) mode = %v, want %v\n", got, want)
	}

	wantErr := errors.New("stat failure")
	s.statErr[file] = wantErr
	if _, err := s.Stat(file); !errors.Is(err, wantErr) {
		t.Fatalf("\nStat with statErr = %v, want %v\n", err, wantErr)
	}
}

func TestMemStoreGlob(t *testing.T) {
	s := NewMemStore()
	dir := filepath.Join("/mem", "hab")
	a := filepath.Join(dir, "secrets.toml")
	b := filepath.Join(dir, "secrets.mlkem1024.key.enc")
	c := filepath.Join(dir, "other.txt")

	s.SetFile(a, []byte("a"), 0o600)
	s.SetFile(b, []byte("b"), 0o600)
	s.SetFile(c, []byte("c"), 0o600)

	// Matching subset.
	matches, err := s.Glob(filepath.Join(dir, "secrets.*"))
	if err != nil {
		t.Fatalf("\nGlob matching err: %v\n", err)
	}
	wantMatches := []string{a, b}
	slices.Sort(matches)
	slices.Sort(wantMatches)
	if !slices.Equal(matches, wantMatches) {
		t.Fatalf("\nGlob matches = %v, want %v\n", matches, wantMatches)
	}

	// Non-matching pattern returns empty/nil slice with nil error.
	noMatches, err := s.Glob(filepath.Join(dir, "*.nomatch"))
	if err != nil {
		t.Fatalf("\nGlob non-matching err: %v\n", err)
	}
	if len(noMatches) != 0 {
		t.Fatalf("\nGlob non-matching = %v, want empty\n", noMatches)
	}

	// Malformed pattern returns filepath.ErrBadPattern.
	_, err = s.Glob("[invalid-pattern")
	if !errors.Is(err, filepath.ErrBadPattern) {
		t.Fatalf("\nGlob invalid pattern err = %v, Want: filepath.ErrBadPattern\n", err)
	}

	wantErr := errors.New("glob failure")
	s.globErr = wantErr
	if _, err := s.Glob("*"); !errors.Is(err, wantErr) {
		t.Fatalf("\nGlob with globErr = %v, want %v\n", err, wantErr)
	}
}
