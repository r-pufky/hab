package secrets

import (
	"bytes"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal/store"
)

// Only test new code not already tested functions.

func TestVault_EncryptFile(t *testing.T) {
	const filePath = "/vault/data/secret.txt"

	t.Run("rejects invalid paths", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		err = v.EncryptFile("relative/secret.txt")
		if err == nil {
			t.Fatal("expected error for relative path, got nil")
		}
		if !strings.Contains(err.Error(), "encrypt file requires absolute path") {
			t.Fatalf("unexpected error: %v", err)
		}

		err = v.EncryptFile("")
		if err == nil {
			t.Fatal("expected error for empty path, got nil")
		}
		if !strings.Contains(err.Error(), "encrypt file requires absolute path") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("skips already encrypted file", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("test-password"), nil
		}

		plaintext := []byte("sensitive-record")
		if err := mem.WriteAtomic(filePath, plaintext, 0o600); err != nil {
			t.Fatalf("seed plaintext: %v", err)
		}
		if err := v.EncryptFile(filePath); err != nil {
			t.Fatalf("first EncryptFile: %v", err)
		}

		firstCiphertext, err := mem.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read first ciphertext: %v", err)
		}

		if err := v.EncryptFile(filePath); err != nil {
			t.Fatalf("second EncryptFile: %v", err)
		}

		secondCiphertext, err := mem.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read second ciphertext: %v", err)
		}
		if !bytes.Equal(firstCiphertext, secondCiphertext) {
			t.Fatal("expected already-encrypted file to remain unchanged on second call")
		}
	})

	t.Run("encrypts plaintext file", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("test-password"), nil
		}

		plaintext := []byte("top-secret-payload")
		if err := mem.WriteAtomic(filePath, plaintext, 0o600); err != nil {
			t.Fatalf("write plaintext: %v", err)
		}

		if err := v.EncryptFile(filePath); err != nil {
			t.Fatalf("EncryptFile: %v", err)
		}

		sealed, err := mem.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read sealed file: %v", err)
		}
		if !isEncrypted(sealed) {
			t.Fatal("expected output to pass isEncrypted")
		}
		if bytes.Contains(sealed, plaintext) {
			t.Fatal("expected plaintext not to appear in ciphertext envelope")
		}
	})
}

func TestVault_DecryptFile(t *testing.T) {
	const filePath = "/vault/data/secret.txt"

	t.Run("rejects invalid paths", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		err = v.DecryptFile("relative/secret.txt")
		if err == nil {
			t.Fatal("expected error for relative path, got nil")
		}
		if !strings.Contains(err.Error(), "decrypt file requires absolute path") {
			t.Fatalf("unexpected error: %v", err)
		}

		err = v.DecryptFile("")
		if err == nil {
			t.Fatal("expected error for empty path, got nil")
		}
		if !strings.Contains(err.Error(), "decrypt file requires absolute path") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("skips unencrypted file", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("test-password"), nil
		}

		plaintext := []byte("plain-unencrypted-record")
		if err := mem.WriteAtomic(filePath, plaintext, 0o600); err != nil {
			t.Fatalf("seed plaintext: %v", err)
		}

		if err := v.DecryptFile(filePath); err != nil {
			t.Fatalf("DecryptFile: %v", err)
		}

		got, err := mem.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read file after DecryptFile: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatal("expected unencrypted file to remain unchanged")
		}
	})

	t.Run("decrypts encrypted file", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("test-password"), nil
		}

		plaintext := []byte("top-secret-payload")
		if err := mem.WriteAtomic(filePath, plaintext, 0o600); err != nil {
			t.Fatalf("write plaintext: %v", err)
		}
		if err := v.EncryptFile(filePath); err != nil {
			t.Fatalf("EncryptFile: %v", err)
		}

		if err := v.DecryptFile(filePath); err != nil {
			t.Fatalf("DecryptFile: %v", err)
		}

		got, err := mem.ReadFile(filePath)
		if err != nil {
			t.Fatalf("read decrypted file: %v", err)
		}
		if isEncrypted(got) {
			t.Fatal("expected decrypted output not to satisfy isEncrypted")
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("decrypted content = %q, want %q", got, plaintext)
		}
	})
}

func TestVault_rollbackVaultFiles(t *testing.T) {
	const (
		fileA = "/vault/data/a.enc"
		fileB = "/vault/data/b.enc"
		fileC = "/vault/data/c.enc"
	)

	t.Run("handles empty writtenPaths slice", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		origStore := store.NewMemStore()
		if err := v.rollbackVaultFiles(origStore, nil); err != nil {
			t.Fatalf("rollbackVaultFiles(nil) unexpected error: %v", err)
		}
		if err := v.rollbackVaultFiles(origStore, []string{}); err != nil {
			t.Fatalf("rollbackVaultFiles([]) unexpected error: %v", err)
		}
	})

	t.Run("restores original contents for all written paths", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		origA := []byte("orig-a")
		origB := []byte("orig-b")
		origStore := store.NewMemStore()
		if err := origStore.WriteAtomic(fileA, origA, 0o600); err != nil {
			t.Fatalf("seed origStore A: %v", err)
		}
		if err := origStore.WriteAtomic(fileB, origB, 0o600); err != nil {
			t.Fatalf("seed origStore B: %v", err)
		}

		if err := mem.WriteAtomic(fileA, []byte("mutated-a"), 0o600); err != nil {
			t.Fatalf("seed mutated A: %v", err)
		}
		if err := mem.WriteAtomic(fileB, []byte("mutated-b"), 0o600); err != nil {
			t.Fatalf("seed mutated B: %v", err)
		}

		if err := v.rollbackVaultFiles(origStore, []string{fileA, fileB}); err != nil {
			t.Fatalf("rollbackVaultFiles() unexpected error: %v", err)
		}

		gotA, err := mem.ReadFile(fileA)
		if err != nil || !bytes.Equal(gotA, origA) {
			t.Fatalf("fileA after rollback=(%q, %v), want %q", gotA, err, origA)
		}
		gotB, err := mem.ReadFile(fileB)
		if err != nil || !bytes.Equal(gotB, origB) {
			t.Fatalf("fileB after rollback=(%q, %v), want %q", gotB, err, origB)
		}
	})

	t.Run("records first read error and continues rolling back remaining files", func(t *testing.T) {
		mem := store.NewMemStore()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     mem,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		origB := []byte("orig-b")
		origStore := store.NewMemStore()
		// fileA omitted to trigger ReadFile error.
		if err := origStore.WriteAtomic(fileB, origB, 0o600); err != nil {
			t.Fatalf("seed origStore B: %v", err)
		}

		if err := mem.WriteAtomic(fileB, []byte("mutated-b"), 0o600); err != nil {
			t.Fatalf("seed mutated B: %v", err)
		}

		err = v.rollbackVaultFiles(origStore, []string{fileA, fileB})
		if err == nil {
			t.Fatal("expected error when snapshot is missing, got nil")
		}
		if !strings.Contains(err.Error(), "read original snapshot for "+fileA) {
			t.Fatalf("unexpected error: %v", err)
		}

		gotB, readErr := mem.ReadFile(fileB)
		if readErr != nil || !bytes.Equal(gotB, origB) {
			t.Fatalf("expected fileB to still be restored despite earlier error, got (%q, %v), want %q", gotB, readErr, origB)
		}
	})

	t.Run("returns first write error when WriteAtomic fails and continues", func(t *testing.T) {
		mem := store.NewMemStore()
		writeErr := errors.New("restore write failed")

		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     &errStore{Store: mem, writeErr: writeErr},
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		origStore := store.NewMemStore()
		for _, p := range []string{fileA, fileB, fileC} {
			if err := origStore.WriteAtomic(p, []byte("orig-"+filepath.Base(p)), 0o600); err != nil {
				t.Fatalf("seed origStore %s: %v", p, err)
			}
		}

		err = v.rollbackVaultFiles(origStore, []string{fileA, fileB, fileC})
		if err == nil {
			t.Fatal("expected error from failing WriteAtomic, got nil")
		}
		if !errors.Is(err, writeErr) {
			t.Fatalf("expected wrapped writeErr, got: %v", err)
		}
		if !strings.Contains(err.Error(), "restore original vault file "+fileA) {
			t.Fatalf("expected first error to reference %s, got: %v", fileA, err)
		}
	})
}

func TestVault_Rotate(t *testing.T) {
	const (
		fileA = "/vault/data/a.txt"
		fileB = "/vault/data/b.txt"
	)

	newTestVault := func(t *testing.T, fs store.Store) *Vault {
		t.Helper()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     fs,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}
		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("test-password"), nil
		}
		return v
	}

	writeAndEncrypt := func(t *testing.T, v *Vault, fs store.Store, path string, plaintext []byte) []byte {
		t.Helper()
		if err := fs.WriteAtomic(path, plaintext, 0o600); err != nil {
			t.Fatalf("write plaintext %s: %v", path, err)
		}
		if err := v.EncryptFile(path); err != nil {
			t.Fatalf("EncryptFile(%s): %v", path, err)
		}
		enc, err := fs.ReadFile(path)
		if err != nil {
			t.Fatalf("read encrypted %s: %v", path, err)
		}
		return enc
	}

	t.Run("rejects non-absolute paths", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		for _, badPath := range []string{"relative/a.txt", ""} {
			err := v.Rotate([]string{badPath})
			if err == nil {
				t.Fatalf("expected error for path %q, got nil", badPath)
			}
			if !strings.Contains(err.Error(), "rotate requires absolute path") {
				t.Fatalf("unexpected error for %q: %v", badPath, err)
			}
		}
	})

	t.Run("fails when vault file does not exist", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		err := v.Rotate([]string{"/vault/data/missing.txt"})
		if err == nil {
			t.Fatal("expected error for missing file, got nil")
		}
		if !strings.Contains(err.Error(), "read original vault file") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("fails when loading current seed fails", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		writeAndEncrypt(t, v, mem, fileA, []byte("secret-a"))
		if err := mem.WriteAtomic(v.seedPath(), []byte("invalid-encrypted-seed"), 0o600); err != nil {
			t.Fatalf("write invalid seed: %v", err)
		}

		err := v.Rotate([]string{fileA})
		if err == nil {
			t.Fatal("expected error when loading current seed fails, got nil")
		}
		if !strings.Contains(err.Error(), "load current seed") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("fails when generating new seed fails", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		writeAndEncrypt(t, v, mem, fileA, []byte("secret-a"))
		wantErr := errors.New("entropy failure")
		v.rng = &failReader{failAfter: 0, err: wantErr}

		err := v.Rotate([]string{fileA})
		if err == nil {
			t.Fatal("expected error when seed generation fails, got nil")
		}
		if !strings.Contains(err.Error(), "generate rotated seed") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("fails when staging temporary seed fails", func(t *testing.T) {
		mem := store.NewMemStore()
		setupVault := newTestVault(t, mem)
		writeAndEncrypt(t, setupVault, mem, fileA, []byte("secret-a"))

		stageErr := errors.New("stage seed write error")
		fs := &errStore{Store: mem, writeErr: stageErr}
		v := newTestVault(t, fs)

		err := v.Rotate([]string{fileA})
		if err == nil {
			t.Fatal("expected error when writing temporary seed fails, got nil")
		}
		if !errors.Is(err, stageErr) {
			t.Fatalf("expected wrapped stageErr, got: %v", err)
		}
		if !strings.Contains(err.Error(), "write temporary seed") {
			t.Fatalf("unexpected error: %v", err)
		}
		if mem.HasFile(v.seedPath() + ".tmp") {
			t.Fatal("expected temporary seed file not to remain after failed write")
		}
	})

	t.Run("cleans up temporary seed when decrypting existing file fails", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		// Initialize vault seed, then write corrupt ciphertext to fileA.
		writeAndEncrypt(t, v, mem, fileA, []byte("initial"))
		if err := mem.WriteAtomic(fileA, []byte("not-a-valid-ciphertext"), 0o600); err != nil {
			t.Fatalf("overwrite fileA with invalid ciphertext: %v", err)
		}

		err := v.Rotate([]string{fileA})
		if err == nil {
			t.Fatal("expected error decrypting invalid ciphertext, got nil")
		}
		if !strings.Contains(err.Error(), "decrypt vault file") {
			t.Fatalf("unexpected error: %v", err)
		}
		if mem.HasFile(v.seedPath() + ".tmp") {
			t.Fatal("expected temporary seed to be cleaned up on decrypt failure")
		}
	})

	t.Run("rolls back previously written files when writing second file fails", func(t *testing.T) {
		mem := store.NewMemStore()
		setupVault := newTestVault(t, mem)
		origEncA := writeAndEncrypt(t, setupVault, mem, fileA, []byte("plain-a"))
		origEncB := writeAndEncrypt(t, setupVault, mem, fileB, []byte("plain-b"))

		writeFailErr := errors.New("second file write error")
		// 1st write is tmpSeedPath, 2nd write is fileA (succeeds), 3rd write is fileB (fails)
		fs := &errStore{Store: mem, writeErr: writeFailErr, failWriteAt: 2}
		v := newTestVault(t, fs)

		err := v.Rotate([]string{fileA, fileB})
		if err == nil {
			t.Fatal("expected error on second file write, got nil")
		}
		if !errors.Is(err, writeFailErr) {
			t.Fatalf("expected wrapped writeFailErr, got: %v", err)
		}
		if !strings.Contains(err.Error(), "(rolled back)") {
			t.Fatalf("expected rolled back message, got: %v", err)
		}
		if mem.HasFile(v.seedPath() + ".tmp") {
			t.Fatal("expected temporary seed to be cleaned up after rollback")
		}

		gotA, readErr := mem.ReadFile(fileA)
		if readErr != nil || !bytes.Equal(gotA, origEncA) {
			t.Fatal("expected fileA to be rolled back to original ciphertext")
		}
		gotB, readErr := mem.ReadFile(fileB)
		if readErr != nil || !bytes.Equal(gotB, origEncB) {
			t.Fatal("expected fileB to remain original ciphertext")
		}
	})

	t.Run("rolls back files when promoting temporary seed fails", func(t *testing.T) {
		mem := store.NewMemStore()
		setupVault := newTestVault(t, mem)
		origEncA := writeAndEncrypt(t, setupVault, mem, fileA, []byte("plain-a"))
		origEncB := writeAndEncrypt(t, setupVault, mem, fileB, []byte("plain-b"))

		origSeed, err := mem.ReadFile(setupVault.seedPath())
		if err != nil {
			t.Fatalf("read original seed: %v", err)
		}

		renameErr := errors.New("rename seed failure")
		fs := &errStore{Store: mem, renameErr: renameErr, failWriteAt: -1}
		v := newTestVault(t, fs)

		err = v.Rotate([]string{fileA, fileB})
		if err == nil {
			t.Fatal("expected error when promoting seed fails, got nil")
		}
		if !errors.Is(err, renameErr) {
			t.Fatalf("expected wrapped renameErr, got: %v", err)
		}
		if !strings.Contains(err.Error(), "(rolled back)") {
			t.Fatalf("expected rolled back message, got: %v", err)
		}
		if mem.HasFile(v.seedPath() + ".tmp") {
			t.Fatal("expected temporary seed to be cleaned up when rename fails")
		}

		gotSeed, readErr := mem.ReadFile(v.seedPath())
		if readErr != nil || !bytes.Equal(gotSeed, origSeed) {
			t.Fatal("expected original seed to remain intact")
		}
		gotA, readErr := mem.ReadFile(fileA)
		if readErr != nil || !bytes.Equal(gotA, origEncA) {
			t.Fatal("expected fileA to be rolled back to original ciphertext")
		}
		gotB, readErr := mem.ReadFile(fileB)
		if readErr != nil || !bytes.Equal(gotB, origEncB) {
			t.Fatal("expected fileB to be rolled back to original ciphertext")
		}
	})

	t.Run("rotates seed and re-encrypts files with new key", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		plainA := []byte("alpha-secret")
		plainB := []byte("beta-secret")
		oldEncA := writeAndEncrypt(t, v, mem, fileA, plainA)
		writeAndEncrypt(t, v, mem, fileB, plainB)

		oldSeed, err := mem.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("read old seed: %v", err)
		}

		if err := v.Rotate([]string{fileA, fileB}); err != nil {
			t.Fatalf("Rotate() unexpected error: %v", err)
		}

		if mem.HasFile(v.seedPath() + ".tmp") {
			t.Fatal("expected temporary seed not to remain after commit")
		}

		newSeed, err := mem.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("read new seed: %v", err)
		}
		if bytes.Equal(oldSeed, newSeed) {
			t.Fatal("expected seed bytes to change after Rotate")
		}

		newEncA, err := mem.ReadFile(fileA)
		if err != nil {
			t.Fatalf("read rotated fileA: %v", err)
		}
		if !isEncrypted(newEncA) || bytes.Equal(oldEncA, newEncA) {
			t.Fatal("expected fileA ciphertext to be encrypted and updated")
		}

		if err := v.DecryptFile(fileA); err != nil {
			t.Fatalf("DecryptFile(fileA) after Rotate: %v", err)
		}
		if err := v.DecryptFile(fileB); err != nil {
			t.Fatalf("DecryptFile(fileB) after Rotate: %v", err)
		}

		gotA, err := mem.ReadFile(fileA)
		if err != nil || !bytes.Equal(gotA, plainA) {
			t.Fatalf("fileA plaintext = (%q, %v), want %q", gotA, err, plainA)
		}
		gotB, err := mem.ReadFile(fileB)
		if err != nil || !bytes.Equal(gotB, plainB) {
			t.Fatalf("fileB plaintext = (%q, %v), want %q", gotB, err, plainB)
		}
	})

	t.Run("rotates seed with empty paths slice", func(t *testing.T) {
		mem := store.NewMemStore()
		v := newTestVault(t, mem)

		// Ensure seed exists initially.
		writeAndEncrypt(t, v, mem, fileA, []byte("untouched-file"))
		origEncA, err := mem.ReadFile(fileA)
		if err != nil {
			t.Fatalf("read origEncA: %v", err)
		}
		oldSeed, err := mem.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("read oldSeed: %v", err)
		}

		if err := v.Rotate(nil); err != nil {
			t.Fatalf("Rotate(nil) unexpected error: %v", err)
		}

		newSeed, err := mem.ReadFile(v.seedPath())
		if err != nil || bytes.Equal(oldSeed, newSeed) {
			t.Fatal("expected seed to rotate even when paths is empty")
		}
		gotA, err := mem.ReadFile(fileA)
		if err != nil || !bytes.Equal(gotA, origEncA) {
			t.Fatal("expected existing vault file not to be rewritten when omitted from paths")
		}
	})
}
