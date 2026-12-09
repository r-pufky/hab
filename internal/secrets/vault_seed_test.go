package secrets

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal/store"
)

func TestVault_Load(t *testing.T) {
	pass := []byte("correct-horse-battery-staple")
	discardLogger := slog.New(slog.DiscardHandler)

	newTestVault := func(t *testing.T, opts VaultOptions) *Vault {
		t.Helper()
		if opts.FS == nil {
			opts.FS = store.NewMemStore()
		}
		if opts.SeedDir == "" {
			opts.SeedDir = "/mem/vault"
		}
		opts.Logger = discardLogger

		var receiver *Vault
		v, err := receiver.NewVault(opts)
		if err != nil {
			t.Fatalf("NewVault() unexpected error=%v", err)
		}
		return v
	}

	t.Run("creates and persists new seed when file does not exist", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		dk1, err := v.Load()
		if err != nil {
			t.Fatalf("Load() unexpected error=%v", err)
		}
		if dk1 == nil {
			t.Fatal("Load() returned nil decapsulation key")
		}

		dk2, err := v.Load()
		if err != nil {
			t.Fatalf("second Load() unexpected error=%v", err)
		}
		if !bytes.Equal(dk1.Bytes(), dk2.Bytes()) {
			t.Error("second Load() returned different decapsulation key than persisted seed")
		}
	})

	t.Run("loads existing seed and prompts once when Retain is false", func(t *testing.T) {
		memFS := store.NewMemStore()

		initVault := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})
		wantDK, err := initVault.Load()
		if err != nil {
			t.Fatalf("setup Load() unexpected error=%v", err)
		}

		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Retain:  false,
		})
		promptCalls := 0
		v.promptFn = func(_ string) ([]byte, error) {
			promptCalls++
			return bytes.Clone(pass), nil
		}

		gotDK, err := v.Load()
		if err != nil {
			t.Fatalf("Load() unexpected error=%v", err)
		}
		if promptCalls != 1 {
			t.Errorf("promptCalls=%d, want 1", promptCalls)
		}
		if !bytes.Equal(gotDK.Bytes(), wantDK.Bytes()) {
			t.Error("Load() decapsulation key mismatch against original seed")
		}
		if v.token != nil {
			t.Errorf("v.token=%q, want nil when Retain=false", v.token)
		}
	})

	t.Run("wrong password fails when loading existing seed", func(t *testing.T) {
		memFS := store.NewMemStore()

		initVault := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})
		if _, err := initVault.Load(); err != nil {
			t.Fatalf("setup Load() unexpected error=%v", err)
		}

		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   []byte("wrong-password"),
		})

		dk, err := v.Load()
		if err == nil {
			t.Fatal("Load() with wrong password succeeded, want error")
		}
		if dk != nil {
			t.Error("Load() returned non-nil decapsulation key on error")
		}
	})

	t.Run("corrupted seed payload length fails NewDecapsulationKey1024", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		badSeed := make([]byte, mlkem.SeedSize-1)
		sealedBad, err := v.encrypt(badSeed)
		if err != nil {
			t.Fatalf("setup encrypt() unexpected error=%v", err)
		}
		if err := memFS.WriteAtomic(v.seedPath(), sealedBad, 0o600); err != nil {
			t.Fatalf("setup WriteAtomic() unexpected error=%v", err)
		}

		dk, err := v.Load()
		if err == nil {
			t.Fatal("Load() with invalid seed length succeeded, want error")
		}
		if dk != nil {
			t.Error("Load() returned non-nil decapsulation key on invalid seed length")
		}
	})

	t.Run("non-ErrNotExist ReadFile error propagates", func(t *testing.T) {
		wantErr := os.ErrPermission
		fsWithErr := &errStore{
			Store:   store.NewMemStore(),
			readErr: wantErr,
		}
		v := newTestVault(t, VaultOptions{
			FS:      fsWithErr,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		dk, err := v.Load()
		if !errors.Is(err, wantErr) {
			t.Fatalf("Load() error=%v, want %v", err, wantErr)
		}
		if dk != nil {
			t.Error("Load() returned non-nil decapsulation key on read error")
		}
	})

	t.Run("GenerateSeed rng failure propagates before saving", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
			RNG:     strings.NewReader("too-short"),
		})

		dk, err := v.Load()
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("Load() error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
		if dk != nil {
			t.Error("Load() returned non-nil decapsulation key on rng error")
		}
		if _, readErr := memFS.ReadFile(v.seedPath()); !errors.Is(readErr, os.ErrNotExist) {
			t.Errorf("ReadFile(%s) error=%v, want %v (no file should be written)", v.seedPath(), readErr, os.ErrNotExist)
		}
	})

	t.Run("Save failure during seed creation propagates", func(t *testing.T) {
		wantErr := errors.New("disk full")
		fsWithErr := &errStore{
			Store:    store.NewMemStore(),
			writeErr: wantErr,
		}
		v := newTestVault(t, VaultOptions{
			FS:      fsWithErr,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		dk, err := v.Load()
		if !errors.Is(err, wantErr) {
			t.Fatalf("Load() error=%v, want %v", err, wantErr)
		}
		if dk != nil {
			t.Error("Load() returned non-nil decapsulation key on save error")
		}
	})
}

func TestVault_SaveConfirm(t *testing.T) {
	pass := []byte("correct-horse-battery-staple")
	validSeed := bytes.Repeat([]byte{0x42}, mlkem.SeedSize)
	discardLogger := slog.New(slog.DiscardHandler)

	newTestVault := func(t *testing.T, opts VaultOptions) *Vault {
		t.Helper()
		if opts.FS == nil {
			opts.FS = store.NewMemStore()
		}
		if opts.SeedDir == "" {
			opts.SeedDir = "/mem/vault"
		}
		opts.Logger = discardLogger

		var receiver *Vault
		v, err := receiver.NewVault(opts)
		if err != nil {
			t.Fatalf("NewVault() unexpected error=%v", err)
		}
		return v
	}

	t.Run("confirm true prompts twice and saves on matching passwords", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Retain:  true,
		})

		var labels []string
		inputs := [][]byte{
			bytes.Clone(pass),
			bytes.Clone(pass),
		}
		idx := 0
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			out := inputs[idx]
			idx++
			return out, nil
		}

		if err := v.saveConfirm(validSeed, true); err != nil {
			t.Fatalf("saveConfirm(true) unexpected error=%v", err)
		}
		if len(labels) != 2 || labels[0] != "Enter password: " || labels[1] != "Confirm password: " {
			t.Errorf("prompt labels=%v, want [\"Enter password: \", \"Confirm password: \"]", labels)
		}
		if !bytes.Equal(v.token, pass) {
			t.Errorf("v.token=%q, want retained %q", v.token, pass)
		}
		if _, err := memFS.ReadFile(v.seedPath()); err != nil {
			t.Fatalf("ReadFile(%s) unexpected error=%v", v.seedPath(), err)
		}
	})

	t.Run("confirm true fails immediately on non-matching passwords without writing", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Retain:  true,
		})

		inputs := [][]byte{
			[]byte("first-password"),
			[]byte("second-password"),
		}
		idx := 0
		v.promptFn = func(_ string) ([]byte, error) {
			out := inputs[idx]
			idx++
			return out, nil
		}

		err := v.saveConfirm(validSeed, true)
		if !errors.Is(err, ErrPassMismatch) {
			t.Fatalf("saveConfirm(true) error=%v, want %v", err, ErrPassMismatch)
		}
		if v.token != nil {
			t.Errorf("v.token=%v, want nil on mismatch", v.token)
		}
		if _, readErr := memFS.ReadFile(v.seedPath()); !errors.Is(readErr, os.ErrNotExist) {
			t.Errorf("ReadFile(%s) error=%v, want %v (no file should be written)", v.seedPath(), readErr, os.ErrNotExist)
		}
	})

	t.Run("confirm true propagates prompt error without writing", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
		})

		promptErr := errors.New("prompt aborted")
		v.promptFn = func(_ string) ([]byte, error) {
			return nil, promptErr
		}

		err := v.saveConfirm(validSeed, true)
		if !errors.Is(err, promptErr) {
			t.Fatalf("saveConfirm(true) error=%v, want wrapped %v", err, promptErr)
		}
		if _, readErr := memFS.ReadFile(v.seedPath()); !errors.Is(readErr, os.ErrNotExist) {
			t.Errorf("ReadFile(%s) error=%v, want %v (no file should be written)", v.seedPath(), readErr, os.ErrNotExist)
		}
	})

	t.Run("invalid seed lengths fail without writing", func(t *testing.T) {
		invalidSeeds := map[string][]byte{
			"nil":       nil,
			"empty":     {},
			"too short": make([]byte, mlkem.SeedSize-1),
			"too long":  make([]byte, mlkem.SeedSize+1),
		}

		for name, badSeed := range invalidSeeds {
			t.Run(name, func(t *testing.T) {
				memFS := store.NewMemStore()
				v := newTestVault(t, VaultOptions{
					FS:      memFS,
					SeedDir: "/mem/vault",
					Token:   pass,
				})

				if err := v.saveConfirm(badSeed, false); err == nil {
					t.Fatalf("saveConfirm(%s) succeeded, want error", name)
				}
				if _, readErr := memFS.ReadFile(v.seedPath()); !errors.Is(readErr, os.ErrNotExist) {
					t.Errorf("ReadFile(%s) error=%v, want %v (no file should be written)", v.seedPath(), readErr, os.ErrNotExist)
				}
			})
		}
	})

	t.Run("encrypt rng failure propagates without writing", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
			RNG:     strings.NewReader("too-short"),
		})

		err := v.saveConfirm(validSeed, false)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("saveConfirm() error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
		if _, readErr := memFS.ReadFile(v.seedPath()); !errors.Is(readErr, os.ErrNotExist) {
			t.Errorf("ReadFile(%s) error=%v, want %v (no file should be written)", v.seedPath(), readErr, os.ErrNotExist)
		}
	})

	t.Run("WriteAtomic failure propagates", func(t *testing.T) {
		wantErr := errors.New("disk full")
		fsWithErr := &errStore{
			Store:    store.NewMemStore(),
			writeErr: wantErr,
		}
		v := newTestVault(t, VaultOptions{
			FS:      fsWithErr,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		err := v.saveConfirm(validSeed, false)
		if !errors.Is(err, wantErr) {
			t.Fatalf("saveConfirm() error=%v, want %v", err, wantErr)
		}
	})

	t.Run("prompts once when confirm is false and wipes token when Retain is false", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Retain:  false,
		})
		promptCalls := 0
		v.promptFn = func(_ string) ([]byte, error) {
			promptCalls++
			return bytes.Clone(pass), nil
		}

		if err := v.saveConfirm(validSeed, false); err != nil {
			t.Fatalf("saveConfirm(false) unexpected error=%v", err)
		}
		if promptCalls != 1 {
			t.Errorf("promptCalls=%d, want 1", promptCalls)
		}
		if v.token != nil {
			t.Errorf("v.token=%q, want nil when Retain=false", v.token)
		}
	})

	t.Run("does not mutate or clear caller seed slice", func(t *testing.T) {
		seedCopy := bytes.Clone(validSeed)
		v := newTestVault(t, VaultOptions{
			Token: pass,
		})

		if err := v.saveConfirm(seedCopy, false); err != nil {
			t.Fatalf("saveConfirm() unexpected error=%v", err)
		}
		if !bytes.Equal(seedCopy, validSeed) {
			t.Error("saveConfirm() mutated or zeroed caller seed slice")
		}
	})

	t.Run("saves encrypted seed and round trips through Load", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		if err := v.Save(validSeed); err != nil {
			t.Fatalf("Save() unexpected error=%v", err)
		}

		sealed, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("ReadFile(%s) unexpected error=%v", v.seedPath(), err)
		}
		if len(sealed) <= argon2SaltLen+envNonceLen {
			t.Fatalf("sealed seed len=%d, want >%d", len(sealed), argon2SaltLen+envNonceLen)
		}

		wantDK, err := mlkem.NewDecapsulationKey1024(validSeed)
		if err != nil {
			t.Fatalf("NewDecapsulationKey1024() unexpected error=%v", err)
		}

		gotDK, err := v.Load()
		if err != nil {
			t.Fatalf("Load() unexpected error=%v", err)
		}
		if !bytes.Equal(gotDK.Bytes(), wantDK.Bytes()) {
			t.Error("Load() decapsulation key mismatch against saved seed")
		}
	})

	t.Run("overwrites existing seed file atomically", func(t *testing.T) {
		memFS := store.NewMemStore()
		v := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: "/mem/vault",
			Token:   pass,
		})

		firstSeed := bytes.Repeat([]byte{0x11}, mlkem.SeedSize)
		secondSeed := bytes.Repeat([]byte{0x99}, mlkem.SeedSize)

		if err := v.Save(firstSeed); err != nil {
			t.Fatalf("first Save() unexpected error=%v", err)
		}
		if err := v.Save(secondSeed); err != nil {
			t.Fatalf("second Save() unexpected error=%v", err)
		}

		wantDK, err := mlkem.NewDecapsulationKey1024(secondSeed)
		if err != nil {
			t.Fatalf("NewDecapsulationKey1024() unexpected error=%v", err)
		}

		gotDK, err := v.Load()
		if err != nil {
			t.Fatalf("Load() unexpected error=%v", err)
		}
		if !bytes.Equal(gotDK.Bytes(), wantDK.Bytes()) {
			t.Error("Load() did not return updated seed after overwrite")
		}
	})
}

func TestVault_SetPassword(t *testing.T) {
	oldPass := []byte("old-correct-horse-battery-staple")
	newPass := []byte("new-correct-horse-battery-staple")
	validSeed := bytes.Repeat([]byte{0x55}, mlkem.SeedSize)
	discardLogger := slog.New(slog.DiscardHandler)

	newTestVault := func(t *testing.T, opts VaultOptions) *Vault {
		t.Helper()
		if opts.FS == nil {
			opts.FS = store.NewMemStore()
		}
		if opts.SeedDir == "" {
			opts.SeedDir = "/mem/vault"
		}
		opts.Logger = discardLogger

		var receiver *Vault
		v, err := receiver.NewVault(opts)
		if err != nil {
			t.Fatalf("NewVault() unexpected error=%v", err)
		}
		return v
	}

	writeInitialSeed := func(t *testing.T, memFS *store.MemStore, seedDir string) {
		t.Helper()
		initVault := newTestVault(t, VaultOptions{
			FS:      memFS,
			SeedDir: seedDir,
			Token:   oldPass,
		})
		if err := initVault.Save(validSeed); err != nil {
			t.Fatalf("setup Save() unexpected error=%v", err)
		}
	}

	t.Run("missing seed file fails without prompting for new password", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: oldPass,
		})
		v.promptFn = func(_ string) ([]byte, error) {
			t.Fatal("promptFn should not be called when seed file does not exist")
			return nil, nil
		}

		err := v.SetPassword()
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("SetPassword() error=%v, want wrapped %v", err, os.ErrNotExist)
		}
	})

	t.Run("non-ErrNotExist ReadFile error propagates", func(t *testing.T) {
		wantErr := os.ErrPermission
		fsWithErr := &errStore{
			Store:   store.NewMemStore(),
			readErr: wantErr,
		}
		v := newTestVault(t, VaultOptions{
			FS:    fsWithErr,
			Token: oldPass,
		})

		err := v.SetPassword()
		if !errors.Is(err, wantErr) {
			t.Fatalf("SetPassword() error=%v, want %v", err, wantErr)
		}
	})

	t.Run("wrong current password fails before prompting for new password", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: []byte("wrong-old-password"),
		})
		v.promptFn = func(_ string) ([]byte, error) {
			t.Fatal("promptFn should not be called when decrypting existing seed fails")
			return nil, nil
		}

		if err := v.SetPassword(); err == nil {
			t.Fatal("SetPassword() succeeded with wrong current password, want error")
		}
	})

	t.Run("corrupted existing ciphertext fails without overwriting seed", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: oldPass,
		})
		origBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("setup ReadFile() unexpected error=%v", err)
		}

		corrupted := bytes.Clone(origBlob)
		corrupted[len(corrupted)-1] ^= 0xff
		if err := memFS.WriteAtomic(v.seedPath(), corrupted, 0o600); err != nil {
			t.Fatalf("setup WriteAtomic() unexpected error=%v", err)
		}

		if err := v.SetPassword(); err == nil {
			t.Fatal("SetPassword() succeeded on corrupted ciphertext, want error")
		}

		afterBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("after ReadFile() unexpected error=%v", err)
		}
		if !bytes.Equal(afterBlob, corrupted) {
			t.Error("SetPassword() modified seed file after decrypt failure")
		}
	})

	t.Run("new password prompt error propagates", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:     memFS,
			Retain: true,
		})
		promptErr := errors.New("new password prompt cancelled")
		call := 0
		v.promptFn = func(_ string) ([]byte, error) {
			call++
			if call == 1 {
				return bytes.Clone(oldPass), nil
			}
			return nil, promptErr
		}

		err := v.SetPassword()
		if !errors.Is(err, promptErr) {
			t.Fatalf("SetPassword() error=%v, want wrapped %v", err, promptErr)
		}
	})

	t.Run("new password confirmation mismatch returns ErrPassMismatch without overwriting seed", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:     memFS,
			Retain: true,
		})
		beforeBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("setup ReadFile() unexpected error=%v", err)
		}

		call := 0
		v.promptFn = func(_ string) ([]byte, error) {
			call++
			switch call {
			case 1:
				return bytes.Clone(oldPass), nil
			case 2:
				return []byte("mismatch-one"), nil
			case 3:
				return []byte("mismatch-two"), nil
			default:
				t.Fatalf("unexpected prompt call #%d", call)
				return nil, nil
			}
		}

		err = v.SetPassword()
		if !errors.Is(err, ErrPassMismatch) {
			t.Fatalf("SetPassword() error=%v, want %v", err, ErrPassMismatch)
		}

		afterBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("after ReadFile() unexpected error=%v", err)
		}
		if !bytes.Equal(afterBlob, beforeBlob) {
			t.Error("SetPassword() overwrote seed file on password mismatch")
		}
	})

	t.Run("encrypt rng failure propagates without overwriting seed", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:     memFS,
			Token:  oldPass,
			Retain: true,
		})
		beforeBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("setup ReadFile() unexpected error=%v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return bytes.Clone(newPass), nil
		}
		// Inject short reader to RNG to exhaust entropy after decrypt succeeds.
		v.rng = strings.NewReader("short")

		if err := v.SetPassword(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("SetPassword() error=%v, want %v", err, io.ErrUnexpectedEOF)
		}

		afterBlob, err := memFS.ReadFile(v.seedPath())
		if err != nil {
			t.Fatalf("after ReadFile() unexpected error=%v", err)
		}
		if !bytes.Equal(afterBlob, beforeBlob) {
			t.Error("SetPassword() modified seed file on encrypt RNG failure")
		}
	})

	t.Run("WriteAtomic failure propagates", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		wantErr := errors.New("write failure")
		fsWithErr := &errStore{
			Store:    memFS,
			writeErr: wantErr,
		}
		v := newTestVault(t, VaultOptions{
			FS:     fsWithErr,
			Token:  oldPass,
			Retain: true,
		})
		v.promptFn = func(_ string) ([]byte, error) {
			return bytes.Clone(newPass), nil
		}

		if err := v.SetPassword(); !errors.Is(err, wantErr) {
			t.Fatalf("SetPassword() error=%v, want %v", err, wantErr)
		}
	})

	t.Run("updates password, preserves seed key material, and retains new token when Retain is true", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		origVault := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: oldPass,
		})
		origDK, err := origVault.Load()
		if err != nil {
			t.Fatalf("origVault.Load() unexpected error=%v", err)
		}

		v := newTestVault(t, VaultOptions{
			FS:     memFS,
			Retain: true,
		})
		var labels []string
		call := 0
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			call++
			switch call {
			case 1:
				return bytes.Clone(oldPass), nil
			case 2, 3:
				return bytes.Clone(newPass), nil
			default:
				t.Fatalf("unexpected prompt call #%d", call)
				return nil, nil
			}
		}

		if err := v.SetPassword(); err != nil {
			t.Fatalf("SetPassword() unexpected error=%v", err)
		}
		wantLabels := []string{"Enter password: ", "Enter password: ", "Confirm password: "}
		if len(labels) != len(wantLabels) {
			t.Fatalf("prompt labels=%v, want %v", labels, wantLabels)
		}
		for i := range wantLabels {
			if labels[i] != wantLabels[i] {
				t.Errorf("labels[%d]=%q, want %q", i, labels[i], wantLabels[i])
			}
		}
		if !bytes.Equal(v.token, newPass) {
			t.Errorf("v.token=%q, want retained %q", v.token, newPass)
		}

		// Old password must no longer unlock the seed.
		checkOld := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: oldPass,
		})
		if _, err := checkOld.Load(); err == nil {
			t.Fatal("Load() with old password succeeded after SetPassword, want error")
		}

		// New password must unlock the seed and yield the exact same key.
		checkNew := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: newPass,
		})
		gotDK, err := checkNew.Load()
		if err != nil {
			t.Fatalf("Load() with new password unexpected error=%v", err)
		}
		if !bytes.Equal(gotDK.Bytes(), origDK.Bytes()) {
			t.Error("SetPassword() altered underlying ML-KEM-1024 seed key material")
		}
	})
	t.Run("updates password and wipes token when Retain is false", func(t *testing.T) {
		memFS := store.NewMemStore()
		writeInitialSeed(t, memFS, "/mem/vault")

		v := newTestVault(t, VaultOptions{
			FS:     memFS,
			Retain: false,
		})
		call := 0
		v.promptFn = func(_ string) ([]byte, error) {
			call++
			switch call {
			case 1:
				return bytes.Clone(oldPass), nil
			case 2, 3:
				return bytes.Clone(newPass), nil
			default:
				t.Fatalf("unexpected prompt call #%d", call)
				return nil, nil
			}
		}

		if err := v.SetPassword(); err != nil {
			t.Fatalf("SetPassword() unexpected error=%v", err)
		}
		if v.token != nil {
			t.Errorf("v.token=%q, want nil when Retain=false", v.token)
		}
		if v.Retain {
			t.Error("v.Retain=true, want false restored after SetPassword")
		}

		checkNew := newTestVault(t, VaultOptions{
			FS:    memFS,
			Token: newPass,
		})
		if _, err := checkNew.Load(); err != nil {
			t.Fatalf("Load() with new password unexpected error=%v", err)
		}
	})
}
