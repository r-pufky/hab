package internal

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"testing"
)

// newTestSecretsManager returns SecretsManager with injected testing
// dependencies.
func newTestSecretsManager(t *testing.T, configDir string, fn func(string) ([]byte, error)) (*SecretsManager, *MemFileStore) {
	t.Helper()
	store := NewMemFileStore()
	sm, err := NewSecretsManager(store, configDir)
	if err != nil {
		t.Fatalf("NewSecretsManager failed: %v", err)
	}
	sm.logger = slog.New(slog.DiscardHandler)
	sm.cm.Params = fastTestParams()
	sm.cm.Policy = loosePasswordPolicy()

	if fn != nil {
		sm.prompt = PromptProvider{
			promptFn: func(msg string) ([]byte, error) {
				raw, err := fn(msg)
				if err != nil {
					return nil, err
				}
				// Copy slice so defer clear(pw) does not wipe test fixtures.
				return bytes.Clone(raw), nil
			},
		}
	}

	return sm, store
}

func TestNewSecretsManager(t *testing.T) {
	t.Run("default to os store and cwd", func(t *testing.T) {
		sm, err := NewSecretsManager(nil, "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, ok := sm.Store.(OSFileStore); !ok {
			t.Fatalf("expected OSFileStore, got %T", sm.Store)
		}
		if sm.SecretFile == "" {
			t.Fatalf("expected resolved SecretFile path")
		}
	})

	t.Run("resolves memstore paths without disk", func(t *testing.T) {
		tests := []struct {
			name      string
			configDir string
			wantFile  string
		}{
			{name: "empty defaults to cwd", configDir: "", wantFile: "/virtual/secrets.toml"},
			{name: "dot defaults to cwd", configDir: ".", wantFile: "/virtual/secrets.toml"},
			{name: "relative subdir", configDir: "config/prod", wantFile: "/virtual/config/prod/secrets.toml"},
			{name: "relative parent", configDir: "../shared", wantFile: "/shared/secrets.toml"},
			{name: "absolute path", configDir: "/etc/app/", wantFile: "/etc/app/secrets.toml"},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				sm, _ := newTestSecretsManager(t, tc.configDir, nil)
				if sm.SecretFile != tc.wantFile {
					t.Fatalf("got SecretFile=%q, want %q", sm.SecretFile, tc.wantFile)
				}
			})
		}
	})

	t.Run("propagates abs error", func(t *testing.T) {
		absErr := errors.New("cwd unavailable")
		store := &failingAbsStore{FileStore: NewMemFileStore(), absErr: absErr}

		sm, err := NewSecretsManager(store, "")
		if !errors.Is(err, absErr) {
			t.Fatalf("expected %v, got %v", absErr, err)
		}
		if sm != nil {
			t.Fatalf("expected nil SecretsManager on error")
		}
	})
}

func TestSecretsManager_Load(t *testing.T) {
	t.Run("file not found", func(t *testing.T) {
		sm, _ := newTestSecretsManager(t, "", nil)

		secrets, err := sm.Load()
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got %v", err)
		}
		if secrets != nil {
			t.Fatalf("expected nil map, got %v", secrets)
		}
	})

	t.Run("unencrypted file loads without prompt", func(t *testing.T) {
		prompted := false
		sm, store := newTestSecretsManager(t, "configs/dev", func(string) ([]byte, error) {
			prompted = true
			return nil, errors.New("should not prompt")
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("api_key = \"plain-123\"\n"), 0600)

		secrets, err := sm.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if prompted {
			t.Fatalf("expected prompt not to be called for unencrypted file")
		}

		gotAPIKey, ok := secrets["api_key"].([]byte)
		if !ok {
			t.Fatalf("expected []byte for api_key, got %T", secrets["api_key"])
		}
		if string(gotAPIKey) != "plain-123" {
			t.Fatalf("got api_key=%q, want plain-123", gotAPIKey)
		}
	})

	t.Run("encrypted file decrypts in memory", func(t *testing.T) {
		pass := []byte("correct-horse-battery-staple")
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			return pass, nil
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("token = \"secret-999\"\n"), 0600)
		if err := sm.cm.EncryptFileInPlace(sm.SecretFile, pass); err != nil {
			t.Fatalf("setup encrypt failed: %v", err)
		}

		secrets, err := sm.Load()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		gotAPIKey, ok := secrets["token"].([]byte)
		if !ok {
			t.Fatalf("expected []byte for api_key, got %T", secrets["api_key"])
		}
		if string(gotAPIKey) != "secret-999" {
			t.Fatalf("got api_key=%q, want secret-999", gotAPIKey)
		}

		if enc, _ := sm.cm.IsEncrypted(sm.SecretFile); !enc {
			t.Fatalf("expected file to remain encrypted after Load()")
		}
	})

	t.Run("prompt error propagates", func(t *testing.T) {
		promptErr := errors.New("prompt canceled")
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			return nil, promptErr
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, []byte("correct-horse-battery-staple"))

		if _, err := sm.Load(); !errors.Is(err, promptErr) {
			t.Fatalf("expected %v, got %v", promptErr, err)
		}
	})

	t.Run("wrong password fails", func(t *testing.T) {
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			return []byte("wrong-pass"), nil
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, []byte("correct-horse-battery-staple"))

		if _, err := sm.Load(); err == nil {
			t.Fatalf("expected error on wrong password")
		}
	})

	t.Run("malformed toml fails", func(t *testing.T) {
		sm, store := newTestSecretsManager(t, "", nil)
		_ = store.WriteAtomic(sm.SecretFile, []byte("invalid = [unclosed"), 0600)

		if _, err := sm.Load(); err == nil {
			t.Fatalf("expected TOML parse error")
		}
	})
}

func TestSecretsManager_ChangePassword(t *testing.T) {
	t.Run("success rotates password and salt", func(t *testing.T) {
		oldPass := []byte("old-password-12345")
		newPass := []byte("new-password-67890")

		step := 0 // Tracks prompt test user input returns.
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			step++
			if step == 1 {
				return oldPass, nil
			}
			return newPass, nil
		})

		rawTOML := []byte("api_key = \"rotate-me-123\"\n")
		_ = store.WriteAtomic(sm.SecretFile, rawTOML, 0640)
		if err := sm.cm.EncryptFileInPlace(sm.SecretFile, oldPass); err != nil {
			t.Fatalf("setup encrypt failed: %v", err)
		}
		beforeBytes, _ := store.ReadFile(sm.SecretFile)

		if err := sm.ChangePassword(); err != nil {
			t.Fatalf("ChangePassword failed: %v", err)
		}

		// Ciphertext/salt must change and permissions must be preserved.
		afterBytes, _ := store.ReadFile(sm.SecretFile)
		if bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("expected new ciphertext and salt after password rotation")
		}
		_, perm, _ := store.Stat(sm.SecretFile)
		if perm != 0640 {
			t.Fatalf("got perm %v, want 0640", perm)
		}

		// Old password must no longer decrypt.
		if _, err := sm.cm.DecryptFile(sm.SecretFile, oldPass); err == nil {
			t.Fatalf("expected old password to fail after rotation")
		}

		// New password must decrypt cleanly via Load().
		step = 1
		secrets, err := sm.Load()
		if err != nil {
			t.Fatalf("Load with new password failed: %v", err)
		}

		gotToken, ok := secrets["api_key"].([]byte)
		if !ok {
			t.Fatalf("expected []byte for token, got %T", secrets["api_key"])
		}
		if !bytes.Equal(gotToken, []byte("rotate-me-123")) {
			t.Fatalf("got api_key=%q, want rotate-me-123", gotToken)
		}
	})

	t.Run("unencrypted file rejected", func(t *testing.T) {
		sm, store := newTestSecretsManager(t, "", nil)
		_ = store.WriteAtomic(sm.SecretFile, []byte("plain = true\n"), 0600)

		if err := sm.ChangePassword(); !errors.Is(err, ErrNotEncrypted) {
			t.Fatalf("expected ErrNotEncrypted, got %v", err)
		}
	})

	t.Run("wrong old password preserves original", func(t *testing.T) {
		realOld := []byte("real-old-password-123")
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			return []byte("wrong-old-password-999"), nil
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, realOld)
		beforeBytes, _ := store.ReadFile(sm.SecretFile)

		if err := sm.ChangePassword(); err == nil {
			t.Fatalf("expected error on wrong current password")
		}
		afterBytes, _ := store.ReadFile(sm.SecretFile)
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("expected original file to remain untouched on failure")
		}
	})

	t.Run("weak new password preserves original", func(t *testing.T) {
		oldPass := []byte("valid-old-password-123")
		step := 0
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			step++
			if step == 1 {
				return oldPass, nil
			}
			return []byte("short"), nil
		})
		sm.cm.Policy = DefaultPasswordPolicy()

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, oldPass)
		beforeBytes, _ := store.ReadFile(sm.SecretFile)

		if err := sm.ChangePassword(); !errors.Is(err, ErrPassLength) {
			t.Fatalf("expected ErrPasswordTooShort, got %v", err)
		}
		afterBytes, _ := store.ReadFile(sm.SecretFile)
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("expected original file to remain untouched when new password is invalid")
		}
	})
}

func TestSecretsManager_EncryptAndDecrypt(t *testing.T) {
	t.Run("round trip encrypt and decrypt", func(t *testing.T) {
		pass := []byte("round-trip-pass-12345")
		prompted := 0
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			prompted++
			return pass, nil
		})

		original := []byte("api_key = \"secret-value\"\n")
		_ = store.WriteAtomic(sm.SecretFile, original, 0600)

		if err := sm.Encrypt(); err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		if enc, _ := sm.cm.IsEncrypted(sm.SecretFile); !enc {
			t.Fatalf("expected file to be encrypted")
		}

		if err := sm.Decrypt(); err != nil {
			t.Fatalf("Decrypt failed: %v", err)
		}
		if enc, _ := sm.cm.IsEncrypted(sm.SecretFile); enc {
			t.Fatalf("expected file to be decrypted")
		}
		if prompted != 3 {
			t.Fatalf("expected 3 password prompts, got %d", prompted)
		}

		got, _ := store.ReadFile(sm.SecretFile)
		if !bytes.Equal(got, original) {
			t.Fatalf("got %q, want %q", got, original)
		}
	})

	t.Run("encrypt already encrypted skips prompt", func(t *testing.T) {
		pass := []byte("valid-pass-12345")
		prompted := false
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			prompted = true
			return pass, nil
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, pass)

		if err := sm.Encrypt(); !errors.Is(err, ErrDoubleEncryption) {
			t.Fatalf("expected ErrDoubleEncryption, got %v", err)
		}
		if prompted {
			t.Fatalf("expected prompt not to run when file is already encrypted")
		}
	})

	t.Run("decrypt unencrypted skips prompt", func(t *testing.T) {
		prompted := false
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			prompted = true
			return []byte("some-pass-12345"), nil
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)

		if err := sm.Decrypt(); !errors.Is(err, ErrNotEncrypted) {
			t.Fatalf("expected ErrNotEncrypted, got %v", err)
		}
		if prompted {
			t.Fatalf("expected prompt not to run when file is unencrypted")
		}
	})

	t.Run("prompt error propagates", func(t *testing.T) {
		promptErr := errors.New("prompt aborted")
		sm, store := newTestSecretsManager(t, "", func(string) ([]byte, error) {
			return nil, promptErr
		})

		_ = store.WriteAtomic(sm.SecretFile, []byte("k = \"v\"\n"), 0600)
		if err := sm.Encrypt(); !errors.Is(err, promptErr) {
			t.Fatalf("Encrypt: expected %v, got %v", promptErr, err)
		}

		_ = sm.cm.EncryptFileInPlace(sm.SecretFile, []byte("seed-pass-12345"))
		if err := sm.Decrypt(); !errors.Is(err, promptErr) {
			t.Fatalf("Decrypt: expected %v, got %v", promptErr, err)
		}
	})
}
