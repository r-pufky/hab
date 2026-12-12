package internal

import (
	"bytes"
	"errors"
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
		if secrets["api_key"] != "plain-123" {
			t.Fatalf("got api_key=%v, want plain-123", secrets["api_key"])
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
		if secrets["token"] != "secret-999" {
			t.Fatalf("got token=%v, want secret-999", secrets["token"])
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
