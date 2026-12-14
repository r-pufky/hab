package internal

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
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

func writeTestTOML(t *testing.T, store *MemFileStore, configDir, filename, content string) {
	t.Helper()
	fullPath := filepath.Join(configDir, filename)
	if err := store.WriteAtomic(fullPath, []byte(content), 0o600); err != nil {
		t.Fatalf("setup store.WriteFile(%q) failed: %v", fullPath, err)
	}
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

func TestSecretsManager_Rotate(t *testing.T) {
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

		if err := sm.Rotate(); err != nil {
			t.Fatalf("Rotate failed: %v", err)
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

		if err := sm.Rotate(); !errors.Is(err, ErrNotEncrypted) {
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

		if err := sm.Rotate(); err == nil {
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

		if err := sm.Rotate(); !errors.Is(err, ErrPassLength) {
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

func TestParsePVEAuth_ValidFullPayload(t *testing.T) {
	configDir := "/etc/app/secrets"
	sm, store := newTestSecretsManager(t, configDir, nil)

	writeTestTOML(t, store, configDir, "secrets.toml", `
username = "root@pam"
password = "super-secret-pass"
realm = "pam"
endpoint = "https://pve.example.com:8006"
totp_secret = "JBSWY3DPEHPK3PXP"
tls_verify = true
totp_enable = true
`)

	auth, err := sm.ParsePVEAuth()
	if err != nil {
		t.Fatalf("ParsePVEAuth() unexpected error: %v", err)
	}

	if auth.username != "root@pam" {
		t.Errorf("username = %q, want %q", auth.username, "root@pam")
	}
	if !bytes.Equal(auth.password, []byte("super-secret-pass")) {
		t.Errorf("password = %q, want %q", auth.password, "super-secret-pass")
	}
	if auth.realm != "pam" {
		t.Errorf("realm = %q, want %q", auth.realm, "pam")
	}
	if auth.endpoint != "https://pve.example.com:8006" {
		t.Errorf("endpoint = %q, want %q", auth.endpoint, "https://pve.example.com:8006")
	}
	if !bytes.Equal(auth.totp_secret, []byte("JBSWY3DPEHPK3PXP")) {
		t.Errorf("totp_secret = %q, want %q", auth.totp_secret, "JBSWY3DPEHPK3PXP")
	}
	if !auth.tls_verify {
		t.Errorf("tls_verify = false, want true")
	}
	if !auth.totp_enable {
		t.Errorf("totp_enable = false, want true")
	}
}

func TestParsePVEAuth_OptionalFieldsDefaultToZero(t *testing.T) {
	configDir := "/etc/app/secrets"
	sm, store := newTestSecretsManager(t, configDir, nil)

	writeTestTOML(t, store, configDir, "secrets.toml", `
username = "admin"
password = "pw"
`)

	auth, err := sm.ParsePVEAuth()
	if err != nil {
		t.Fatalf("ParsePVEAuth() unexpected error: %v", err)
	}
	defer auth.Clear()

	if auth.realm != "" {
		t.Errorf("realm = %q, want empty", auth.realm)
	}
	if auth.endpoint != "" {
		t.Errorf("endpoint = %q, want empty", auth.endpoint)
	}
	if auth.totp_secret != nil {
		t.Errorf("totp_secret = %v, want nil", auth.totp_secret)
	}
	if auth.tls_verify {
		t.Errorf("tls_verify = true, want false")
	}
	if auth.totp_enable {
		t.Errorf("totp_enable = true, want false")
	}
}

func TestParsePVEAuth_LoadError(t *testing.T) {
	configDir := "/etc/app/secrets"
	sm, _ := newTestSecretsManager(t, configDir, nil)

	auth, err := sm.ParsePVEAuth()
	if err == nil {
		if auth != nil {
			auth.Clear()
		}
		t.Fatal("ParsePVEAuth() expected error when config is missing, got nil")
	}
	if auth != nil {
		auth.Clear()
		t.Errorf("ParsePVEAuth() auth = %+v, want nil on error", auth)
	}
}

func TestParsePVEAuth_InvalidFieldTypes(t *testing.T) {
	tests := []struct {
		name    string
		tomlDoc string
		wantErr string
	}{
		{
			name:    "username is bool",
			tomlDoc: "username = true\n",
			wantErr: "username must be a string",
		},
		{
			name:    "realm is int",
			tomlDoc: "realm = 42\n",
			wantErr: "realm must be a string",
		},
		{
			name:    "endpoint is bool",
			tomlDoc: "endpoint = false\n",
			wantErr: "endpoint must be a string",
		},
		{
			name:    "tls_verify is string",
			tomlDoc: "tls_verify = \"yes\"\n",
			wantErr: "tls_verify must be a bool",
		},
		{
			name:    "totp_enable is string",
			tomlDoc: "totp_enable = \"no\"\n",
			wantErr: "totp_enable must be a bool",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			configDir := "/etc/app/secrets"
			sm, store := newTestSecretsManager(t, configDir, nil)
			writeTestTOML(t, store, configDir, "secrets.toml", tc.tomlDoc)

			auth, err := sm.ParsePVEAuth()
			if err == nil {
				if auth != nil {
					auth.Clear()
				}
				t.Fatalf("ParsePVEAuth() expected error containing %q, got nil", tc.wantErr)
			}
			if auth != nil {
				auth.Clear()
				t.Errorf("ParsePVEAuth() auth = %+v, want nil on error", auth)
			}
		})
	}
}

func TestPVEAuth_ClearWipesBytesAndIsIdempotent(t *testing.T) {
	pass := []byte("top-secret-password")
	totp := []byte("top-secret-totp")

	passAlias := pass
	totpAlias := totp

	auth := &PVEAuth{
		username:    "root@pam",
		password:    pass,
		realm:       "pam",
		endpoint:    "https://pve.example.com:8006",
		totp_secret: totp,
		tls_verify:  true,
		totp_enable: true,
	}

	auth.Clear()

	if auth.password != nil || auth.totp_secret != nil {
		t.Fatalf("expected nil slices after Clear(), got password=%v totp_secret=%v", auth.password, auth.totp_secret)
	}
	for i, b := range passAlias {
		if b != 0 {
			t.Fatalf("passAlias[%d] = %#x, want 0x00", i, b)
		}
	}
	for i, b := range totpAlias {
		if b != 0 {
			t.Fatalf("totpAlias[%d] = %#x, want 0x00", i, b)
		}
	}

	auth.Clear()
	var nilAuth *PVEAuth
	nilAuth.Clear()
}
