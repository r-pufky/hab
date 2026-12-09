package secrets

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal/store"
)

func TestNewVault(t *testing.T) {
	discardLogger := slog.New(slog.DiscardHandler)
	customStore := store.NewMemStore()
	customRNG := strings.NewReader("deterministic-entropy-source")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory for test baseline: %v", err)
	}

	tests := []struct {
		name          string
		opts          VaultOptions
		wantRetain    bool
		wantToken     []byte
		wantSeedDir   string
		wantCustomFS  bool
		wantCustomRNG bool
		wantCustomLog bool
	}{
		{
			name: "all defaults (empty options)",
			opts: VaultOptions{
				Logger: discardLogger,
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   wd,
			wantCustomFS:  false,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "nil logger falls back to slog.Default",
			opts: VaultOptions{
				FS:      customStore,
				SeedDir: "/mem/custom",
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   "/mem/custom",
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: false,
		},
		{
			name: "retain true without token",
			opts: VaultOptions{
				FS:     customStore,
				Retain: true,
				Logger: discardLogger,
			},
			wantRetain:    true,
			wantToken:     nil,
			wantSeedDir:   wd,
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "non-empty token forces retain true",
			opts: VaultOptions{
				FS:     customStore,
				Token:  []byte("super-secret-token"),
				Retain: false,
				Logger: discardLogger,
			},
			wantRetain:    true,
			wantToken:     []byte("super-secret-token"),
			wantSeedDir:   wd,
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "empty non-nil token slice normalizes to nil and keeps retain false",
			opts: VaultOptions{
				FS:     customStore,
				Token:  []byte{},
				Retain: false,
				Logger: discardLogger,
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   wd,
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "whitespace-only seedDir falls back to working directory",
			opts: VaultOptions{
				FS:      customStore,
				SeedDir: "   \t\n  ",
				Logger:  discardLogger,
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   wd,
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "seedDir with surrounding whitespace is trimmed",
			opts: VaultOptions{
				FS:      customStore,
				SeedDir: "  /mem/seeds  ",
				Logger:  discardLogger,
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   "/mem/seeds",
			wantCustomFS:  true,
			wantCustomRNG: false,
			wantCustomLog: true,
		},
		{
			name: "custom FS, RNG, and Logger are preserved",
			opts: VaultOptions{
				FS:      customStore,
				RNG:     customRNG,
				Logger:  discardLogger,
				SeedDir: "/mem/dir",
			},
			wantRetain:    false,
			wantToken:     nil,
			wantSeedDir:   "/mem/dir",
			wantCustomFS:  true,
			wantCustomRNG: true,
			wantCustomLog: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var receiver *Vault
			got, err := receiver.NewVault(tc.opts)
			if err != nil {
				t.Fatalf("NewVault() unexpected error: %v", err)
			}
			if got == nil {
				t.Fatal("NewVault() returned nil Vault")
			}

			if got.Retain != tc.wantRetain {
				t.Errorf("Retain=%v, want %v", got.Retain, tc.wantRetain)
			}

			if !bytes.Equal(got.token, tc.wantToken) {
				t.Errorf("token=%q, want %q", got.token, tc.wantToken)
			}
			if tc.wantToken == nil && got.token != nil {
				t.Errorf("expected nil token slice, got non-nil empty slice")
			}

			if got.seedDir != tc.wantSeedDir {
				t.Errorf("seedDir=%q, want %q", got.seedDir, tc.wantSeedDir)
			}

			if tc.wantCustomFS {
				if got.fs != customStore {
					t.Errorf("fs=%T, want *store.MemStore", got.fs)
				}
			} else {
				if _, ok := got.fs.(*store.OSStore); !ok {
					t.Errorf("fs=%T, want *store.OSStore", got.fs)
				}
			}

			if tc.wantCustomRNG {
				if got.rng != customRNG {
					t.Errorf("rng=%v, want customRNG", got.rng)
				}
			} else if got.rng == nil {
				t.Error("rng is nil, want default rand.Reader")
			}

			if tc.wantCustomLog {
				if got.logger != discardLogger {
					t.Errorf("logger=%v, want discardLogger", got.logger)
				}
			} else if got.logger != slog.Default() {
				t.Errorf("logger=%v, want slog.Default()", got.logger)
			}

			if got.promptFn == nil {
				t.Error("promptFn is nil, want defaultPrompt")
			}
		})
	}
}

func TestNewVault_TokenIsCloned(t *testing.T) {
	inputToken := []byte("original-secret")
	var receiver *Vault

	v, err := receiver.NewVault(VaultOptions{
		FS:     store.NewMemStore(),
		Token:  inputToken,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewVault() unexpected error: %v", err)
	}

	for i := range inputToken {
		inputToken[i] = 'X'
	}

	if string(v.token) != "original-secret" {
		t.Errorf("vault token was mutated when caller modified input slice: got %q, want %q", v.token, "original-secret")
	}
}

func TestVault_Lock(t *testing.T) {
	t.Run("zeroes underlying bytes and sets token to nil", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Token:  []byte("top-secret-seed-token"),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		origToken := v.token

		v.Lock()

		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
		if len(v.token) != 0 {
			t.Errorf("len(v.token)=%d, want 0", len(v.token))
		}

		for i, b := range origToken {
			if b != 0 {
				t.Errorf("origToken[%d]=%d, want 0 (memory was not zeroed)", i, b)
			}
		}
	})

	t.Run("already nil token is a safe no-op", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.Lock()

		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
	})

	t.Run("empty non-nil slice is normalized to nil without panic", func(t *testing.T) {
		v := &Vault{
			token:  []byte{},
			fs:     store.NewMemStore(),
			logger: slog.New(slog.DiscardHandler),
		}

		v.Lock()

		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
	})

	t.Run("idempotent across repeated calls", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Token:  []byte("another-secret"),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.Lock()
		v.Lock()
		v.Lock()

		if v.token != nil {
			t.Errorf("v.token=%v, want nil after repeated Lock() calls", v.token)
		}
	})
}

func TestVault_PromptPassword(t *testing.T) {
	t.Run("nil promptFn returns ErrInvalidPrompt", func(t *testing.T) {
		v := &Vault{
			fs:     store.NewMemStore(),
			logger: slog.New(slog.DiscardHandler),
		}

		got, err := v.promptPassword("Enter password: ")
		if !errors.Is(err, ErrInvalidPrompt) {
			t.Fatalf("promptPassword() error=%v, want %v", err, ErrInvalidPrompt)
		}
		if got != nil {
			t.Errorf("promptPassword()=%q, want nil", got)
		}
	})

	t.Run("promptFn error is wrapped and returned slice is zeroed", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		promptErr := errors.New("terminal interrupted")
		partialSecret := []byte("partial-secret")
		v.promptFn = func(_ string) ([]byte, error) {
			return partialSecret, promptErr
		}

		got, err := v.promptPassword("Enter password: ")
		if !errors.Is(err, promptErr) {
			t.Fatalf("promptPassword() error=%v, want wrapped %v", err, promptErr)
		}
		if got != nil {
			t.Errorf("promptPassword()=%q, want nil", got)
		}
		for i, b := range partialSecret {
			if b != 0 {
				t.Errorf("partialSecret[%d]=%d, want 0 (buffer was not zeroed on error)", i, b)
			}
		}
	})

	t.Run("empty input returns ErrPassEmpty", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			return []byte{}, nil
		}

		got, err := v.promptPassword("Enter password: ")
		if !errors.Is(err, ErrPassEmpty) {
			t.Fatalf("promptPassword() error=%v, want %v", err, ErrPassEmpty)
		}
		if got != nil {
			t.Errorf("promptPassword()=%q, want nil", got)
		}
	})

	t.Run("whitespace-only input returns ErrPassEmpty and zeroes buffer", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		whitespaceBuf := []byte("  \t\r\n  ")
		v.promptFn = func(_ string) ([]byte, error) {
			return whitespaceBuf, nil
		}

		got, err := v.promptPassword("Enter password: ")
		if !errors.Is(err, ErrPassEmpty) {
			t.Fatalf("promptPassword() error=%v, want %v", err, ErrPassEmpty)
		}
		if got != nil {
			t.Errorf("promptPassword()=%q, want nil", got)
		}
		for i, b := range whitespaceBuf {
			if b != 0 {
				t.Errorf("whitespaceBuf[%d]=%d, want 0 (buffer was not zeroed)", i, b)
			}
		}
	})

	t.Run("valid password is trimmed and custom label is passed", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		var receivedPrompt string
		v.promptFn = func(prompt string) ([]byte, error) {
			receivedPrompt = prompt
			return []byte("  correct-horse-battery-staple\r\n"), nil
		}

		got, err := v.promptPassword("Confirm password: ")
		if err != nil {
			t.Fatalf("promptPassword() unexpected error: %v", err)
		}
		if receivedPrompt != "Confirm password: " {
			t.Errorf("prompt text=%q, want %q", receivedPrompt, "Confirm password: ")
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Errorf("promptPassword()=%q, want %q", got, "correct-horse-battery-staple")
		}
	})
}

func TestVault_Prompt(t *testing.T) {
	newVault := func(t *testing.T) *Vault {
		t.Helper()
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}
		return v
	}

	t.Run("confirm false prompts once with Enter password", func(t *testing.T) {
		v := newVault(t)
		var labels []string
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			return []byte("correct-horse-battery-staple"), nil
		}

		got, err := v.prompt(false)
		if err != nil {
			t.Fatalf("prompt(false) unexpected error: %v", err)
		}
		if len(labels) != 1 || labels[0] != "Enter password: " {
			t.Errorf("prompt labels=%v, want [\"Enter password: \"]", labels)
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Errorf("prompt(false)=%q, want %q", got, "correct-horse-battery-staple")
		}
	})

	t.Run("confirm true prompts twice and succeeds when passwords match", func(t *testing.T) {
		v := newVault(t)
		var labels []string
		responses := [][]byte{
			[]byte("  correct-horse-battery-staple\n"),
			[]byte("correct-horse-battery-staple  "),
		}
		idx := 0
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			out := responses[idx]
			idx++
			return out, nil
		}

		got, err := v.prompt(true)
		if err != nil {
			t.Fatalf("prompt(true) unexpected error: %v", err)
		}
		if len(labels) != 2 || labels[0] != "Enter password: " || labels[1] != "Confirm password: " {
			t.Errorf("prompt labels=%v, want [\"Enter password: \", \"Confirm password: \"]", labels)
		}
		if string(got) != "correct-horse-battery-staple" {
			t.Errorf("prompt(true)=%q, want %q", got, "correct-horse-battery-staple")
		}
	})

	t.Run("confirm true returns ErrPassMismatch when passwords differ", func(t *testing.T) {
		v := newVault(t)
		responses := [][]byte{
			[]byte("first-password-value"),
			[]byte("second-password-value"),
		}
		idx := 0
		v.promptFn = func(_ string) ([]byte, error) {
			out := responses[idx]
			idx++
			return out, nil
		}

		got, err := v.prompt(true)
		if !errors.Is(err, ErrPassMismatch) {
			t.Fatalf("prompt(true) error=%v, want %v", err, ErrPassMismatch)
		}
		if got != nil {
			t.Errorf("prompt(true)=%q, want nil", got)
		}
	})

	t.Run("confirm true propagates error on second prompt", func(t *testing.T) {
		v := newVault(t)
		confirmErr := errors.New("eof on confirmation")
		call := 0
		v.promptFn = func(_ string) ([]byte, error) {
			call++
			if call == 1 {
				return []byte("first-password-value"), nil
			}
			return nil, confirmErr
		}

		got, err := v.prompt(true)
		if !errors.Is(err, confirmErr) {
			t.Fatalf("prompt(true) error=%v, want wrapped %v", err, confirmErr)
		}
		if got != nil {
			t.Errorf("prompt(true)=%q, want nil", got)
		}
	})

	t.Run("initial prompt error is returned without prompting for confirmation", func(t *testing.T) {
		v := newVault(t)
		initErr := errors.New("tty unavailable")
		calls := 0
		v.promptFn = func(_ string) ([]byte, error) {
			calls++
			return nil, initErr
		}

		got, err := v.prompt(true)
		if !errors.Is(err, initErr) {
			t.Fatalf("prompt(true) error=%v, want wrapped %v", err, initErr)
		}
		if got != nil {
			t.Errorf("prompt(true)=%q, want nil", got)
		}
		if calls != 1 {
			t.Errorf("promptFn calls=%d, want 1", calls)
		}
	})
}
