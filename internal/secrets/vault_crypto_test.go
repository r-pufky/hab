package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal/store"
	"golang.org/x/crypto/argon2"
)

func TestVault_DeriveKey(t *testing.T) {
	salt := []byte("0123456789abcdef") // 16-byte argon2SaltLen test salt.
	secret := []byte("correct-horse-battery-staple")
	expectedKey := argon2.IDKey(
		secret,
		salt,
		argon2Time,
		argon2Memory,
		argon2Threads,
		envKeyLen,
	)

	t.Run("uses pre-set token without prompting and retains when Retain is true", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Token:  secret,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		v.promptFn = func(_ string) ([]byte, error) {
			t.Fatal("promptFn should not be called when v.token is already set")
			return nil, nil
		}

		key, err := v.deriveKey(salt, true)
		if err != nil {
			t.Fatalf("deriveKey() unexpected error: %v", err)
		}
		if !bytes.Equal(key, expectedKey) {
			t.Errorf("deriveKey()=%x, want %x", key, expectedKey)
		}
		if !bytes.Equal(v.token, secret) {
			t.Errorf("v.token=%q, want retained %q", v.token, secret)
		}
	})

	t.Run("prompts without confirmation when confirm is false and wipes token when Retain is false", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Retain: false,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		var labels []string
		promptedBuf := []byte("correct-horse-battery-staple")
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			return bytes.Clone(promptedBuf), nil
		}

		key, err := v.deriveKey(salt, false)
		if err != nil {
			t.Fatalf("deriveKey() unexpected error: %v", err)
		}
		if len(labels) != 1 || labels[0] != "Enter password: " {
			t.Errorf("prompt labels=%v, want [\"Enter password: \"]", labels)
		}
		if !bytes.Equal(key, expectedKey) {
			t.Errorf("deriveKey()=%x, want %x", key, expectedKey)
		}
		if v.token != nil {
			t.Errorf("v.token=%q, want nil when Retain is false", v.token)
		}
	})

	t.Run("prompts with confirmation when confirm is true and succeeds on match", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Retain: true,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		var labels []string
		inputs := [][]byte{
			bytes.Clone(secret),
			bytes.Clone(secret),
		}
		idx := 0
		v.promptFn = func(label string) ([]byte, error) {
			labels = append(labels, label)
			out := inputs[idx]
			idx++
			return out, nil
		}

		key, err := v.deriveKey(salt, true)
		if err != nil {
			t.Fatalf("deriveKey() unexpected error: %v", err)
		}
		if len(labels) != 2 || labels[0] != "Enter password: " || labels[1] != "Confirm password: " {
			t.Errorf("prompt labels=%v, want [\"Enter password: \", \"Confirm password: \"]", labels)
		}
		if !bytes.Equal(key, expectedKey) {
			t.Errorf("deriveKey()=%x, want %x", key, expectedKey)
		}
		if !bytes.Equal(v.token, secret) {
			t.Errorf("v.token=%q, want retained %q", v.token, secret)
		}
	})

	t.Run("returns ErrPassMismatch and leaves token nil on confirmation mismatch", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Retain: true,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		inputs := [][]byte{
			[]byte("first-secret-value"),
			[]byte("second-secret-value"),
		}
		idx := 0
		v.promptFn = func(_ string) ([]byte, error) {
			out := inputs[idx]
			idx++
			return out, nil
		}

		key, err := v.deriveKey(salt, true)
		if !errors.Is(err, ErrPassMismatch) {
			t.Fatalf("deriveKey() error=%v, want %v", err, ErrPassMismatch)
		}
		if key != nil {
			t.Errorf("deriveKey()=%x, want nil", key)
		}
		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
	})

	t.Run("prompts once and caches token across multiple calls when Retain is true", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Retain: true,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		promptCalls := 0
		v.promptFn = func(_ string) ([]byte, error) {
			promptCalls++
			return bytes.Clone(secret), nil
		}

		key1, err := v.deriveKey(salt, false)
		if err != nil {
			t.Fatalf("first deriveKey() unexpected error: %v", err)
		}
		key2, err := v.deriveKey(salt, false)
		if err != nil {
			t.Fatalf("second deriveKey() unexpected error: %v", err)
		}

		if promptCalls != 1 {
			t.Errorf("promptCalls=%d, want 1 (token should be cached on second call)", promptCalls)
		}
		if !bytes.Equal(key1, expectedKey) || !bytes.Equal(key2, expectedKey) {
			t.Errorf("derived keys did not match expected Argon2id output")
		}
		if !bytes.Equal(v.token, secret) {
			t.Errorf("v.token=%q, want retained %q", v.token, secret)
		}
	})

	t.Run("wipes pre-existing token when Retain is explicitly false", func(t *testing.T) {
		v := &Vault{
			token:  bytes.Clone(secret),
			fs:     store.NewMemStore(),
			logger: slog.New(slog.DiscardHandler),
			Retain: false,
		}
		backing := v.token

		key, err := v.deriveKey(salt, false)
		if err != nil {
			t.Fatalf("deriveKey() unexpected error: %v", err)
		}
		if !bytes.Equal(key, expectedKey) {
			t.Errorf("deriveKey()=%x, want %x", key, expectedKey)
		}
		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
		for i, b := range backing {
			if b != 0 {
				t.Errorf("backing[%d]=%d, want 0 (token not zeroed)", i, b)
			}
		}
	})

	t.Run("returns error and leaves token nil when prompt fails", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Retain: true,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		promptErr := errors.New("user cancelled")
		v.promptFn = func(_ string) ([]byte, error) {
			return nil, promptErr
		}

		key, err := v.deriveKey(salt, false)
		if !errors.Is(err, promptErr) {
			t.Fatalf("deriveKey() error=%v, want wrapped %v", err, promptErr)
		}
		if key != nil {
			t.Errorf("deriveKey()=%x, want nil", key)
		}
		if v.token != nil {
			t.Errorf("v.token=%v, want nil", v.token)
		}
	})

	t.Run("different salts produce different keys for same token", func(t *testing.T) {
		var receiver *Vault
		v, err := receiver.NewVault(VaultOptions{
			FS:     store.NewMemStore(),
			Token:  secret,
			Logger: slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}

		key1, err := v.deriveKey([]byte("salt-one-1234567"), false)
		if err != nil {
			t.Fatalf("deriveKey(salt1) unexpected error: %v", err)
		}
		key2, err := v.deriveKey([]byte("salt-two-1234567"), false)
		if err != nil {
			t.Fatalf("deriveKey(salt2) unexpected error: %v", err)
		}

		if bytes.Equal(key1, key2) {
			t.Error("expected distinct derived keys for different salts, got identical keys")
		}
	})
}

func TestVault_Encrypt(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	discardLogger := slog.New(slog.DiscardHandler)
	wantRNGErr := errors.New("rng failure")

	newTestVault := func(t *testing.T, opts VaultOptions) *Vault {
		t.Helper()
		opts.FS = store.NewMemStore()
		opts.Logger = discardLogger

		var receiver *Vault
		v, err := receiver.NewVault(opts)
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}
		return v
	}

	t.Run("nil rng defaults to rand.Reader", func(t *testing.T) {
		v := &Vault{
			token:  bytes.Clone(pass),
			fs:     store.NewMemStore(),
			logger: discardLogger,
			Retain: true,
		}

		enc, err := v.encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt() with nil rng unexpected error: %v", err)
		}
		if v.rng == nil {
			t.Error("v.rng remained nil, want fallback to rand.Reader")
		}
		if len(enc) <= argon2SaltLen+envNonceLen {
			t.Errorf("encrypted output length = %d, want > %d", len(enc), argon2SaltLen+envNonceLen)
		}
	})

	t.Run("salt rng error", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: pass,
			RNG:   &failReader{failAfter: 0, err: wantRNGErr},
		})

		_, err := v.encrypt(plain)
		if !errors.Is(err, wantRNGErr) {
			t.Fatalf("encrypt(salt rng fail) error=%v, want %v", err, wantRNGErr)
		}
	})

	t.Run("nonce rng error", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: pass,
			RNG:   &failReader{failAfter: 1, err: wantRNGErr},
		})

		_, err := v.encrypt(plain)
		if !errors.Is(err, wantRNGErr) {
			t.Fatalf("encrypt(nonce rng fail) error=%v, want %v", err, wantRNGErr)
		}
	})

	t.Run("short rng read on salt", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: pass,
			RNG:   strings.NewReader("ab"),
		})

		_, err := v.encrypt(plain)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("encrypt(short salt rng) error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
	})

	t.Run("short rng read on nonce", func(t *testing.T) {
		shortStream := strings.NewReader(strings.Repeat("s", argon2SaltLen) + "xy")
		v := newTestVault(t, VaultOptions{
			Token: pass,
			RNG:   shortStream,
		})

		_, err := v.encrypt(plain)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("encrypt(short nonce rng) error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
	})

	t.Run("unset token triggers prompt and fails on empty password", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Retain: false,
		})
		v.promptFn = func(_ string) ([]byte, error) {
			return []byte("   "), nil
		}

		_, err := v.encrypt(plain)
		if !errors.Is(err, ErrPassEmpty) {
			t.Fatalf("encrypt(empty prompted pass) error=%v, want %v", err, ErrPassEmpty)
		}
	})

	t.Run("unset token prompts once and wipes token when Retain is false", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Retain: false,
		})
		promptCalls := 0
		v.promptFn = func(_ string) ([]byte, error) {
			promptCalls++
			return bytes.Clone(pass), nil
		}

		enc, err := v.encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt() unexpected error: %v", err)
		}
		if promptCalls != 1 {
			t.Errorf("promptCalls=%d, want 1", promptCalls)
		}
		if len(enc) <= argon2SaltLen+envNonceLen {
			t.Errorf("encrypted length=%d, want > %d", len(enc), argon2SaltLen+envNonceLen)
		}
		if v.token != nil {
			t.Errorf("v.token=%q, want nil when Retain is false", v.token)
		}
	})

	t.Run("empty plaintext encrypts cleanly", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: pass,
		})

		enc, err := v.encrypt([]byte{})
		if err != nil {
			t.Fatalf("encrypt(empty plain) unexpected error: %v", err)
		}
		if len(enc) <= argon2SaltLen+envNonceLen {
			t.Errorf("encrypted empty plain length=%d, want header + GCM tag (> %d)", len(enc), argon2SaltLen+envNonceLen)
		}
	})

	t.Run("round trip and AAD integrity", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{
			Token: pass, // Sets Retain = true.
		})

		enc1, err := v.encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt #1 unexpected error: %v", err)
		}

		enc2, err := v.encrypt(plain)
		if err != nil {
			t.Fatalf("encrypt #2 unexpected error: %v", err)
		}

		if bytes.Equal(enc1, enc2) {
			t.Fatal("encrypt produced identical output for two calls with random salt/nonce")
		}

		gotPlain, err := v.decrypt(enc1)
		if err != nil {
			t.Fatalf("decrypt unexpected error: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatalf("decrypted plain=%x, want %x", gotPlain, plain)
		}

		// Tampering with salt must fail authentication.
		tamperedSalt := bytes.Clone(enc1)
		tamperedSalt[0] ^= 0xff
		if _, err := v.decrypt(tamperedSalt); err == nil {
			t.Fatal("decrypt succeeded with tampered salt, want error")
		}

		// Tampering with nonce must fail authentication.
		tamperedNonce := bytes.Clone(enc1)
		tamperedNonce[argon2SaltLen] ^= 0xff
		if _, err := v.decrypt(tamperedNonce); err == nil {
			t.Fatal("decrypt succeeded with tampered nonce, want error")
		}

		// Tampering with ciphertext must fail authentication.
		tamperedCipher := bytes.Clone(enc1)
		tamperedCipher[len(tamperedCipher)-1] ^= 0xff
		if _, err := v.decrypt(tamperedCipher); err == nil {
			t.Fatal("decrypt succeeded with tampered ciphertext, want error")
		}
	})
}

func TestVault_Decrypt(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	wrongPass := []byte("wrong-password-attempt")
	discardLogger := slog.New(slog.DiscardHandler)

	newTestVault := func(t *testing.T, opts VaultOptions) *Vault {
		t.Helper()
		opts.FS = store.NewMemStore()
		opts.Logger = discardLogger

		var receiver *Vault
		v, err := receiver.NewVault(opts)
		if err != nil {
			t.Fatalf("NewVault() unexpected error: %v", err)
		}
		return v
	}

	seedVault := newTestVault(t, VaultOptions{Token: pass})
	sealed, err := seedVault.encrypt(plain)
	if err != nil {
		t.Fatalf("TestVault_Decrypt(encrypt) setup failed: %v", err)
	}

	gcmOverhead := 16
	if block, err := aes.NewCipher(make([]byte, envKeyLen)); err == nil {
		if gcm, err := cipher.NewGCM(block); err == nil {
			gcmOverhead = gcm.Overhead()
		}
	}
	minValidLen := argon2SaltLen + envNonceLen + gcmOverhead

	t.Run("empty prompted password returns ErrPassEmpty", func(t *testing.T) {
		for _, badPass := range [][]byte{nil, {}, []byte("   ")} {
			v := newTestVault(t, VaultOptions{})
			v.promptFn = func(_ string) ([]byte, error) {
				return badPass, nil
			}

			if _, err := v.decrypt(sealed); !errors.Is(err, ErrPassEmpty) {
				t.Fatalf("decrypt(prompt=%q) error=%v, want %v", badPass, err, ErrPassEmpty)
			}
		}
	})

	t.Run("truncated payloads", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{Token: pass})
		shortInputs := map[string][]byte{
			"nil":               nil,
			"empty":             {},
			"shorter than salt": sealed[:max(0, argon2SaltLen-1)],
			"header only":       sealed[:argon2SaltLen+envNonceLen],
			"below gcm tag min": sealed[:minValidLen-1],
		}

		for name, in := range shortInputs {
			t.Run(name, func(t *testing.T) {
				if _, err := v.decrypt(in); !errors.Is(err, ErrPassCipherLen) {
					t.Fatalf("decrypt(%s) error=%v, want %v", name, err, ErrPassCipherLen)
				}
			})
		}
	})

	t.Run("payload shorter than minHeaderLen fails before prompting", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{})
		v.promptFn = func(_ string) ([]byte, error) {
			t.Fatal("promptFn should not be called when sealed payload is shorter than minHeaderLen")
			return nil, nil
		}

		if _, err := v.decrypt(sealed[:argon2SaltLen+envNonceLen-1]); !errors.Is(err, ErrPassCipherLen) {
			t.Fatalf("decrypt(short header) error=%v, want %v", err, ErrPassCipherLen)
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{Token: wrongPass})
		if _, err := v.decrypt(sealed); err == nil {
			t.Fatal("decrypt with wrong password succeeded, want error")
		}
	})

	t.Run("tampered bytes across frame", func(t *testing.T) {
		v := newTestVault(t, VaultOptions{Token: pass})
		tamperCases := map[string]int{
			"salt first byte":    0,
			"salt last byte":     argon2SaltLen - 1,
			"nonce first byte":   argon2SaltLen,
			"nonce last byte":    argon2SaltLen + envNonceLen - 1,
			"ciphertext body":    argon2SaltLen + envNonceLen,
			"gcm auth tag bytes": len(sealed) - 1,
		}

		for name, idx := range tamperCases {
			t.Run(name, func(t *testing.T) {
				corrupted := bytes.Clone(sealed)
				corrupted[idx] ^= 0x01
				if _, err := v.decrypt(corrupted); err == nil {
					t.Fatalf("decrypt with %s bit flip succeeded, want error", name)
				}
			})
		}
	})

	t.Run("prompt lifecycle respects Retain flag", func(t *testing.T) {
		// Retain = false wipes token after decrypt
		vNoRetain := newTestVault(t, VaultOptions{Retain: false})
		vNoRetain.promptFn = func(_ string) ([]byte, error) {
			return bytes.Clone(pass), nil
		}

		got, err := vNoRetain.decrypt(sealed)
		if err != nil {
			t.Fatalf("decrypt(Retain=false) unexpected error: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted bytes=%x, want %x", got, plain)
		}
		if vNoRetain.token != nil {
			t.Errorf("v.token=%q, want nil when Retain is false", vNoRetain.token)
		}

		// Retain = true caches prompted token across calls
		vRetain := newTestVault(t, VaultOptions{Retain: true})
		promptCalls := 0
		vRetain.promptFn = func(_ string) ([]byte, error) {
			promptCalls++
			return bytes.Clone(pass), nil
		}

		if _, err := vRetain.decrypt(sealed); err != nil {
			t.Fatalf("first decrypt(Retain=true) unexpected error: %v", err)
		}
		if _, err := vRetain.decrypt(sealed); err != nil {
			t.Fatalf("second decrypt(Retain=true) unexpected error: %v", err)
		}
		if promptCalls != 1 {
			t.Errorf("promptCalls=%d, want 1", promptCalls)
		}
	})

	t.Run("valid round trip", func(t *testing.T) {
		got, err := seedVault.decrypt(sealed)
		if err != nil {
			t.Fatalf("decrypt unexpected error: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted bytes=%x, want %x", got, plain)
		}
	})
}
