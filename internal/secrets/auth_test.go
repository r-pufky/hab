package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal"
)

func newTestLogger(t *testing.T, level slog.Level) (*slog.Logger, *bytes.Buffer) {
	t.Helper()

	var buf bytes.Buffer
	lvlVar := &slog.LevelVar{}
	lvlVar.Set(level)
	return internal.NewLogger(&buf, lvlVar), &buf
}

type errReader struct {
	failAfter int
	readCount int
	err       error
}

func (r *errReader) Read(p []byte) (int, error) {
	r.readCount++
	if r.readCount > r.failAfter {
		return 0, r.err
	}
	for i := range p {
		p[i] = byte(r.readCount*31 + i)
	}
	return len(p), nil
}

func setupTestGPG(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skipf("\nSKIP: GPG binary not in PATH: %v\n", err)
	}

	gnupgHome := t.TempDir()
	if err := os.Chmod(gnupgHome, 0o700); err != nil {
		t.Fatalf("\nchmod GNUPGHOME %q: %v\n", gnupgHome, err)
	}
	t.Setenv("GNUPGHOME", gnupgHome)

	// Generate an unattended test RSA key pair.
	batchInput := strings.NewReader(
		"Key-Type: RSA\n" +
			"Key-Length: 2048\n" +
			"Name-Real: hab-test\n" +
			"Name-Email: hab-test@example.invalid\n" +
			"Expire-Date: 0\n" +
			"%no-protection\n" +
			"%commit\n",
	)
	cmd := exec.Command("gpg", "--batch", "--full-generate-key")
	cmd.Stdin = batchInput

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("\ngpg --full-generate-key failed: %s: %v\n", strings.TrimSpace(stderr.String()), err)
	}

	return "hab-test@example.invalid"
}

func TestDerivePassKey(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key1 := derivePassKey([]byte("passphrase-a"), salt)
	key2 := derivePassKey([]byte("passphrase-a"), salt)
	keyDiffPW := derivePassKey([]byte("passphrase-b"), salt)
	keyDiffSalt := derivePassKey([]byte("passphrase-a"), []byte("fedcba9876543210"))

	if len(key1) != envelopeKeyLen {
		t.Fatalf("derivePassKey=%d, want %d", len(key1), envelopeKeyLen)
	}
	if !bytes.Equal(key1, key2) {
		t.Fatal("derivePassKey is not deterministic for identical password and salt")
	}
	if bytes.Equal(key1, keyDiffPW) {
		t.Fatal("derivePassKey produced identical keys for different passwords")
	}
	if bytes.Equal(key1, keyDiffSalt) {
		t.Fatal("derivePassKey produced identical keys for different salts")
	}
}

func TestEncryptPass(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	wantErr := errors.New("rng failure")

	t.Run("empty password", func(t *testing.T) {
		_, err := encryptPass(plain, nil, rand.Reader)
		if !errors.Is(err, errPassEmpty) {
			t.Fatalf("encryptPass(nil) error=%v, want %v", err, errPassEmpty)
		}

		_, err = encryptPass(plain, []byte{}, rand.Reader)
		if !errors.Is(err, errPassEmpty) {
			t.Fatalf("encryptPass('') error=%v, want %v", err, errPassEmpty)
		}
	})

	t.Run("salt rng error", func(t *testing.T) {
		rng := &errReader{failAfter: 0, err: wantErr}
		_, err := encryptPass(plain, pass, rng)
		if !errors.Is(err, wantErr) {
			t.Fatalf("encryptPass(salt rng fail) error=%v, want %v", err, wantErr)
		}
	})

	t.Run("nonce rng error", func(t *testing.T) {
		rng := &errReader{failAfter: 1, err: wantErr}
		_, err := encryptPass(plain, pass, rng)
		if !errors.Is(err, wantErr) {
			t.Fatalf("encryptPass(nonce rng fail) error=%v, want %v", err, wantErr)
		}
	})

	t.Run("short rng read", func(t *testing.T) {
		short := strings.NewReader("ab")
		_, err := encryptPass(plain, pass, short)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("encryptPass(short rng) error=%v, want %v", err, io.ErrUnexpectedEOF)
		}
	})

	t.Run("round trip and AAD integrity", func(t *testing.T) {
		enc1, err := encryptPass(plain, pass, rand.Reader)
		if err != nil {
			t.Fatalf("encryptPass #1 unexpected error: %v", err)
		}

		enc2, err := encryptPass(plain, pass, rand.Reader)
		if err != nil {
			t.Fatalf("encryptPass #2 unexpected error: %v", err)
		}

		if bytes.Equal(enc1, enc2) {
			t.Fatal("encryptPass produced identical output for two calls with random salt/nonce")
		}

		gotPlain, err := decryptPass(enc1, pass)
		if err != nil {
			t.Fatalf("decryptPass unexpected error: %v", err)
		}
		if !bytes.Equal(gotPlain, plain) {
			t.Fatalf("decrypted plain=%x, want %x", gotPlain, plain)
		}

		// Tampering with salt must fail authentication.
		tamperedSalt := bytes.Clone(enc1)
		tamperedSalt[0] ^= 0xff
		if _, err := decryptPass(tamperedSalt, pass); err == nil {
			t.Fatal("decryptPass succeeded with tampered salt, want error")
		}

		// Tampering with nonce must fail authentication.
		tamperedNonce := bytes.Clone(enc1)
		tamperedNonce[argon2SaltLen] ^= 0xff
		if _, err := decryptPass(tamperedNonce, pass); err == nil {
			t.Fatal("decryptPass succeeded with tampered nonce, want error")
		}
	})
}

func TestDecryptPass(t *testing.T) {
	plain := []byte("ml-kem-1024-seed-material-32-bytes!!")
	pass := []byte("correct-horse-battery-staple")
	wrongPass := []byte("wrong-password-attempt")

	sealed, err := encryptPass(plain, pass, rand.Reader)
	if err != nil {
		t.Fatalf("TestDecryptPass(encryptPass) setup failed: %v", err)
	}

	gcmOverhead := 16
	if block, err := aes.NewCipher(make([]byte, 32)); err == nil {
		if gcm, err := cipher.NewGCM(block); err == nil {
			gcmOverhead = gcm.Overhead()
		}
	}
	minValidLen := argon2SaltLen + envelopeNonceLen + gcmOverhead

	t.Run("empty password", func(t *testing.T) {
		for _, badPass := range [][]byte{nil, {}} {
			if _, err := decryptPass(sealed, badPass); !errors.Is(err, errPassEmpty) {
				t.Fatalf("decryptPass(pass=%q) error=%v, want %v", badPass, err, errPassEmpty)
			}
		}
	})

	t.Run("truncated payloads", func(t *testing.T) {
		shortInputs := map[string][]byte{
			"nil":               nil,
			"empty":             {},
			"shorter than salt": sealed[:max(0, argon2SaltLen-1)],
			"header only":       sealed[:argon2SaltLen+envelopeNonceLen],
			"below gcm tag min": sealed[:minValidLen-1],
		}

		for name, in := range shortInputs {
			t.Run(name, func(t *testing.T) {
				if _, err := decryptPass(in, pass); err == nil {
					t.Fatalf("decryptPass(%s) succeeded, want error", name)
				}
			})
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		if _, err := decryptPass(sealed, wrongPass); err == nil {
			t.Fatal("decryptPass with wrong password succeeded, want error")
		}
	})

	t.Run("tampered bytes across frame", func(t *testing.T) {
		tamperCases := map[string]int{
			"salt first byte":    0,
			"salt last byte":     argon2SaltLen - 1,
			"nonce first byte":   argon2SaltLen,
			"nonce last byte":    argon2SaltLen + envelopeNonceLen - 1,
			"ciphertext body":    argon2SaltLen + envelopeNonceLen,
			"gcm auth tag bytes": len(sealed) - 1,
		}

		for name, idx := range tamperCases {
			t.Run(name, func(t *testing.T) {
				corrupted := bytes.Clone(sealed)
				corrupted[idx] ^= 0x01
				if _, err := decryptPass(corrupted, pass); err == nil {
					t.Fatalf("decryptPass with %s bit flip succeeded, want error", name)
				}
			})
		}
	})

	t.Run("valid round trip", func(t *testing.T) {
		got, err := decryptPass(sealed, pass)
		if err != nil {
			t.Fatalf("decryptPass unexpected error: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted bytes=%x, want %x", got, plain)
		}
	})
}

func TestIsQuantumSafeGPG(t *testing.T) {
	t.Run("returns false and logs warning for RSA recipient", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if got := isQuantumSafeGPG(recipient, logger); got {
			t.Fatal("isQuantumSafeGPG(RSA)=true, want false")
		}

		out := buf.String()
		for _, want := range []string{
			"level=WARN",
			`msg="gpg key is not quantum-safe"`,
			"status=unsafe",
			"recipient=" + recipient,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("log output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("empty recipient inspects default secret key and returns false for RSA", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if got := isQuantumSafeGPG("", logger); got {
			t.Fatal("isQuantumSafeGPG('')=true, want false")
		}

		out := buf.String()
		for _, want := range []string{
			"level=WARN",
			`msg="gpg key is not quantum-safe"`,
			"status=unsafe",
			`recipient=""`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("log output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("nil logger falls back without panicking", func(t *testing.T) {
		recipient := setupTestGPG(t)

		if got := isQuantumSafeGPG(recipient, nil); got {
			t.Fatal("isQuantumSafeGPG(recipient, nil)=true, want false")
		}
	})

	t.Run("gpg lookup failure logs reason and returns false", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if got := isQuantumSafeGPG("unknown-key@example.invalid", logger); got {
			t.Fatal("isQuantumSafeGPG(unknown recipient)=true, want false")
		}

		out := buf.String()
		for _, want := range []string{
			"level=WARN",
			`msg="gpg key is not quantum-safe"`,
			"status=unsafe",
			`reason="gpg lookup failed"`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("log output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("returns false and logs warning on empty keyring", func(t *testing.T) {
		// Create temporary new GPG home for empty keyring.
		if _, err := exec.LookPath("gpg"); err != nil {
			t.Skipf("\nSKIP: GPG binary not in PATH: %v\n", err)
		}
		emptyHome := t.TempDir()
		if err := os.Chmod(emptyHome, 0o700); err != nil {
			t.Fatalf("chmod GNUPGHOME: %v", err)
		}
		t.Setenv("GNUPGHOME", emptyHome)

		logger, buf := newTestLogger(t, slog.LevelWarn)

		if got := isQuantumSafeGPG("", logger); got {
			t.Fatal("isQuantumSafeGPG(empty keyring)=true, want false")
		}

		out := buf.String()
		for _, want := range []string{
			"level=WARN",
			`msg="gpg key is not quantum-safe"`,
			"status=unsafe",
			`reason="no encryption key found"`,
		} {
			if !strings.Contains(out, want) {
				t.Errorf("log output missing %q:\n%s", want, out)
			}
		}
	})
}

func TestEncryptGPG(t *testing.T) {
	plain := []byte("top-secret-value")

	t.Run("fatalNonQuantum=true aborts without encrypting on RSA key", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		ct, err := encryptGPG(plain, recipient, true, logger)
		if err == nil {
			t.Fatal("encryptGPG(..., fatalNonQuantum=true) succeeded on RSA key, want error")
		}
		if ct != nil {
			t.Fatalf("expected nil ciphertext on fatal failure, got %q", string(ct))
		}
		if !strings.Contains(err.Error(), "not quantum-safe") {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(buf.String(), "gpg key is not quantum-safe") {
			t.Fatalf("expected warning log before fatal abort, got:\n%s", buf.String())
		}
	})

	t.Run("fatalNonQuantum=false warns and encrypts with explicit recipient", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		ct, err := encryptGPG(plain, "  "+recipient+"  ", false, logger)
		if err != nil {
			t.Fatalf("encryptGPG(..., fatalNonQuantum=false) failed: %v", err)
		}
		if !bytes.Contains(ct, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatalf("expected ASCII-armored PGP ciphertext, got:\n%s", string(ct))
		}
		if !strings.Contains(buf.String(), "gpg key is not quantum-safe") {
			t.Fatalf("expected warning log in non-fatal mode, got:\n%s", buf.String())
		}
	})

	t.Run("empty recipient uses default-recipient-self when non-fatal", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		ct, err := encryptGPG(plain, "   ", false, logger)
		if err != nil {
			t.Fatalf("encryptGPG with empty recipient failed: %v", err)
		}
		if !bytes.Contains(ct, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatalf("expected ASCII-armored PGP ciphertext, got:\n%s", string(ct))
		}
		if !strings.Contains(buf.String(), `recipient=""`) {
			t.Fatalf("expected empty recipient in warning log, got:\n%s", buf.String())
		}
	})

	t.Run("nil logger falls back without panicking", func(t *testing.T) {
		recipient := setupTestGPG(t)

		ct, err := encryptGPG(plain, recipient, false, nil)
		if err != nil {
			t.Fatalf("encryptGPG with nil logger failed: %v", err)
		}
		if !bytes.Contains(ct, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatalf("expected ASCII-armored PGP ciphertext, got:\n%s", string(ct))
		}
	})

	t.Run("gpg encrypt command failure returns wrapped error", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		// Remove keyring directory after setup so gpg --encrypt fails during cmd.Run().
		gnupgHome := os.Getenv("GNUPGHOME")
		if err := os.RemoveAll(filepath.Join(gnupgHome, "pubring.kbx")); err != nil {
			t.Fatalf("remove pubring.kbx: %v", err)
		}

		ct, err := encryptGPG(plain, recipient, false, logger)
		if err == nil {
			t.Fatal("encryptGPG with missing keyring succeeded, want error")
		}
		if ct != nil {
			t.Fatalf("expected nil ciphertext on command error, got %q", string(ct))
		}
		if !strings.Contains(err.Error(), "GPG encrypt failed:") {
			t.Fatalf("expected wrapped GPG encrypt error, got: %v", err)
		}
	})
}

func TestDecryptGPG(t *testing.T) {
	plain := []byte("top-secret-value")

	t.Run("decrypts valid armored ciphertext back to plaintext", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		cipher, err := encryptGPG(plain, recipient, false, logger)
		if err != nil {
			t.Fatalf("encryptGPG setup failed: %v", err)
		}

		got, err := decryptGPG(cipher)
		if err != nil {
			t.Fatalf("decryptGPG failed: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted plaintext=%q, want %q", string(got), string(plain))
		}
	})

	t.Run("non-GPG input returns wrapped error with stderr message", func(t *testing.T) {
		_ = setupTestGPG(t)

		got, err := decryptGPG([]byte("not-a-valid-pgp-message"))
		if err == nil {
			t.Fatal("decryptGPG(invalid input) succeeded, want error")
		}
		if got != nil {
			t.Fatalf("expected nil plaintext on error, got %q", string(got))
		}
		if !strings.Contains(err.Error(), "GPG decrypt failed:") {
			t.Fatalf("expected wrapped GPG decrypt error, got: %v", err)
		}
	})

	t.Run("missing secret key returns wrapped error with stderr message", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		cipher, err := encryptGPG(plain, recipient, false, logger)
		if err != nil {
			t.Fatalf("encryptGPG setup failed: %v", err)
		}

		// Point GNUPGHOME at a separate directory containing only public keyring.
		pubOnlyHome := t.TempDir()
		if err := os.Chmod(pubOnlyHome, 0o700); err != nil {
			t.Fatalf("chmod GNUPGHOME: %v", err)
		}
		srcPubring := filepath.Join(os.Getenv("GNUPGHOME"), "pubring.kbx")
		pubringBytes, err := os.ReadFile(srcPubring)
		if err != nil {
			t.Fatalf("read pubring.kbx: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pubOnlyHome, "pubring.kbx"), pubringBytes, 0o600); err != nil {
			t.Fatalf("write pubring.kbx: %v", err)
		}
		t.Setenv("GNUPGHOME", pubOnlyHome)

		got, err := decryptGPG(cipher)
		if err == nil {
			t.Fatal("decryptGPG without secret key succeeded, want error")
		}
		if got != nil {
			t.Fatalf("expected nil plaintext on error, got %q", string(got))
		}
		if !strings.Contains(err.Error(), "GPG decrypt failed:") {
			t.Fatalf("expected wrapped GPG decrypt error, got: %v", err)
		}
	})

	t.Run("gpg binary not in PATH returns wrapped error", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())

		got, err := decryptGPG([]byte("any-bytes"))
		if err == nil {
			t.Fatal("decryptGPG with empty PATH succeeded, want error")
		}
		if got != nil {
			t.Fatalf("expected nil plaintext on error, got %q", string(got))
		}
		if !strings.Contains(err.Error(), "GPG decrypt failed:") {
			t.Fatalf("expected wrapped GPG decrypt error, got: %v", err)
		}
	})
}
