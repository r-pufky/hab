package secrets

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	hablog "github.com/r-pufky/hab/internal"
)

func newTestLogger(t *testing.T, level slog.Level) (*slog.Logger, *bytes.Buffer) {
	t.Helper()

	var buf bytes.Buffer
	lvlVar := &slog.LevelVar{}
	lvlVar.Set(level)
	return hablog.NewLogger(&buf, lvlVar), &buf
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

func TestIsQuantumSafeGPG_Integration(t *testing.T) {
	t.Run("returns false and logs warning for RSA recipient", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if isQuantumSafeGPG(recipient, logger) {
			t.Fatal("isQuantumSafeGPG(RSA recipient) = true, want false")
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

	t.Run("empty recipient inspects default secret key", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if isQuantumSafeGPG("", logger) {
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

		if isQuantumSafeGPG(recipient, nil) {
			t.Fatal("isQuantumSafeGPG(recipient, nil)=true, want false")
		}
	})

	t.Run("unknown recipient logs lookup failure and returns false", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		if isQuantumSafeGPG("unknown@example.invalid", logger) {
			t.Fatal("isQuantumSafeGPG(unknown)=true, want false")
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

	t.Run("empty keyring returns false and logs no encryption key found", func(t *testing.T) {
		if _, err := exec.LookPath("gpg"); err != nil {
			t.Skipf("\nSKIP: GPG binary not in PATH: %v\n", err)
		}
		emptyHome := t.TempDir()
		if err := os.Chmod(emptyHome, 0o700); err != nil {
			t.Fatalf("chmod GNUPGHOME: %v", err)
		}
		t.Setenv("GNUPGHOME", emptyHome)

		logger, buf := newTestLogger(t, slog.LevelWarn)

		if isQuantumSafeGPG("", logger) {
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

func TestEncryptGPG_Integration(t *testing.T) {
	plain := []byte("top-secret-value")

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

	t.Run("fatalNonQuantum=false warns and returns armored ciphertext", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, buf := newTestLogger(t, slog.LevelWarn)

		cipher, err := encryptGPG(plain, "  "+recipient+"  ", false, logger)
		if err != nil {
			t.Fatalf("encryptGPG failed: %v", err)
		}
		if !bytes.Contains(cipher, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatalf("expected armored message, got:\n%s", string(cipher))
		}
		if !strings.Contains(buf.String(), "gpg key is not quantum-safe") {
			t.Fatalf("expected warning log, got:\n%s", buf.String())
		}
	})

	t.Run("empty recipient uses default-recipient-self", func(t *testing.T) {
		_ = setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		cipher, err := encryptGPG(plain, "", false, logger)
		if err != nil {
			t.Fatalf("encryptGPG with empty recipient failed: %v", err)
		}
		if !bytes.Contains(cipher, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatalf("expected armored message, got:\n%s", string(cipher))
		}
	})

	t.Run("encrypt failure returns wrapped error", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		if err := os.RemoveAll(filepath.Join(os.Getenv("GNUPGHOME"), "pubring.kbx")); err != nil {
			t.Fatalf("remove pubring.kbx: %v", err)
		}

		ct, err := encryptGPG(plain, recipient, false, logger)
		if err == nil || ct != nil {
			t.Fatalf("expected error and nil ciphertext, got ct=%q err=%v", string(ct), err)
		}
		if !strings.Contains(err.Error(), "GPG encrypt failed:") {
			t.Fatalf("expected wrapped GPG encrypt error, got: %v", err)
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
}

func TestDecryptGPG_Integration(t *testing.T) {
	plain := []byte("top-secret-value")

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

	t.Run("decrypts armored ciphertext back to plaintext", func(t *testing.T) {
		recipient := setupTestGPG(t)
		logger, _ := newTestLogger(t, slog.LevelWarn)

		cipher, err := encryptGPG(plain, recipient, false, logger)
		if err != nil {
			t.Fatalf("encryptGPG failed: %v", err)
		}

		got, err := decryptGPG(cipher)
		if err != nil {
			t.Fatalf("decryptGPG failed: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("decrypted=%q, want %q", string(got), string(plain))
		}
	})

	t.Run("fails on non-PGP input", func(t *testing.T) {
		_ = setupTestGPG(t)

		got, err := decryptGPG([]byte("not-pgp-data"))
		if err == nil || got != nil {
			t.Fatalf("expected error and nil plaintext, got got=%q err=%v", string(got), err)
		}
		if !strings.Contains(err.Error(), "GPG decrypt failed:") {
			t.Fatalf("expected wrapped GPG decrypt error, got: %v", err)
		}
	})

	t.Run("fails when secret key is missing", func(t *testing.T) {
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
}
