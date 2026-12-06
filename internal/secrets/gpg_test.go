package secrets

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-pufky/hab/internal/store"
)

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

	// Generate an unattended test RSA keypair.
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

func TestEncryptGPG(t *testing.T) {
	recipient := setupTestGPG(t)
	plaintext := []byte("ml-kem-1024-seed-material-012345")

	armored, err := encryptGPG(plaintext, recipient)
	if err != nil {
		t.Fatalf("\nencryptGPG(%q): %v\n", recipient, err)
	}
	if !bytes.HasPrefix(armored, []byte("-----BEGIN PGP MESSAGE-----")) {
		t.Fatalf("\nEncrypt output missing PGP armor header: got %q\n", armored[:min(len(armored), 40)])
	}
	if bytes.Contains(armored, plaintext) {
		t.Fatal("\nEncrypt output leaked plaintext bytes in armored payload\n")
	}
}

func TestEncryptNoGPG(t *testing.T) {
	t.Setenv("PATH", "/nonexistent-hab-test-path")

	mem := store.NewMemStore()
	seedPath := filepath.Join("/mem", "secrets.mlkem1024.seed")
	rawSeed := []byte("0123456789abcdef0123456789abcdef")
	mem.SetFile(seedPath, rawSeed, 0o600)

	stagedSeed, err := mem.ReadFile(seedPath)
	if err != nil {
		t.Fatalf("\nReadFile(%q): %v\n", seedPath, err)
	}
	if !bytes.Equal(stagedSeed, rawSeed) {
		t.Fatalf("\nGot: %q, Want: %q\n", stagedSeed, rawSeed)
	}

	t.Run("explicit recipient fails when gpg missing", func(t *testing.T) {
		_, err := encryptGPG(stagedSeed, "ops@example.com")
		if err == nil {
			t.Fatal("Encrypt returned nil error, want failure")
		}
		if !strings.Contains(err.Error(), "gpg encrypt failed:") {
			t.Fatalf("\nEncrypt error = %q, Want: gpg encrypt failed\n", err.Error())
		}
	})

	t.Run("empty recipient fails when gpg missing", func(t *testing.T) {
		_, err := encryptGPG(stagedSeed, "   ")
		if err == nil {
			t.Fatal("Encrypt returned nil error, want failure")
		}
		if !strings.Contains(err.Error(), "gpg encrypt failed:") {
			t.Fatalf("\nEncrypt error = %q, Want: gpg encrypt failed\n", err.Error())
		}
	})
}

func TestDecryptGPG(t *testing.T) {
	recipient := setupTestGPG(t)
	wantPlaintext := []byte("ml-kem-1024-seed-material-fedcba")

	armored, err := encryptGPG(wantPlaintext, recipient)
	if err != nil {
		t.Fatalf("setup encryptGPG(%q): %v", recipient, err)
	}

	gotPlaintext, err := decryptGPG(armored)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(gotPlaintext, wantPlaintext) {
		t.Fatalf("Decrypt = %q, want %q", gotPlaintext, wantPlaintext)
	}
}

func TestDecryptNoGPG(t *testing.T) {
	t.Setenv("PATH", "/nonexistent-hab-test-path")

	mem := store.NewMemStore()
	blobPath := filepath.Join("/mem", "secrets.mlkem1024.key.asc")
	fakeBlob := []byte("-----BEGIN PGP MESSAGE-----\nstub\n-----END PGP MESSAGE-----\n")
	mem.SetFile(blobPath, fakeBlob, 0o600)

	blob, err := mem.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("\nReadFile(%q): %v\n", blobPath, err)
	}

	_, err = decryptGPG(blob)
	if err == nil {
		t.Fatal("Decrypt returned nil error, want failure")
	}
	if !strings.Contains(err.Error(), "gpg decrypt failed:") {
		t.Fatalf("\nDecrypt error = %q, Want: gpg decrypt failed", err.Error())
	}
}
