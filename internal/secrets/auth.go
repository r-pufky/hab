// Supported authentication mechanisms for secrets.
//
// Auth mechanisms are used to wrap plaintext material (seeds) in an encrypted
// at rest state using GPG (passthrough) or password (Argon2id w/ post-quantum
// cryptography). This enables seeds to be rotated and authentication
// mechanisms changed without the need to re-encrypt all data.
//
// Security(GPG):
//   TODO: update docs and note for GPG usage:
//   * RSA/ECC/ECDH/ElGamal are not post-quantum crypto safe.
//   * GnuPG 2.5+ ML-KEM subkeys (Kyber) support, post-quantum safe. This is
//     only safe if target key actually has an ML-KEM encryption subkey
//     available and selected; not just from --encrypt.

package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"

	"github.com/r-pufky/hab/internal"
	"golang.org/x/crypto/argon2"
)

const (
	argon2SaltLen        = 16        // Argon2id salt length.
	argon2Time    uint32 = 3         // Argon2id iterations.
	argon2Memory  uint32 = 64 * 1024 // Argon2id memory cost in KiB.
	argon2Threads uint8  = 4         // Argon2id parallel threads.
)

var (
	errPassEmpty     = errors.New("password must not be empty")
	errPassMismatch  = errors.New("passwords do not match")
	errPassCipherLen = errors.New("invalid cipher block length")
)

// derivePassKey derives a fixed-length encryption key from password and salt
// using Argon2id.
func derivePassKey(password, salt []byte) []byte {
	return argon2.IDKey(
		password,
		salt,
		argon2Time,
		argon2Memory,
		argon2Threads,
		envKeyLen,
	)
}

// encryptPass encrypts plain text using password derived encryption key via
// Argon2id+AES-256-GCM with salt and nonce bytes read from rng. Both salt and
// nonce are cryptographically validated inside the sealed GCM blob to prevent
// tampering.
func encryptPass(plain, password []byte, rng io.Reader) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}

	if len(password) == 0 {
		return nil, errPassEmpty
	}

	salt := make([]byte, argon2SaltLen)
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, fmt.Errorf("generate random salt: %w", err)
	}

	nonce := make([]byte, envNonceLen)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, fmt.Errorf("generate random nonce: %w", err)
	}

	block, err := aes.NewCipher(derivePassKey(password, salt))
	if err != nil {
		return nil, fmt.Errorf("create AES cipher block from derived key: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM mode from derived key: %w", err)
	}

	aad := make([]byte, 0, len(salt)+len(nonce))
	aad = append(aad, salt...)
	aad = append(aad, nonce...)

	cipher := gcm.Seal(nil, nonce, plain, aad)

	out := make([]byte, 0, len(salt)+len(nonce)+len(cipher))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, cipher...)
	return out, nil
}

// decryptPass decrypts sealed cipher text using password derived encryption
// key via Argon2id+AES-256-GCM. Both salt and nonce are cryptographically
// validated inside the sealed GCM blob to identify tampering.
func decryptPass(sealed, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errPassEmpty
	}

	minHeaderLen := argon2SaltLen + envNonceLen
	if len(sealed) < minHeaderLen {
		return nil, fmt.Errorf("payload too short: got %d bytes, want at least %d", len(sealed), minHeaderLen)
	}

	salt := sealed[:argon2SaltLen]
	block, err := aes.NewCipher(derivePassKey(password, salt))
	if err != nil {
		return nil, fmt.Errorf("init AES cipher block: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM mode: %w", err)
	}

	minLen := minHeaderLen + gcm.Overhead()
	if len(sealed) < minLen {
		return nil, fmt.Errorf("payload too short: got %d bytes, want at least %d", len(sealed), minLen)
	}

	nonce := sealed[argon2SaltLen:minHeaderLen]
	cipherBlob := sealed[minHeaderLen:]

	aad := make([]byte, 0, len(salt)+len(nonce))
	aad = append(aad, salt...)
	aad = append(aad, nonce...)

	plain, err := gcm.Open(nil, nonce, cipherBlob, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}

	return plain, nil
}

// isQuantumSafeGPG checks whether target recipient encryption subkey (or
// default secret key when recipient is empty) is quantum-safe. It logs a
// warning when a non-quantum-safe key is found and returns true if
// quantum-safe, or false if non-quantum-safe or GPG lookup error occurs.
func isQuantumSafeGPG(recipient string, logger *slog.Logger) bool {
	if logger == nil {
		logger = internal.NewLogger(os.Stderr, nil)
	}

	var args []string
	if recipient == "" {
		args = []string{"--batch", "--with-colons", "--list-secret-keys"}
	} else {
		args = []string{"--batch", "--with-colons", "--list-keys", "--", recipient}
	}

	out, err := exec.Command("gpg", args...).Output()
	if err != nil {
		logger.Warn(
			"gpg key is not quantum-safe",
			"status", "unsafe",
			"recipient", recipient,
			"reason", "gpg lookup failed",
			"error", err,
		)
		return false
	}

	var foundEncryptKey bool
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}

		fields := strings.Split(line, ":")
		if len(fields) <= 11 {
			continue
		}

		// Record type is field 0 ("pub", "sub", "sec", "ssb").
		recType := fields[0]
		if recType != "sub" && recType != "ssb" && recType != "pub" && recType != "sec" {
			continue
		}

		// Capabilities are field 11.
		if !strings.ContainsAny(fields[11], "eE") {
			continue
		}
		foundEncryptKey = true

		// Algorithm ID/name is field 3.
		algo := fields[3]
		switch strings.ToLower(strings.TrimSpace(algo)) {
		case "mlkem768x25519", "mlkem1024x384", "mlkem768", "mlkem1024":
		default:
			logger.Warn(
				"gpg key is not quantum-safe",
				"status", "unsafe",
				"recipient", recipient,
				"record_type", recType,
				"algorithm", algo,
			)
			return false
		}
	}

	if !foundEncryptKey {
		logger.Warn(
			"gpg key is not quantum-safe",
			"status", "unsafe",
			"recipient", recipient,
			"reason", "no encryption key found",
		)
		return false
	}

	return true
}

// EncryptGPG returns ASCII-armored encrypted cipher from GPG CLI. Always warns
// if provided GPG key is non-quantum safe, and optionally can be made fatal.
func encryptGPG(plain []byte, recipient string, fatalNonQuantum bool, logger *slog.Logger) ([]byte, error) {
	if logger == nil {
		logger = internal.NewLogger(os.Stderr, nil)
	}

	args := []string{"--batch", "--yes", "--armor", "--encrypt"}
	trimmed := strings.TrimSpace(recipient)

	if !isQuantumSafeGPG(trimmed, logger) && fatalNonQuantum {
		return nil, errors.New("gpg key is not quantum-safe")
	}

	switch trimmed {
	case "":
		args = append(args, "--default-recipient-self")
	default:
		args = append(args, "--recipient", trimmed)
	}

	cmd := exec.Command("gpg", args...)
	cmd.Stdin = bytes.NewReader(plain)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("GPG encrypt failed: %w", err)
		}
		return nil, fmt.Errorf("GPG encrypt failed: %s: %w", msg, err)
	}
	return stdout.Bytes(), nil
}

// decryptGPG returns plaintext bytes from GPG CLI.
func decryptGPG(gpg []byte) ([]byte, error) {
	cmd := exec.Command("gpg", "--batch", "--yes", "--decrypt")
	cmd.Stdin = bytes.NewReader(gpg)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("GPG decrypt failed: %w", err)
		}
		return nil, fmt.Errorf("GPG decrypt failed: %s: %w", msg, err)
	}
	return stdout.Bytes(), nil
}
