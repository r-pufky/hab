// Handle ML-KEM-1024 and AES-256-GCM envelope encryption.
//
// Derive symmetric data-encryption keys from ML-KEM-1024 shared secrets via
// HKDF-SHA256, seal payloads with AES-256-GCM, and wrap/unwrap ML-KEM-1024
// seeds.

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	envelopeHeader         = "HABMLKEM"                                     // Identifies ML-KEM-1024 + AES-256-GCM ciphertext blobs.
	envelopeVersion   byte = 1                                              // Binary envelope wire format version.
	envelopeNonceLen       = 12                                             // AES-256-GCM nonce byte length.
	envelopeKeyLen         = 32                                             // Derived AES-256 byte length.
	envelopeHeaderLen      = len(envelopeHeader) + 1 + 4 + envelopeNonceLen // Envelop header length.
)

var (
	errInvalidEnvelope            = errors.New("invalid ML-KEM-1024 envelope")
	errUnsupportedEnvelopeVersion = errors.New("unsupported ML-KEM-1024 envelope version")
	errInvalidSeedSize            = errors.New("invalid ML-KEM-1024 seed size")
	errUnsupportedSeedAuth        = errors.New("unsupported seed auth")
)

// generateMLKEMSeed returns a 64-byte ML-KEM-1024 seed from rng.
func generateMLKEMSeed(rng io.Reader) ([]byte, error) {
	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(rng, seed); err != nil {
		return nil, fmt.Errorf("read ML-KEM-1024 seed: %w", err)
	}
	return seed, nil
}

// deriveEnvelopeKey derives a 32-byte AES-256 key from an ML-KEM-1024 shared
// secret using HKDF-SHA256.
func deriveEnvelopeKey(sharedSecret []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, sharedSecret, nil, "hab-mlkem1024-aes256gcm-v1", envelopeKeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive AES-256-GCM envelope key: %w", err)
	}
	return key, nil
}

// encryptMLKEM1024 encapsulates a shared secret to encapsulation key, derives
// an AES-256-GCM key via HKDF-SHA256, and seals plaintext into a versioned
// binary envelope.
func encryptMLKEM1024(plaintext []byte, ek *mlkem.EncapsulationKey1024, rng io.Reader) ([]byte, error) {
	sharedSecret, kemCiphertext := ek.Encapsulate()

	key, err := deriveEnvelopeKey(sharedSecret)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}

	nonce := make([]byte, envelopeNonceLen)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, fmt.Errorf("generate envelope nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	ctLen := len(kemCiphertext)
	totalLen := envelopeHeaderLen + ctLen + len(ciphertext)
	out := make([]byte, 0, totalLen)

	out = append(out, envelopeHeader...)
	out = append(out, envelopeVersion)

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(ctLen))
	out = append(out, lenBuf[:]...)
	out = append(out, kemCiphertext...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// decryptMLKEM1024 parses a versioned ML-KEM-1024 envelope, decapsulates the
// shared secret using decapsulation key, derives the AES-256-GCM key, and
// opens the payload.
func decryptMLKEM1024(envelope []byte, dk *mlkem.DecapsulationKey1024) ([]byte, error) {
	if len(envelope) < envelopeHeaderLen {
		return nil, errInvalidEnvelope
	}
	if string(envelope[:len(envelopeHeader)]) != envelopeHeader {
		return nil, errInvalidEnvelope
	}
	if envelope[len(envelopeHeader)] != envelopeVersion {
		return nil, errUnsupportedEnvelopeVersion
	}

	ctLen := int(binary.BigEndian.Uint32(envelope[len(envelopeHeader)+1 : len(envelopeHeader)+5]))
	kemStart := len(envelopeHeader) + 5
	kemEnd := kemStart + ctLen
	nonceEnd := kemEnd + envelopeNonceLen

	if ctLen <= 0 || nonceEnd > len(envelope) {
		return nil, errInvalidEnvelope
	}

	kemCiphertext := envelope[kemStart:kemEnd]
	nonce := envelope[kemEnd:nonceEnd]
	ciphertext := envelope[nonceEnd:]

	sharedSecret, err := dk.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate ML-KEM-1024 shared secret: %w", err)
	}

	key, err := deriveEnvelopeKey(sharedSecret)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt envelope payload: %w", err)
	}
	return plaintext, nil
}

// encryptSeed wraps a 64-byte ML-KEM-1024 seed using either "gpg" (via GPGEncrypt
// in gpg.go) or "password" (via encryptSeedWithPassword in password.go).
func encryptSeed(auth string, seed []byte, gpgRecipient string, password []byte, rng io.Reader) ([]byte, error) {
	if len(seed) != mlkem.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", errInvalidSeedSize, len(seed), mlkem.SeedSize)
	}

	switch strings.ToLower(strings.TrimSpace(auth)) {
	case "gpg":
		return encryptGPG(seed, gpgRecipient, false, nil)
	case "password":
		return encryptPass(seed, password, rng)
	default:
		return nil, fmt.Errorf("%w: %q", errUnsupportedSeedAuth, auth)
	}
}

// decryptSeed unwraps a protected ML-KEM-1024 seed using either "gpg" (via
// GPGDecrypt in gpg.go) or "password" (via decryptSeedWithPassword in
// password.go) and validates the resulting seed length.
func decryptSeed(auth string, wrapped []byte, password []byte) ([]byte, error) {
	var (
		seed []byte
		err  error
	)

	switch strings.ToLower(strings.TrimSpace(auth)) {
	case "gpg":
		seed, err = decryptGPG(wrapped)
	case "password":
		seed, err = decryptPass(wrapped, password)
	default:
		return nil, fmt.Errorf("%w: %q", errUnsupportedSeedAuth, auth)
	}
	if err != nil {
		return nil, err
	}

	if len(seed) != mlkem.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", errInvalidSeedSize, len(seed), mlkem.SeedSize)
	}
	return seed, nil
}
