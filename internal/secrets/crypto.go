// Package secrets implements ML-KEM-1024 key encapsulation and AES-256-GCM
// envelope encryption for secret payloads. It generates ML-KEM seeds, derives
// per-encapsulation 256-bit symmetric keys via HKDF-SHA256, and packs or
// unpacks versioned binary envelopes (hab/mlkem1024-aes256gcm/1) containing
// the header, version byte, big-endian KEM ciphertext length, KEM ciphertext,
// nonce, and sealed payload.
//
// Security: Use modern systems. Overflow is possible on 32bit systems when
//     length checking envelope headers during decryption.

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	envHeader                = "hab/mlkem1024-aes256gcm/1" // Envelope header identifier.
	envVersion          byte = 1                           // Binary envelope wire format version.
	envVersionLen            = 1                           // Binary envelope wire format version header length (1 byte).
	envKemCiphertextLen      = 4                           // KEM ciphertext length uint32 for 1024 (4 bytes).
	envNonceLen              = 12                          // AES-256-GCM nonce byte length.
	envKeyLen                = 32                          // Derived AES-256 byte length.
)

const envHeaderLen = len(envHeader) + envVersionLen + envKemCiphertextLen + envNonceLen // Envelop header length.

var (
	errInvalidEnvelope            = errors.New("invalid ML-KEM-1024 envelope")
	errUnsupportedEnvelopeVersion = errors.New("unsupported ML-KEM-1024 envelope version")
	errInvalidSeedSize            = errors.New("invalid ML-KEM-1024 seed size")
)

// generateSeed returns a seed of mlkem.SeedSize from RNG.
func generateSeed(rng io.Reader) ([]byte, error) {
	if rng == nil {
		rng = rand.Reader
	}

	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(rng, seed); err != nil {
		clear(seed)
		return nil, fmt.Errorf("generate seed: %w", err)
	}
	return seed, nil
}

// deriveEnvelopeKey derives a 32-byte AES-256 key from envelope header,
// envelope key length and shared secret. Shared secret must be generated per
// encapsulation and not re-used (Encapsulate/Decapsulate).
func deriveEnvelopeKey(sharedSecret []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, sharedSecret, nil, envHeader, envKeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive AES-256-GCM envelope key: %w", err)
	}
	return key, nil
}

// encryptMLKEM1024 encapsulates a shared secret to encapsulation key, derives
// an AES-256-GCM key via HKDF-SHA256, reads a fresh nonce from rng, seals
// plaintext, and packs the result into a versioned binary envelope (header,
// version, big-endian ML-KEM ciphertext length, ML-KEM ciphertext, nonce, and
// sealed payload).
func encryptMLKEM1024(plain []byte, ek *mlkem.EncapsulationKey1024, rng io.Reader) ([]byte, error) {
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

	nonce := make([]byte, envNonceLen)
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return nil, fmt.Errorf("generate envelope nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plain, nil)

	cipherTextLen := len(kemCiphertext)
	totalLen := envHeaderLen + cipherTextLen + len(ciphertext)
	out := make([]byte, 0, totalLen)

	out = append(out, envHeader...)
	out = append(out, envVersion)

	var lenBuf [envKemCiphertextLen]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(cipherTextLen))
	out = append(out, lenBuf[:]...)
	out = append(out, kemCiphertext...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out, nil
}

// decryptMLKEM1024 unpacks a versioned binary envelope (header, version,
// big-endian ML-KEM ciphertext length, ML-KEM ciphertext, nonce, and sealed
// payload), decapsulates the shared secret using dk, derives the AES-256-GCM
// key via HKDF-SHA256, and opens the payload.
func decryptMLKEM1024(envelope []byte, dk *mlkem.DecapsulationKey1024) ([]byte, error) {
	if len(envelope) < envHeaderLen {
		return nil, errInvalidEnvelope
	}

	versionOffset := len(envHeader)
	kemLenOffset := versionOffset + envVersionLen
	kemStart := kemLenOffset + envKemCiphertextLen

	if string(envelope[:versionOffset]) != envHeader {
		return nil, errInvalidEnvelope
	}
	if envelope[versionOffset] != envVersion {
		return nil, errUnsupportedEnvelopeVersion
	}

	cipherTextLen := int(binary.BigEndian.Uint32(envelope[kemLenOffset:kemStart]))
	kemEnd := kemStart + cipherTextLen
	nonceEnd := kemEnd + envNonceLen
	// Force 64bit to prevent overflow on 32bit systems.
	totalNeeded := uint64(kemStart) + uint64(cipherTextLen) + uint64(envNonceLen)

	if cipherTextLen <= 0 || totalNeeded > uint64(len(envelope)) {
		return nil, errInvalidEnvelope
	}

	kemCiphertext := envelope[kemStart:kemEnd]
	nonce := envelope[kemEnd:nonceEnd]
	ciphertext := envelope[nonceEnd:]

	sharedSecret, err := dk.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate shared secret: %w", err)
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

	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt envelope payload: %w", err)
	}
	return plain, nil
}

// isEncrypted reports whether data begins with the hab ML-KEM-1024 envelope
// header and supported version byte.
func isEncrypted(data []byte) bool {
	if len(data) < envHeaderLen {
		return false
	}
	return string(data[:len(envHeader)]) == envHeader && data[len(envHeader)] == envVersion
}
