package secrets

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/r-pufky/hab/internal/store"
)

type failingReader struct {
	err error
}

func (r failingReader) Read([]byte) (int, error) {
	return 0, r.err
}

type shortThenFailReader struct {
	remaining int
	err       error
}

func (r *shortThenFailReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, r.err
	}
	n := min(len(p), r.remaining)
	for i := range n {
		p[i] = byte(i + 1)
	}
	r.remaining -= n
	if r.remaining == 0 {
		return n, r.err
	}
	return n, nil
}

func generateTestKey(t *testing.T) (*mlkem.DecapsulationKey1024, []byte) {
	t.Helper()

	seed, err := generateMLKEMSeed(rand.Reader)
	if err != nil {
		t.Fatalf("\ngenerateMLKEMSeed: %v\n", err)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("\nmlkem.NewDecapsulationKey1024: %v\n", err)
	}
	return dk, seed
}

func TestGenerateMLKEMSeed(t *testing.T) {
	t.Run("success returns expected seed size", func(t *testing.T) {
		seed, err := generateMLKEMSeed(rand.Reader)
		if err != nil {
			t.Fatalf("\ngenerateMLKEMSeed: %v\n", err)
		}
		if len(seed) != mlkem.SeedSize {
			t.Fatalf("\nlen(seed) Got: %d, Want: %d", len(seed), mlkem.SeedSize)
		}
	})

	t.Run("reader error propagates", func(t *testing.T) {
		wantErr := errors.New("rng unavailable")
		_, err := generateMLKEMSeed(failingReader{err: wantErr})
		if !errors.Is(err, wantErr) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, wantErr)
		}
	})
}

func TestDeriveEnvelopeKey(t *testing.T) {
	dk, _ := generateTestKey(t)
	ssA, _ := dk.EncapsulationKey().Encapsulate()
	ssB, _ := dk.EncapsulationKey().Encapsulate()

	keyA1, err := deriveEnvelopeKey(ssA)
	if err != nil {
		t.Fatalf("\nderiveEnvelopeKey(ssA) #1: %v\n", err)
	}
	keyA2, err := deriveEnvelopeKey(ssA)
	if err != nil {
		t.Fatalf("\nderiveEnvelopeKey(ssA) #2: %v\n", err)
	}
	keyB, err := deriveEnvelopeKey(ssB)
	if err != nil {
		t.Fatalf("\nderiveEnvelopeKey(ssB): %v\n", err)
	}

	if len(keyA1) != envelopeKeyLen {
		t.Fatalf("\nlen(keyA1) Got: %d, Want: %d", len(keyA1), envelopeKeyLen)
	}
	if !bytes.Equal(keyA1, keyA2) {
		t.Fatal("deriveEnvelopeKey is not deterministic for equal shared secrets")
	}
	if bytes.Equal(keyA1, keyB) {
		t.Fatal("deriveEnvelopeKey produced identical keys for distinct shared secrets")
	}
}

func TestEncryptAnddecryptMLKEM1024(t *testing.T) {
	dk, _ := generateTestKey(t)
	ek := dk.EncapsulationKey()
	plaintext := []byte("test-token: secret-value")

	envelope, err := encryptMLKEM1024(plaintext, ek, rand.Reader)
	if err != nil {
		t.Fatalf("\nencryptMLKEM1024: %v\n", err)
	}
	if bytes.Contains(envelope, plaintext) {
		t.Fatal("envelope leaked plaintext bytes")
	}

	got, err := decryptMLKEM1024(envelope, dk)
	if err != nil {
		t.Fatalf("\ndecryptMLKEM1024: %v\n", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Got: %q, Want: %q", got, plaintext)
	}
}

func TestEncryptMLKEM1024Errors(t *testing.T) {
	dk, _ := generateTestKey(t)
	ek := dk.EncapsulationKey()
	plaintext := []byte("sensitive-payload")

	t.Run("nonce reader error propagates", func(t *testing.T) {
		wantErr := errors.New("nonce rng failure")
		_, err := encryptMLKEM1024(plaintext, ek, failingReader{err: wantErr})
		if !errors.Is(err, wantErr) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, wantErr)
		}
	})
}

func TestDecryptMLKEM1024Errors(t *testing.T) {
	dk, _ := generateTestKey(t)
	otherDK, _ := generateTestKey(t)

	validEnvelope, err := encryptMLKEM1024([]byte("payload"), dk.EncapsulationKey(), rand.Reader)
	if err != nil {
		t.Fatalf("\nsetup encryptMLKEM1024: %v\n", err)
	}

	t.Run("truncated envelope", func(t *testing.T) {
		_, err := decryptMLKEM1024(validEnvelope[:envelopeHeaderLen-1], dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("bad magic header", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		copy(bad[:len(envelopeHeader)], "BADMAGIC")

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("unsupported version", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		bad[len(envelopeHeader)] = envelopeVersion + 1

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errUnsupportedEnvelopeVersion) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errUnsupportedEnvelopeVersion)
		}
	})

	t.Run("zero ciphertext length", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		binary.BigEndian.PutUint32(bad[len(envelopeHeader)+1:len(envelopeHeader)+5], 0)

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("ciphertext length exceeds remaining bytes", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		binary.BigEndian.PutUint32(bad[len(envelopeHeader)+1:len(envelopeHeader)+5], uint32(len(bad)*2))

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, errInvalidEnvelope)
		}
	})

	t.Run("wrong decapsulation key fails authentication", func(t *testing.T) {
		if _, err := decryptMLKEM1024(validEnvelope, otherDK); err == nil {
			t.Fatal("expected error with wrong decapsulation key, got nil")
		}
	})

	t.Run("tampered ciphertext fails GCM authentication", func(t *testing.T) {
		tampered := append([]byte(nil), validEnvelope...)
		tampered[len(tampered)-1] ^= 0xff

		if _, err := decryptMLKEM1024(tampered, dk); err == nil {
			t.Fatal("expected error for tampered ciphertext, got nil")
		}
	})
}

func TestWrapAnddecryptSeedPassword(t *testing.T) {
	_, seed := generateTestKey(t)
	pw := []byte("strong-test-passphrase")

	mem := store.NewMemStore()
	seedPath := filepath.Join("/mem", "secrets.mlkem1024.seed.enc")

	wrapped, err := encryptSeed("password", seed, "", pw, rand.Reader)
	if err != nil {
		t.Fatalf("\nencryptSeed(password): %v\n", err)
	}
	mem.SetFile(seedPath, wrapped, 0o600)

	staged, err := mem.ReadFile(seedPath)
	if err != nil {
		t.Fatalf("\nmem.ReadFile(%q): %v\n", seedPath, err)
	}

	unwrapped, err := decryptSeed("password", staged, pw)
	if err != nil {
		t.Fatalf("\ndecryptSeed(password): %v\n", err)
	}
	if !bytes.Equal(unwrapped, seed) {
		t.Fatalf("\nunwrapped seed Got: %x, Want: %x", unwrapped, seed)
	}
}

func TestWrapAnddecryptSeedErrors(t *testing.T) {
	_, seed := generateTestKey(t)
	pw := []byte("strong-test-passphrase")

	t.Run("invalid seed size on wrap", func(t *testing.T) {
		_, err := encryptSeed("password", seed[:16], "", pw, rand.Reader)
		if !errors.Is(err, errInvalidSeedSize) {
			t.Fatalf("\nerr Got: %v, Want: %v", err, errInvalidSeedSize)
		}
	})

	t.Run("unsupported auth mode on wrap", func(t *testing.T) {
		_, err := encryptSeed("yubikey-raw", seed, "", pw, rand.Reader)
		if !errors.Is(err, errUnsupportedSeedAuth) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errUnsupportedSeedAuth)
		}
	})

	t.Run("unsupported auth mode on unwrap", func(t *testing.T) {
		_, err := decryptSeed("yubikey-raw", []byte("blob"), pw)
		if !errors.Is(err, errUnsupportedSeedAuth) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errUnsupportedSeedAuth)
		}
	})

	t.Run("gpg mode fails cleanly when gpg binary missing", func(t *testing.T) {
		t.Setenv("PATH", "/nonexistent-hab-test-path")

		if _, err := encryptSeed("gpg", seed, "ops@example.com", nil, rand.Reader); err == nil {
			t.Fatal("expected encryptSeed(gpg) error without gpg in PATH, got nil")
		}
		if _, err := decryptSeed("gpg", []byte("-----BEGIN PGP MESSAGE-----"), nil); err == nil {
			t.Fatal("expected decryptSeed(gpg) error without gpg in PATH, got nil")
		}
	})

	t.Run("password unwrap fails on wrong password", func(t *testing.T) {
		wrapped, err := encryptSeed("password", seed, "", pw, rand.Reader)
		if err != nil {
			t.Fatalf("\nsetup encryptSeed: %v\n", err)
		}
		if _, err := decryptSeed("password", wrapped, []byte("wrong-password")); err == nil {
			t.Fatal("expected decryptSeed error on wrong password, got nil")
		}
	})
}
