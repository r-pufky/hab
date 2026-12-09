package secrets

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"testing"
)

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) {
	return 0, r.err
}

// type shortThenFailReader struct {
// 	remaining int
// 	err       error
// }

// func (r *shortThenFailReader) Read(p []byte) (int, error) {
// 	if r.remaining <= 0 {
// 		return 0, r.err
// 	}
// 	n := min(len(p), r.remaining)
// 	for i := range n {
// 		p[i] = byte(i + 1)
// 	}
// 	r.remaining -= n
// 	if r.remaining == 0 {
// 		return n, r.err
// 	}
// 	return n, nil
// }

func generateTestKey(t *testing.T) (*mlkem.DecapsulationKey1024, []byte) {
	t.Helper()

	seed, err := generateSeed(rand.Reader)
	if err != nil {
		t.Fatalf("generateSeed: %v", err)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("mlkem.NewDecapsulationKey1024: %v", err)
	}
	return dk, seed
}

func TestGenerateSeed(t *testing.T) {
	t.Run("success returns expected seed size", func(t *testing.T) {
		seed, err := generateSeed(rand.Reader)
		if err != nil {
			t.Fatalf("generateSeed: %v", err)
		}
		if len(seed) != mlkem.SeedSize {
			t.Fatalf("len(seed)=%d, want %d", len(seed), mlkem.SeedSize)
		}
	})

	t.Run("reader error propagates", func(t *testing.T) {
		wantErr := errors.New("rng unavailable")
		_, err := generateSeed(errReader{err: wantErr})
		if !errors.Is(err, wantErr) {
			t.Fatalf("err=%v, want %v", err, wantErr)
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

	if len(keyA1) != envKeyLen {
		t.Fatalf("\nlen(keyA1)=%d, want %d", len(keyA1), envKeyLen)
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
		_, err := encryptMLKEM1024(plaintext, ek, errReader{err: wantErr})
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
		_, err := decryptMLKEM1024(validEnvelope[:envHeaderLen-1], dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("bad magic header", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		copy(bad[:len(envHeader)], "BADMAGIC")

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("unsupported version", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		bad[len(envHeader)] = envVersion + 1

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errUnsupportedEnvelopeVersion) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errUnsupportedEnvelopeVersion)
		}
	})

	t.Run("zero ciphertext length", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		binary.BigEndian.PutUint32(bad[len(envHeader)+1:len(envHeader)+5], 0)

		_, err := decryptMLKEM1024(bad, dk)
		if !errors.Is(err, errInvalidEnvelope) {
			t.Fatalf("\nerr Got: %v, Want: %v\n", err, errInvalidEnvelope)
		}
	})

	t.Run("ciphertext length exceeds remaining bytes", func(t *testing.T) {
		bad := append([]byte(nil), validEnvelope...)
		binary.BigEndian.PutUint32(bad[len(envHeader)+1:len(envHeader)+5], uint32(len(bad)*2))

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

func TestIsEncrypted(t *testing.T) {
	dk, _ := generateTestKey(t)
	ek := dk.EncapsulationKey()

	validEnvelope, err := encryptMLKEM1024([]byte("test-token: secret-value"), ek, rand.Reader)
	if err != nil {
		t.Fatalf("encryptMLKEM1024: %v", err)
	}

	// Build a slice of exact envHeaderLen with valid header and version byte.
	exactHeaderBuf := make([]byte, envHeaderLen)
	copy(exactHeaderBuf, envHeader)
	exactHeaderBuf[len(envHeader)] = envVersion

	// Build a slice of exact envHeaderLen with valid header and wrong version byte.
	wrongVersionBuf := make([]byte, envHeaderLen)
	copy(wrongVersionBuf, envHeader)
	wrongVersionBuf[len(envHeader)] = envVersion + 1

	// Build a slice of exact envHeaderLen with wrong header and valid version byte.
	wrongHeaderBuf := make([]byte, envHeaderLen)
	copy(wrongHeaderBuf, "hab/mlkem768-aes256gcm/01")
	wrongHeaderBuf[len(envHeader)] = envVersion

	// Build a slice one byte shorter than envHeaderLen with valid header and version.
	shortWithVersion := make([]byte, envHeaderLen-1)
	copy(shortWithVersion, envHeader)
	shortWithVersion[len(envHeader)] = envVersion

	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{
			name: "nil slice",
			data: nil,
			want: false,
		},
		{
			name: "empty slice",
			data: []byte{},
			want: false,
		},
		{
			name: "header and version only but shorter than envHeaderLen",
			data: append([]byte(envHeader), envVersion),
			want: false,
		},
		{
			name: "one byte below envHeaderLen with valid header and version",
			data: shortWithVersion,
			want: false,
		},
		{
			name: "exact envHeaderLen with wrong header",
			data: wrongHeaderBuf,
			want: false,
		},
		{
			name: "exact envHeaderLen with wrong version",
			data: wrongVersionBuf,
			want: false,
		},
		{
			name: "exact envHeaderLen with matching header and version",
			data: exactHeaderBuf,
			want: true,
		},
		{
			name: "real encrypted ML-KEM-1024 full envelope",
			data: validEnvelope,
			want: true,
		},
		{
			name: "plaintext input",
			data: []byte("plain-unencrypted-token-payload-with-extra-padding"),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isEncrypted(tc.data)
			if got != tc.want {
				t.Errorf("isEncrypted(%q)=%v, want %v", tc.data, got, tc.want)
			}
		})
	}
}
