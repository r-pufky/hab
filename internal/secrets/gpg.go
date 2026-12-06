// Handle GPG auth.
//
// Use OS native GPG client for providing GPG data instead of rolling multiple
// GPG libraries. Adds external GPG binary dependency on path.

package secrets

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// recipient returns a trimmed recipient identifier or defaults to
// self-encryption when empty.
func recipient(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "default-recipient-self"
	}
	return trimmed
}

// EncryptGPG returns ASCII-armored output encrypted text from GPG CLI.
func encryptGPG(text []byte, recipient string) ([]byte, error) {
	args := []string{"--batch", "--yes", "--armor", "--encrypt"}
	if strings.TrimSpace(recipient) != "" {
		args = append(args, "--recipient", strings.TrimSpace(recipient))
	} else {
		args = append(args, "--default-recipient-self")
	}

	cmd := exec.Command("gpg", args...)
	cmd.Stdin = bytes.NewReader(text)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("gpg encrypt failed: %w", err)
		}
		return nil, fmt.Errorf("gpg encrypt failed: %s: %w", msg, err)
	}
	return stdout.Bytes(), nil
}

// decryptGPG decrypts an ASCII-armored or binary GPG payload into plaintext bytes
// from GPG CLI.
func decryptGPG(gpg []byte) ([]byte, error) {
	cmd := exec.Command("gpg", "--batch", "--yes", "--decrypt")
	cmd.Stdin = bytes.NewReader(gpg)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return nil, fmt.Errorf("gpg decrypt failed: %w", err)
		}
		return nil, fmt.Errorf("gpg decrypt failed: %s: %w", msg, err)
	}
	return stdout.Bytes(), nil
}
