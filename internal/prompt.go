package internal

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/term"
)

const (
	promptDefaultLabel   = "Enter password: "   // Default prompt label.
	promptDefaultConfirm = "Confirm password: " // Default confirm label.
)

var (
	ErrPassMismatch  = errors.New("password mis-match")
	ErrInvalidPrompt = errors.New("invalid prompt")
)

// PromptFn defines prompt function signature as a type to inject for testing.
type PromptFn func(label string) ([]byte, error)

type PromptProvider struct {
	promptFn PromptFn
}

// defaultPrompt reads a password from stdin without echoing characters to the
// terminal. Prompt displayed on stderr.
func defaultPrompt(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	defer fmt.Fprintln(os.Stderr)

	return term.ReadPassword(int(os.Stdin.Fd()))
}

// NewPassword constructs a configured prompt.
func NewPromptProvider() (*PromptProvider, error) {
	p := &PromptProvider{
		promptFn: defaultPrompt,
	}
	return p, nil
}

// readPasswordWithLabel prompts for and returns a user-entered password. It
// does not enforce password policies. The caller retains ownership of password
// and should clear(password) when finished.
func (p *PromptProvider) readPasswordWithLabel(label string) ([]byte, error) {
	if p.promptFn == nil {
		return nil, ErrInvalidPrompt
	}

	pw, err := p.promptFn(label)
	if err != nil {
		clear(pw)
		return nil, fmt.Errorf("prompt: %w", err)
	}

	trimmed := bytes.TrimSpace(pw)
	out := bytes.Clone(trimmed) // Clone to new memory buffer and wipe.
	clear(pw)

	return out, nil
}

// ReadPassword returns a user-entered password, requiring confirmation when
// confirm is true. It does not enforce password policies. The caller retains
// ownership of password and should clear(password) when finished.
func (p *PromptProvider) ReadPassword(confirm bool) ([]byte, error) {
	pw, err := p.readPasswordWithLabel(promptDefaultLabel)
	if err != nil {
		return nil, err
	}

	if !confirm {
		return pw, nil
	}

	confirmPW, err := p.readPasswordWithLabel(promptDefaultConfirm)
	if err != nil {
		clear(pw)
		return nil, err
	}

	if !bytes.Equal(pw, confirmPW) {
		clear(pw)
		clear(confirmPW)
		return nil, ErrPassMismatch
	}

	clear(confirmPW)
	return pw, nil
}
