// Parse TOML with byte slices instead of strings to enable memory wiping.
//
// Library is tested against TOML 1.1.0, only handling strings as byte slices.
// This should only be used for secrets.toml until runtime/secret is not
// experimental.
//
// TODO: Replace with BurntSushi/toml standard dynamic TOML loading when
//     runtime/secret moved into mainline.

package internal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// PrintSecretMap writes flattened key-value entries from ByteTOML. When
// reveal is false, leaf values are masked as <redacted>; otherwise []byte
// slices are converted to strings and other values are formatted with %v.
func PrintSecretMap(w io.Writer, prefix string, m map[string]any, reveal bool) {
	for k, v := range m {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		printSecretValue(w, key, v, reveal)
	}
}

// printSecretValue formats a single key-value entry from a parsed ByteTOML
// structure and writes it to w. Nested maps and slices are formatted
// recursively with dotted or indexed keys. When reveal is false, leaf values
// are masked as <redacted>; otherwise []byte slices are converted to strings
// and other values are formatted with %v.
func printSecretValue(w io.Writer, key string, v any, reveal bool) {
	switch val := v.(type) {
	case map[string]any:
		PrintSecretMap(w, key, val, reveal)
	case []any:
		for i, item := range val {
			printSecretValue(w, fmt.Sprintf("%s[%d]", key, i), item, reveal)
		}
	case []byte:
		if !reveal {
			fmt.Fprintf(w, "%s: <redacted>\n", key)
			return
		}
		fmt.Fprintf(w, "%s: %s\n", key, string(val))
	default:
		if !reveal {
			fmt.Fprintf(w, "%s: <redacted>\n", key)
			return
		}
		fmt.Fprintf(w, "%s: %v\n", key, val)
	}
}

// ParseByteTOML parses a TOML v1.1.0 document containing string values into a
// nested map structure where all leaf values are []byte slices.
// Returned map values are []byte, map[string]any, or []any.
func ParseByteTOML(src []byte) (map[string]any, error) {
	if !utf8.Valid(src) {
		return nil, errors.New("toml: input is not valid UTF-8")
	}

	p := &tomlParser{src: src}
	root := newTOMLTable(false, false)
	curr := root

	for {
		if err := p.skipWhitespaceAndComments(); err != nil {
			clearInternalTOML(root)
			return nil, err
		}
		if p.eof() {
			break
		}

		switch p.peek() {
		case '[':
			var err error
			curr, err = p.parseTableHeader(root)
			if err != nil {
				clearInternalTOML(root)
				return nil, err
			}
		default:
			if err := p.parseKeyValue(curr, false); err != nil {
				clearInternalTOML(root)
				return nil, err
			}
		}

		p.skipHorizontalSpace()
		if !p.eof() {
			if p.peek() == '#' {
				if err := p.skipComment(); err != nil {
					clearInternalTOML(root)
					return nil, err
				}
			}
			if !p.eof() && !p.consumeNewline() {
				clearInternalTOML(root)
				return nil, p.errorf("expected newline or EOF after statement")
			}
		}
	}

	return unwrapTOMLTable(root), nil
}

// ClearByteTOML recursively zeroes all []byte leaf buffers and clears any
// nested map[string]any and []any containers in place.
func ClearByteTOML(v any) {
	switch val := v.(type) {
	case map[string]any:
		for k, item := range val {
			ClearByteTOML(item)
			delete(val, k)
		}
		clear(val)
	case []any:
		for i, item := range val {
			ClearByteTOML(item)
			val[i] = nil
		}
		clear(val)
	case []byte:
		clear(val)
	}
}

// tomlTable represents an internal TOML table node used during parsing to track
// immutability (frozen) and explicit [table] header declarations.
type tomlTable struct {
	entries map[string]any
	frozen  bool // true for inline tables/dotted-key tables inside inline tables.
	header  bool // true when explicitly opened via [table].
}

// tomlArray represents an internal TOML array node used during parsing to
// distinguish static [...] arrays from extensible [[array_tables]].
type tomlArray struct {
	items  []any
	frozen bool // true for static [...] arrays; false for [[array_tables]].
}

// newTOMLTable allocates an internal TOML table node with the given frozen
// (immutable) and explicit header flags.
func newTOMLTable(frozen, header bool) *tomlTable {
	return &tomlTable{
		entries: make(map[string]any),
		frozen:  frozen,
		header:  header,
	}
}

// unwrapTOMLValue recursively converts internal *tomlTable and *tomlArray nodes
// into standard map[string]any and []any values while clearing temporary
func unwrapTOMLValue(v any) any {
	switch val := v.(type) {
	case *tomlTable:
		return unwrapTOMLTable(val)
	case *tomlArray:
		out := make([]any, len(val.items))
		for i, item := range val.items {
			out[i] = unwrapTOMLValue(item)
			val.items[i] = nil
		}
		clear(val.items)
		return out
	default:
		return val
	}
}

// unwrapTOMLTable converts an internal *tomlTable into a plain map[string]any
// and clears the internal map entries.
func unwrapTOMLTable(t *tomlTable) map[string]any {
	out := make(map[string]any, len(t.entries))
	for k, v := range t.entries {
		out[k] = unwrapTOMLValue(v)
		delete(t.entries, k)
	}
	clear(t.entries)
	return out
}

// clearInternalTOML recursively zeroes all []byte buffers and clears internal
// *tomlTable and *tomlArray nodes when an error aborts parsing.
func clearInternalTOML(v any) {
	switch val := v.(type) {
	case *tomlTable:
		for k, item := range val.entries {
			clearInternalTOML(item)
			delete(val.entries, k)
		}
		clear(val.entries)
	case *tomlArray:
		for i, item := range val.items {
			clearInternalTOML(item)
			val.items[i] = nil
		}
		clear(val.items)
	case []byte:
		clear(val)
	}
}

// tomlParser holds the byte slice input and current byte offset cursor while
// scanning and parsing a TOML v1.1.0 document.
type tomlParser struct {
	src []byte
	pos int
}

// eof reports whether the parser cursor has reached or passed the end of input.
func (p *tomlParser) eof() bool { return p.pos >= len(p.src) }

// peek returns the byte at the current parser position, or 0 if at EOF.
func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.pos]
}

// peekAt returns the byte at offset bytes ahead of the current parser position,
// or 0 if out of bounds.
func (p *tomlParser) peekAt(offset int) byte {
	if p.pos+offset >= len(p.src) {
		return 0
	}
	return p.src[p.pos+offset]
}

// errorf formats a parse error prefixed with the 1-based line number of the
// current parser position.
func (p *tomlParser) errorf(format string, args ...any) error {
	line := 1 + bytes.Count(p.src[:p.pos], []byte{'\n'})
	return fmt.Errorf("toml line %d: "+format, append([]any{line}, args...)...)
}

// skipHorizontalSpace advances the cursor past any ASCII space (' ') or tab ('\t') bytes.
func (p *tomlParser) skipHorizontalSpace() {
	for !p.eof() && (p.peek() == ' ' || p.peek() == '\t') {
		p.pos++
	}
}

// isDisallowedControl reports whether b is a disallowed ASCII control character
// under TOML v1.1.0 rules, optionally permitting CR and LF newlines.
func isDisallowedControl(b byte, allowNewline bool) bool {
	if b == '\t' {
		return false
	}
	if allowNewline && (b == '\n' || b == '\r') {
		return false
	}
	return b <= 0x1F || b == 0x7F
}

// skipComment advances the cursor from '#' to the end of the current line,
// validating that no disallowed control characters appear inside the comment.
func (p *tomlParser) skipComment() error {
	if p.peek() == '#' {
		p.pos++
		for !p.eof() && p.peek() != '\n' {
			if p.peek() == '\r' && p.peekAt(1) == '\n' {
				break
			}
			if isDisallowedControl(p.peek(), false) {
				return p.errorf("invalid control character 0x%02x in comment", p.peek())
			}
			p.pos++
		}
	}
	return nil
}

// consumeNewline consumes a single LF ('\n') or CRLF ('\r\n') sequence if present
// at the current position and reports whether a newline was consumed.
func (p *tomlParser) consumeNewline() bool {
	if p.peek() == '\r' && p.peekAt(1) == '\n' {
		p.pos += 2
		return true
	}
	if p.peek() == '\n' {
		p.pos++
		return true
	}
	return false
}

// skipWhitespaceAndComments advances the cursor past any combination of horizontal
// whitespace, comments, and line breaks.
func (p *tomlParser) skipWhitespaceAndComments() error {
	for !p.eof() {
		p.skipHorizontalSpace()
		if p.peek() == '#' {
			if err := p.skipComment(); err != nil {
				return err
			}
		}
		if !p.consumeNewline() {
			break
		}
	}
	return nil
}

// parseTableHeader parses a standard ([table]) or array-of-tables ([[table]])
// header and returns the target *tomlTable for subsequent key-value pairs.
func (p *tomlParser) parseTableHeader(root *tomlTable) (*tomlTable, error) {
	p.pos++ // consume '['.
	isArrayTable := false
	if p.peek() == '[' {
		isArrayTable = true
		p.pos++
	}

	p.skipHorizontalSpace()
	keys, err := p.parseDottedKey()
	if err != nil {
		return nil, err
	}
	p.skipHorizontalSpace()

	if isArrayTable {
		if p.peek() != ']' || p.peekAt(1) != ']' {
			return nil, p.errorf("expected closing ']]'")
		}
		p.pos += 2
		return p.resolveArrayTable(root, keys)
	}

	if p.peek() != ']' {
		return nil, p.errorf("expected closing ']'")
	}
	p.pos++
	return p.resolveTableHeader(root, keys)
}

// resolveTableHeader walks or creates the table path for a [table] header,
// enforcing TOML v1.1.0 redefinition and inline-table immutability rules.
func (p *tomlParser) resolveTableHeader(root *tomlTable, keys []string) (*tomlTable, error) {
	curr := root
	for i, k := range keys {
		isLast := i == len(keys)-1
		next, exists := curr.entries[k]
		if !exists {
			t := newTOMLTable(false, isLast)
			curr.entries[k] = t
			curr = t
			continue
		}
		switch typed := next.(type) {
		case *tomlTable:
			if typed.frozen {
				return nil, p.errorf("cannot extend frozen/inline table %q", k)
			}
			if isLast {
				if typed.header {
					return nil, p.errorf("table %q already defined", k)
				}
				typed.header = true
			}
			curr = typed
		case *tomlArray:
			if isLast {
				return nil, p.errorf("key %q already defined as array of tables", k)
			}
			if len(typed.items) == 0 {
				return nil, p.errorf("empty array table %q", k)
			}
			last, ok := typed.items[len(typed.items)-1].(*tomlTable)
			if !ok {
				return nil, p.errorf("key %q is not a table", k)
			}
			curr = last
		default:
			return nil, p.errorf("key %q already defined as value", k)
		}
	}
	return curr, nil
}

// resolveArrayTable walks or creates the parent path for a [[table]] header,
// appends a new table element to the target array, and returns it.
func (p *tomlParser) resolveArrayTable(root *tomlTable, keys []string) (*tomlTable, error) {
	parent := root
	for _, k := range keys[:len(keys)-1] {
		next, exists := parent.entries[k]
		if !exists {
			t := newTOMLTable(false, false)
			parent.entries[k] = t
			parent = t
			continue
		}
		switch typed := next.(type) {
		case *tomlTable:
			if typed.frozen {
				return nil, p.errorf("cannot extend frozen/inline table %q", k)
			}
			parent = typed
		case *tomlArray:
			if len(typed.items) == 0 {
				return nil, p.errorf("empty array table %q", k)
			}
			last, ok := typed.items[len(typed.items)-1].(*tomlTable)
			if !ok {
				return nil, p.errorf("key %q is not a table", k)
			}
			parent = last
		default:
			return nil, p.errorf("key %q already defined as value", k)
		}
	}

	lastKey := keys[len(keys)-1]
	newElem := newTOMLTable(false, false)

	existing, exists := parent.entries[lastKey]
	if !exists {
		parent.entries[lastKey] = &tomlArray{items: []any{newElem}}
		return newElem, nil
	}
	arr, ok := existing.(*tomlArray)
	if !ok {
		return nil, p.errorf("key %q is not an array of tables", lastKey)
	}
	if arr.frozen {
		return nil, p.errorf("cannot append to static array %q", lastKey)
	}
	arr.items = append(arr.items, newElem)
	return newElem, nil
}

// resolveDottedKeyTarget traverses or creates intermediate tables for a dotted key
// (e.g., a.b.c), marking newly created tables as frozen when inside an inline table.
func (p *tomlParser) resolveDottedKeyTarget(curr *tomlTable, keys []string, freezeDotted bool) (*tomlTable, error) {
	target := curr
	for _, k := range keys {
		next, exists := target.entries[k]
		if !exists {
			t := newTOMLTable(freezeDotted, false)
			target.entries[k] = t
			target = t
			continue
		}
		typed, ok := next.(*tomlTable)
		if !ok {
			return nil, p.errorf("key %q already defined as non-table", k)
		}
		if typed.frozen && !freezeDotted {
			return nil, p.errorf("cannot modify inline/frozen table %q", k)
		}
		target = typed
	}
	return target, nil
}

// parseKeyValue parses a key = value assignment and stores the resulting value in curr.
func (p *tomlParser) parseKeyValue(curr *tomlTable, inInline bool) error {
	keys, err := p.parseDottedKey()
	if err != nil {
		return err
	}
	p.skipHorizontalSpace()
	if p.peek() != '=' {
		return p.errorf("expected '=' after key")
	}
	p.pos++ // consume '='.
	p.skipHorizontalSpace()

	val, err := p.parseValue()
	if err != nil {
		return err
	}

	target, err := p.resolveDottedKeyTarget(curr, keys[:len(keys)-1], inInline)
	if err != nil {
		clearInternalTOML(val)
		return err
	}
	leafKey := keys[len(keys)-1]
	if _, exists := target.entries[leafKey]; exists {
		clearInternalTOML(val)
		return p.errorf("duplicate key %q", leafKey)
	}
	target.entries[leafKey] = val
	return nil
}

// parseDottedKey parses one or more dot-separated simple keys (bare or single-line quoted).
func (p *tomlParser) parseDottedKey() ([]string, error) {
	var keys []string
	for {
		p.skipHorizontalSpace()
		k, err := p.parseSimpleKey()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
		p.skipHorizontalSpace()
		if p.peek() != '.' {
			break
		}
		p.pos++ // consume '.'.
	}
	return keys, nil
}

// parseSimpleKey parses a single bare, double-quoted, or single-quoted key segment.
func (p *tomlParser) parseSimpleKey() (string, error) {
	switch p.peek() {
	case '"':
		if p.peekAt(1) == '"' && p.peekAt(2) == '"' {
			return "", p.errorf("multiline strings cannot be used as keys")
		}
		b, err := p.parseBasicString(false)
		if err != nil {
			return "", err
		}
		s := string(b)
		clear(b)
		return s, nil
	case '\'':
		if p.peekAt(1) == '\'' && p.peekAt(2) == '\'' {
			return "", p.errorf("multiline strings cannot be used as keys")
		}
		b, err := p.parseLiteralString(false)
		if err != nil {
			return "", err
		}
		s := string(b)
		clear(b)
		return s, nil
	default:
		start := p.pos
		for !p.eof() && isBareKeyChar(p.peek()) {
			p.pos++
		}
		if p.pos == start {
			return "", p.errorf("expected key")
		}
		return string(p.src[start:p.pos]), nil
	}
}

// isBareKeyChar reports whether c is a valid TOML bare key byte (A-Z, a-z, 0-9, '_', or '-').
func isBareKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-'
}

// parseValue parses a TOML value restricted to basic strings, literal strings,
// arrays, inline tables, or booleans.
func (p *tomlParser) parseValue() (any, error) {
	switch p.peek() {
	case '"':
		if p.peekAt(1) == '"' && p.peekAt(2) == '"' {
			return p.parseBasicString(true)
		}
		return p.parseBasicString(false)
	case '\'':
		if p.peekAt(1) == '\'' && p.peekAt(2) == '\'' {
			return p.parseLiteralString(true)
		}
		return p.parseLiteralString(false)
	case 't', 'f':
		return p.parseBool()
	case '[':
		return p.parseArray()
	case '{':
		return p.parseInlineTable()
	default:
		return nil, p.errorf("unsupported value (only strings, booleans, arrays, and tables are allowed)")
	}
}

// parseBool parses a TOML boolean literal ("true" or "false") and ensures it
// is not followed by additional bare-key characters.
func (p *tomlParser) parseBool() (bool, error) {
	if p.pos+4 <= len(p.src) && string(p.src[p.pos:p.pos+4]) == "true" {
		if !isBareKeyChar(p.peekAt(4)) {
			p.pos += 4
			return true, nil
		}
	}
	if p.pos+5 <= len(p.src) && string(p.src[p.pos:p.pos+5]) == "false" {
		if !isBareKeyChar(p.peekAt(5)) {
			p.pos += 5
			return false, nil
		}
	}
	return false, p.errorf("invalid boolean literal")
}

// parseArray parses a TOML array ([ ... ]) supporting multi-line formatting,
// comments, and trailing commas.
func (p *tomlParser) parseArray() (*tomlArray, error) {
	p.pos++ // consume '['.
	arr := &tomlArray{items: make([]any, 0), frozen: true}
	for {
		if err := p.skipWhitespaceAndComments(); err != nil {
			clearInternalTOML(arr)
			return nil, err
		}
		if p.eof() {
			clearInternalTOML(arr)
			return nil, p.errorf("unterminated array")
		}
		if p.peek() == ']' {
			p.pos++
			return arr, nil
		}
		val, err := p.parseValue()
		if err != nil {
			clearInternalTOML(arr)
			return nil, err
		}
		arr.items = append(arr.items, val)

		if err := p.skipWhitespaceAndComments(); err != nil {
			clearInternalTOML(arr)
			return nil, err
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == ']' {
			p.pos++
			return arr, nil
		}
		clearInternalTOML(arr)
		return nil, p.errorf("expected ',' or ']' in array")
	}
}

// parseInlineTable parses a TOML v1.1.0 inline table ({ ... }) supporting
// newlines, comments, and trailing commas, and marks the resulting table frozen.
func (p *tomlParser) parseInlineTable() (*tomlTable, error) {
	p.pos++ // consume '{'.
	tbl := newTOMLTable(true, false)
	for {
		if err := p.skipWhitespaceAndComments(); err != nil {
			clearInternalTOML(tbl)
			return nil, err
		}
		if p.eof() {
			clearInternalTOML(tbl)
			return nil, p.errorf("unterminated inline table")
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		if err := p.parseKeyValue(tbl, true); err != nil {
			clearInternalTOML(tbl)
			return nil, err
		}
		if err := p.skipWhitespaceAndComments(); err != nil {
			clearInternalTOML(tbl)
			return nil, err
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		clearInternalTOML(tbl)
		return nil, p.errorf("expected ',' or '}' in inline table")
	}
}

// parseLiteralString parses a single-line ('...') or multi-line ("'..."')
// literal string directly into a newly allocated []byte buffer.
func (p *tomlParser) parseLiteralString(multiline bool) ([]byte, error) {
	if multiline {
		p.pos += 3
		p.consumeNewline()
	} else {
		p.pos++
	}

	var out []byte
	for !p.eof() {
		if multiline {
			if p.peek() == '\'' && p.peekAt(1) == '\'' && p.peekAt(2) == '\'' {
				p.pos += 3
				extra := 0
				for p.peek() == '\'' && extra < 2 {
					if p.peekAt(1) == '\'' && p.peekAt(2) == '\'' {
						break
					}
					out = append(out, '\'')
					p.pos++
					extra++
				}
				if p.peek() == '\'' {
					clear(out)
					return nil, p.errorf("too many consecutive single quotes in multiline literal string")
				}
				return out, nil
			}
			if isDisallowedControl(p.peek(), true) {
				clear(out)
				return nil, p.errorf("invalid control character 0x%02x in multiline literal string", p.peek())
			}
		} else {
			if p.peek() == '\'' {
				p.pos++
				return out, nil
			}
			if isDisallowedControl(p.peek(), false) {
				clear(out)
				return nil, p.errorf("invalid control character or newline in single-line literal string")
			}
		}
		out = append(out, p.src[p.pos])
		p.pos++
	}
	clear(out)
	return nil, p.errorf("unterminated literal string")
}

// parseBasicString parses a single-line ("...") or multi-line ("""...""")
// basic string with TOML v1.1.0 escape decoding into a []byte buffer.
func (p *tomlParser) parseBasicString(multiline bool) ([]byte, error) {
	if multiline {
		p.pos += 3
		p.consumeNewline()
	} else {
		p.pos++
	}

	var out []byte
	for !p.eof() {
		if multiline {
			if p.peek() == '"' && p.peekAt(1) == '"' && p.peekAt(2) == '"' {
				p.pos += 3
				extra := 0
				for p.peek() == '"' && extra < 2 {
					if p.peekAt(1) == '"' && p.peekAt(2) == '"' {
						break
					}
					out = append(out, '"')
					p.pos++
					extra++
				}
				if p.peek() == '"' {
					clear(out)
					return nil, p.errorf("too many consecutive quotes in multiline basic string")
				}
				return out, nil
			}
		} else {
			if p.peek() == '"' {
				p.pos++
				return out, nil
			}
		}

		c := p.src[p.pos]
		if c != '\\' {
			if isDisallowedControl(c, multiline) {
				clear(out)
				return nil, p.errorf("invalid control character 0x%02x in basic string", c)
			}
			out = append(out, c)
			p.pos++
			continue
		}

		p.pos++ // consume '\'.
		if p.eof() {
			clear(out)
			return nil, p.errorf("unterminated escape sequence")
		}

		// Line-ending backslash in multiline basic strings trims whitespace & newlines
		if multiline && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n') {
			p.skipHorizontalSpace()
			if !p.consumeNewline() {
				clear(out)
				return nil, p.errorf("invalid escape after backslash")
			}
			for !p.eof() && (p.peek() == ' ' || p.peek() == '\t' || p.peek() == '\r' || p.peek() == '\n') {
				p.pos++
			}
			continue
		}

		esc := p.src[p.pos]
		p.pos++
		switch esc {
		case 'b':
			out = append(out, '\b')
		case 'e': // TOML v1.1.0: escape character (U+001B).
			out = append(out, 0x1b)
		case 't':
			out = append(out, '\t')
		case 'n':
			out = append(out, '\n')
		case 'f':
			out = append(out, '\f')
		case 'r':
			out = append(out, '\r')
		case '"':
			out = append(out, '"')
		case '\\':
			out = append(out, '\\')
		case 'x': // TOML v1.1.0: 2-digit hex Unicode scalar value (U+0000..U+00FF).
			r, err := p.parseHexRune(2)
			if err != nil {
				clear(out)
				return nil, err
			}
			out = utf8.AppendRune(out, r)
		case 'u':
			r, err := p.parseHexRune(4)
			if err != nil {
				clear(out)
				return nil, err
			}
			out = utf8.AppendRune(out, r)
		case 'U':
			r, err := p.parseHexRune(8)
			if err != nil {
				clear(out)
				return nil, err
			}
			out = utf8.AppendRune(out, r)
		default:
			clear(out)
			return nil, p.errorf("invalid escape character '\\%c'", esc)
		}
	}
	clear(out)
	return nil, p.errorf("unterminated basic string")
}

// parseHexRune reads digits hexadecimal characters directly from the input slice
// and returns the corresponding validated Unicode scalar rune.
func (p *tomlParser) parseHexRune(digits int) (rune, error) {
	if p.pos+digits > len(p.src) {
		return 0, p.errorf("incomplete unicode escape")
	}
	var val uint32
	for i := 0; i < digits; i++ {
		b := p.src[p.pos+i]
		val <<= 4
		switch {
		case b >= '0' && b <= '9':
			val |= uint32(b - '0')
		case b >= 'a' && b <= 'f':
			val |= uint32(b-'a') + 10
		case b >= 'A' && b <= 'F':
			val |= uint32(b-'A') + 10
		default:
			return 0, p.errorf("invalid hex digit %q in unicode escape", b)
		}
	}
	p.pos += digits
	r := rune(val)
	if !utf8.ValidRune(r) {
		return 0, errors.New("invalid unicode scalar value")
	}
	return r, nil
}
