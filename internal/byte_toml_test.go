package internal

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func parseFromMemStore(t *testing.T, store *MemFileStore, path string, content string) (map[string]any, error) {
	t.Helper()
	if err := store.WriteAtomic(path, []byte(content), os.FileMode(0600)); err != nil {
		t.Fatalf("failed to seed MemFileStore at %s: %v", path, err)
	}
	raw, err := store.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read MemFileStore at %s: %v", path, err)
	}
	defer clear(raw)
	return ParseByteTOML(raw)
}

func TestPrintSecretMap_Masked(t *testing.T) {
	data := map[string]any{
		"api_key": []byte("plain-123"),
		"auth": map[string]any{
			"token":  []byte("secret-999"),
			"tokens": []any{[]byte("tok-a"), []byte("tok-b")},
		},
		"count": 42,
	}

	var buf bytes.Buffer
	PrintSecretMap(&buf, "", data, false)
	out := buf.String()

	for _, want := range []string{
		"api_key: <redacted>",
		"auth.token: <redacted>",
		"auth.tokens[0]: <redacted>",
		"auth.tokens[1]: <redacted>",
		"count: <redacted>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected masked line %q, got:\n%s", want, out)
		}
	}

	for _, leaked := range []string{"plain-123", "secret-999", "tok-a", "tok-b", "42", "[112 108 97"} {
		if strings.Contains(out, leaked) {
			t.Errorf("expected %q to be hidden when reveal=false, got:\n%s", leaked, out)
		}
	}
}

func TestPrintSecretMap_Revealed(t *testing.T) {
	data := map[string]any{
		"api_key": []byte("plain-123"),
		"auth": map[string]any{
			"token":  []byte("secret-999"),
			"tokens": []any{[]byte("tok-a"), []byte("tok-b")},
		},
		"count": 42,
	}

	var buf bytes.Buffer
	PrintSecretMap(&buf, "", data, true)
	out := buf.String()

	for _, want := range []string{
		"api_key: plain-123",
		"auth.token: secret-999",
		"auth.tokens[0]: tok-a",
		"auth.tokens[1]: tok-b",
		"count: 42",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected revealed line %q, got:\n%s", want, out)
		}
	}

	if strings.Contains(out, "<redacted>") {
		t.Errorf("expected no <redacted> when reveal=true, got:\n%s", out)
	}
	if strings.Contains(out, "[112 108 97") {
		t.Errorf("expected byte slice to render as string, got raw bytes in:\n%s", out)
	}
}

// For full TOML tests see: https://github.com/toml-lang/toml-test
func TestParseByteTOML_AllValidSpecs(t *testing.T) {
	store := NewMemFileStore()

	tomlDoc := "# Leading comment with CRLF\r\n" +
		"bare_KEY-09 = \"escapes: \\b\\e\\t\\n\\f\\r\\\"\\\\ hex: \\x00\\x41\\xe9 unicode: \\u0041 \\U0001F512\"\r\n" +
		"\"quoted.key\\\"1\" = 'literal \\n \\t untouched'\n" +
		"'single.quoted' = \"\"\n" +
		"bool_true = true\n" +
		"bool_false = false\n" +
		"\n" +
		"multiline_basic = \"\"\"\r\n" +
		"line 1\n" +
		"line 2 \\\n" +
		"   \t\r\n" +
		"   trimmed continuation\n" +
		"extra quotes at end: \"\"\"\"\" # 2 quotes inside + 3 closing\n" +
		"\n" +
		"multiline_literal = '''\n" +
		"raw \\n \\t\n" +
		"extra single quotes at end: '''''\n" +
		"\n" +
		"a.b.c = \"dotted_leaf\"\n" +
		"empty_array = []\n" +
		"empty_inline = {}\n" +
		"inline = { k1 = \"v1\", k2 = 'v2', flag = true, sub = { inner = \"v3\" } } # single-line inline\n" +
		"\n" +
		"multiline_inline = {\n" +
		"  # TOML 1.1: comments, newlines, dotted keys, and trailing commas in inline tables\n" +
		"  first = \"one\",\n" +
		"  second = \"two\",\n" +
		"  enabled = false,\n" +
		"  nested.leaf = \"three\",\n" +
		"}\n" +
		"\n" +
		"mixed_array = [\n" +
		"  # comment inside array\n" +
		"  \"basic\",\n" +
		"  'literal',\n" +
		"  \"\"\"\n" +
		"multi_basic\"\"\",\n" +
		"  '''multi_literal''',\n" +
		"  [\"nested_elem\"],\n" +
		"  { inline_in_arr = \"ok\", active = true, }, # trailing comma\n" +
		"  false,\n" +
		"]\n" +
		"\n" +
		"[table]\n" +
		"key = \"val\"\n" +
		"\n" +
		"[table.subtable]\n" +
		"subkey = \"subval\"\n" +
		"\n" +
		"[[items]]\n" +
		"name = \"first\"\n" +
		"\n" +
		"[items.meta]\n" +
		"env = \"prod\"\n" +
		"\n" +
		"[[items.tags]]\n" +
		"tag = \"v1\"\n" +
		"\n" +
		"[[items]]\n" +
		"name = \"second\" # EOF without trailing newline"

	got, err := parseFromMemStore(t, store, "/virtual/secrets.toml", tomlDoc)
	if err != nil {
		t.Fatalf("ParseByteTOML returned unexpected error: %v", err)
	}
	defer ClearByteTOML(got)

	assertBytes := func(actual any, want string) {
		t.Helper()
		b, ok := actual.([]byte)
		if !ok {
			t.Fatalf("expected []byte, got %T (%#v)", actual, actual)
		}
		if string(b) != want {
			t.Errorf("got %q, want %q", string(b), want)
		}
	}

	assertBool := func(actual any, want bool) {
		t.Helper()
		b, ok := actual.(bool)
		if !ok {
			t.Fatalf("expected bool, got %T (%#v)", actual, actual)
		}
		if b != want {
			t.Errorf("got %v, want %v", b, want)
		}
	}

	assertBytes(got["bare_KEY-09"], "escapes: \b\x1b\t\n\f\r\"\\ hex: \x00Aé unicode: A 🔒")
	assertBytes(got[`quoted.key"1`], `literal \n \t untouched`)
	assertBytes(got["single.quoted"], "")
	assertBool(got["bool_true"], true)
	assertBool(got["bool_false"], false)
	assertBytes(got["multiline_basic"], "line 1\nline 2 trimmed continuation\nextra quotes at end: \"\"")
	assertBytes(got["multiline_literal"], "raw \\n \\t\nextra single quotes at end: ''")

	// Dotted keys.
	abc := got["a"].(map[string]any)["b"].(map[string]any)
	assertBytes(abc["c"], "dotted_leaf")

	// Empty containers.
	if len(got["empty_array"].([]any)) != 0 {
		t.Errorf("expected empty_array to have len 0")
	}
	if len(got["empty_inline"].(map[string]any)) != 0 {
		t.Errorf("expected empty_inline to have len 0")
	}

	// Single-line inline table.
	inline := got["inline"].(map[string]any)
	assertBytes(inline["k1"], "v1")
	assertBytes(inline["k2"], "v2")
	assertBool(inline["flag"], true)
	assertBytes(inline["sub"].(map[string]any)["inner"], "v3")

	// TOML v1.1.0 multiline inline table.
	mlInline := got["multiline_inline"].(map[string]any)
	assertBytes(mlInline["first"], "one")
	assertBytes(mlInline["second"], "two")
	assertBool(mlInline["enabled"], false)
	assertBytes(mlInline["nested"].(map[string]any)["leaf"], "three")

	// Mixed array.
	arr := got["mixed_array"].([]any)
	if len(arr) != 7 {
		t.Fatalf("expected 7 elements in mixed_array, got %d", len(arr))
	}
	assertBytes(arr[0], "basic")
	assertBytes(arr[1], "literal")
	assertBytes(arr[2], "multi_basic")
	assertBytes(arr[3], "multi_literal")
	assertBytes(arr[4].([]any)[0], "nested_elem")
	assertBytes(arr[5].(map[string]any)["inline_in_arr"], "ok")
	assertBool(arr[5].(map[string]any)["active"], true)
	assertBool(arr[6], false)

	// Standard tables.
	tbl := got["table"].(map[string]any)
	assertBytes(tbl["key"], "val")
	assertBytes(tbl["subtable"].(map[string]any)["subkey"], "subval")

	// Array of tables & nested subtables/arrays.
	items := got["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(items))
	}
	item0 := items[0].(map[string]any)
	assertBytes(item0["name"], "first")
	assertBytes(item0["meta"].(map[string]any)["env"], "prod")
	assertBytes(item0["tags"].([]any)[0].(map[string]any)["tag"], "v1")
	assertBytes(items[1].(map[string]any)["name"], "second")
}

func TestParseByteTOML_EmptyAndWhitespaceOnly(t *testing.T) {
	store := NewMemFileStore()

	for i, doc := range []string{
		"",
		"   \t  ",
		"# just a comment",
		"# comment 1\r\n  # comment 2\n\n",
	} {
		got, err := parseFromMemStore(t, store, "/virtual/empty_"+string(rune('0'+i))+".toml", doc)
		if err != nil {
			t.Fatalf("case %d: unexpected error: %v", i, err)
		}
		if len(got) != 0 {
			t.Errorf("case %d: expected empty map, got %#v", i, got)
		}
	}
}

func TestParseByteTOML_ErrorPaths(t *testing.T) {
	store := NewMemFileStore()

	errorCases := []struct {
		name  string
		input string
	}{
		// Encoding & control character validation.
		{"invalid_utf8_bytes", "a = \"\xff\xfe\""},
		{"control_char_in_basic_string", "a = \"bad\x07char\""},
		{"control_char_del_in_multiline_basic", "a = \"\"\"bad\x7fchar\"\"\""},
		{"control_char_in_literal_string", "a = 'bad\x01char'"},
		{"control_char_in_multiline_literal", "a = '''bad\x08char'''"},
		{"control_char_in_comment", "a = \"ok\" # bad\x02comment"},
		{"control_char_in_inline_table_comment", "a = {\n # bad\x03comment\n k = \"v\" }"},

		// Statement & key errors.
		{"missing_equals", `key "value"`},
		{"empty_bare_key", `= "value"`},
		{"empty_dotted_segment", `a..b = "value"`},
		{"unterminated_double_quoted_key", `"key = "value"`},
		{"unterminated_single_quoted_key", `'key = "value"`},
		{"multiline_basic_key_rejected", `"""key""" = "val"`},
		{"multiline_literal_key_rejected", `'''key''' = "val"`},
		{"trailing_tokens_on_line", `a = "1" b = "2"`},
		{"duplicate_key", "a = \"1\"\na = \"2\""},
		{"dotted_key_through_leaf_value", "a = \"1\"\na.b = \"2\""},

		// Table, array-of-table, & inline-table freeze rules.
		{"empty_table_header", `[]`},
		{"unclosed_table_header", `[table`},
		{"unclosed_array_table_header_single_bracket", `[[table]`},
		{"unclosed_array_table_header_no_bracket", `[[table`},
		{"duplicate_explicit_table_header", "[a]\nx = \"1\"\n[a]\ny = \"2\""},
		{"redefine_leaf_as_table", "a = \"1\"\n[a]\nb = \"2\""},
		{"redefine_leaf_as_subtable", "a = \"1\"\n[a.b]\nc = \"2\""},
		{"redefine_leaf_as_array_table", "a = \"1\"\n[[a]]\nb = \"2\""},
		{"redefine_table_as_array_table", "[a]\nb = \"1\"\n[[a]]\nb = \"2\""},
		{"redefine_array_table_as_table", "[[a]]\nx = \"1\"\n[a]\ny = \"2\""},
		{"append_array_table_to_static_array", "a = []\n[[a]]\nx = \"1\""},
		{"extend_inline_table_via_dotted_key", "a = { b = \"1\" }\na.c = \"2\""},
		{"extend_inline_table_via_header", "a = { b = \"1\" }\n[a]\nc = \"2\""},
		{"extend_inline_nested_via_header", "a = { b = { c = \"1\" } }\n[a.b]\nd = \"2\""},
		{"extend_inline_via_array_table", "a = { b = \"1\" }\n[[a.c]]\nd = \"2\""},

		// Unsupported non-string / non-bool TOML value types.
		{"integer_value", `port = 8080`},
		{"float_value", `ratio = 3.14`},
		{"datetime_value", `created = 2026-01-01T00:00:00Z`},

		// Invalid boolean literals.
		{"uppercase_true", `flag = True`},
		{"uppercase_false", `flag = False`},
		{"boolean_with_trailing_digits", `flag = true1`},
		{"boolean_with_underscore_suffix", `flag = false_val`},
		{"truncated_bool", `flag = tru`},

		// Basic & multiline basic string errors.
		{"unterminated_basic_string", `a = "hello`},
		{"newline_in_basic_string", "a = \"hello\nworld\""},
		{"cr_in_basic_string", "a = \"hello\rworld\""},
		{"unterminated_multiline_basic", `a = """hello`},
		{"six_quotes_in_multiline_basic", `a = """""""""`},
		{"trailing_backslash_at_eof", `a = "hello\`},
		{"invalid_escape_sequence", `a = "hello\q"`},
		{"invalid_multiline_line_ending_escape", "a = \"\"\"hello\\   world\"\"\""},
		{"incomplete_unicode_x2", `a = "\x4"`},
		{"invalid_hex_in_x2", `a = "\xZZ"`},
		{"incomplete_unicode_u4", `a = "\u004"`},
		{"incomplete_unicode_U8", `a = "\U0001F51"`},
		{"invalid_hex_digit", `a = "\u00G1"`},
		{"invalid_unicode_surrogate", `a = "\uD800"`},
		{"invalid_unicode_out_of_range", `a = "\U00110000"`},

		// Literal & multiline literal string errors.
		{"unterminated_literal_string", `a = 'hello`},
		{"newline_in_literal_string", "a = 'hello\nworld'"},
		{"cr_in_literal_string", "a = 'hello\rworld'"},
		{"unterminated_multiline_literal", `a = '''hello`},
		{"six_single_quotes_in_multiline_literal", `a = '''''''''`},

		// Array & inline table syntax errors.
		{"unterminated_array", `a = ["secret_1", "secret_2"`},
		{"missing_comma_in_array", `a = ["secret_1" "secret_2"]`},
		{"invalid_value_in_array", `a = ["secret_1", 999]`},
		{"unterminated_inline_table", `a = { k = "secret_1"`},
		{"missing_comma_in_inline_table", `a = { k1 = "secret_1" k2 = "secret_2" }`},
		{"invalid_value_in_inline_table", `a = { k1 = "secret_1", k2 = 999 }`},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseFromMemStore(t, store, "/virtual/err_"+tc.name+".toml", tc.input)
			if err == nil {
				ClearByteTOML(got)
				t.Fatalf("expected error for %s, but succeeded with: %#v", tc.name, got)
			}
		})
	}
}

func TestClearByteTOML_ZeroesAllBuffers(t *testing.T) {
	store := NewMemFileStore()

	doc := `
root_secret = "top_secret_value"
enabled = true
arr_secrets = ["arr_item_1", ["nested_arr_item"], false]
inline_secret = { inner = "inline_secret_value", active = true }

[section]
sec_secret = "section_secret_value"

[[entries]]
entry_secret = "entry_secret_value"
`

	parsed, err := parseFromMemStore(t, store, "/virtual/wipe.toml", doc)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	// Keep direct slice headers to inspect underlying backing arrays after ClearByteTOML.
	buffers := map[string][]byte{
		"root_secret":     parsed["root_secret"].([]byte),
		"arr_item_1":      parsed["arr_secrets"].([]any)[0].([]byte),
		"nested_arr_item": parsed["arr_secrets"].([]any)[1].([]any)[0].([]byte),
		"inline_secret":   parsed["inline_secret"].(map[string]any)["inner"].([]byte),
		"sec_secret":      parsed["section"].(map[string]any)["sec_secret"].([]byte),
		"entry_secret":    parsed["entries"].([]any)[0].(map[string]any)["entry_secret"].([]byte),
	}

	// Ensure ClearByteTOML safely handles nil / non-container values.
	ClearByteTOML(nil)
	ClearByteTOML("ignored")

	ClearByteTOML(parsed)

	if len(parsed) != 0 {
		t.Errorf("expected root map to be empty after ClearByteTOML, got len=%d", len(parsed))
	}

	for name, buf := range buffers {
		if len(buf) == 0 {
			t.Fatalf("%s unexpectedly had zero length before check", name)
		}
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("%s was not zeroed at index %d: got 0x%02x", name, i, b)
			}
		}
	}
}
