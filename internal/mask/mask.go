// Package mask hides sensitive values (passwords, tokens, keys...) in
// environment variables, unit files and podman inspect documents.
package mask

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Placeholder replaces masked values.
const Placeholder = "********"

var (
	sensitiveKey = regexp.MustCompile(`(?i)(passw(or)?d|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|cookie|session|dsn|_key$|^key$|salt|signature)`)
	// assignment matches KEY=value where KEY starts a token. The value may be
	// double-quoted, single-quoted or a bare word.
	assignment = regexp.MustCompile(`(^|[\s="'])([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s"']*)`)
)

// IsSensitiveKey reports whether a variable name looks like a secret.
func IsSensitiveKey(k string) bool { return sensitiveKey.MatchString(k) }

// Text masks the values of sensitive KEY=value assignments in free text,
// including nested ones such as Environment=DB_PASSWORD=x or
// --env "TOKEN=x".
func Text(s string) string {
	return assignment.ReplaceAllStringFunc(s, func(m string) string {
		sub := assignment.FindStringSubmatch(m)
		prefix, key, value := sub[1], sub[2], sub[3]
		if IsSensitiveKey(key) {
			if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
				return prefix + key + "=" + string(value[0]) + Placeholder + string(value[0])
			}
			return prefix + key + "=" + Placeholder
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
			q := string(value[0])
			return prefix + key + "=" + q + Text(value[1:len(value)-1]) + q
		}
		return prefix + key + "=" + Text(value)
	})
}

// Map masks every value of a map with Text.
func Map(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = Text(v)
	}
	return out
}

// JSON walks a JSON document and masks every string value with Text, as well
// as string values stored under sensitive object keys.
func JSON(raw json.RawMessage) json.RawMessage {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return raw
	}
	out, err := json.Marshal(walk(v, ""))
	if err != nil {
		return raw
	}
	return out
}

func walk(v any, key string) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = walk(child, k)
		}
		return t
	case []any:
		for i, child := range t {
			t[i] = walk(child, key)
		}
		return t
	case string:
		if key != "" && IsSensitiveKey(key) && t != "" && !strings.EqualFold(key, "AuthFile") {
			return Placeholder
		}
		return Text(t)
	}
	return v
}
