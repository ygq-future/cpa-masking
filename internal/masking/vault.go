package masking

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// placeholderLooseRe matches {{TYPE_xxxxxxxx}} even if the model added spaces
// inside the braces or changed casing (e.g. {{ api_key_K3V9X2MQ }}).
var placeholderLooseRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9][A-Za-z0-9_]*?)_([A-Za-z0-9]{8})\s*\}\}`)

// Vault stores bidirectional mappings between sensitive originals and their
// deterministic {{TYPE_xxxxxxxx}} placeholders in memory only.
type Vault struct {
	mu         sync.RWMutex
	key        []byte
	maxEntries int

	toOriginal    map[string]string
	toPlaceholder map[string]string
	order         []string
}

// NewVault creates a new in-memory placeholder vault.
func NewVault(secretKey string, maxEntries int) *Vault {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	var key []byte
	if secretKey != "" {
		key = []byte(secretKey)
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			key = []byte("cpa-masking-ephemeral-fallback-key")
		}
	}
	return &Vault{
		key:           key,
		maxEntries:    maxEntries,
		toOriginal:    make(map[string]string),
		toPlaceholder: make(map[string]string),
	}
}

// VaultMapping describes a reversible placeholder-to-original pair.
type VaultMapping struct {
	Placeholder string
	Label       string
	Original    string
}

// Mask returns a deterministic placeholder for (label, original) and stores the
// mapping in memory so it can be restored later.
func (v *Vault) Mask(label, original string) string {
	label = sanitizeLabel(label)
	lookupKey := label + "\x00" + original

	v.mu.RLock()
	if ph, ok := v.toPlaceholder[lookupKey]; ok {
		v.mu.RUnlock()
		return ph
	}
	v.mu.RUnlock()

	ph := v.makePlaceholder(label, original)

	v.mu.Lock()
	defer v.mu.Unlock()

	if existing, ok := v.toPlaceholder[lookupKey]; ok {
		return existing
	}

	v.evictIfNeededLocked()

	v.toOriginal[ph] = original
	v.toPlaceholder[lookupKey] = ph
	v.order = append(v.order, ph)
	return ph
}

// Seed restores a persisted placeholder-to-original mapping into the vault.
func (v *Vault) Seed(placeholder, label, original string) {
	if placeholder == "" || original == "" || !isAlreadyPlaceholder(placeholder) {
		return
	}
	canonical := canonicalizePlaceholder(placeholder)
	if canonical == "" {
		return
	}
	lbl := sanitizeLabel(label)
	if lbl == "" || lbl == "SECRET" {
		if extracted := extractLabel(canonical); extracted != "" {
			lbl = extracted
		}
	}
	lookupKey := lbl + "\x00" + original

	v.mu.Lock()
	defer v.mu.Unlock()

	if _, exists := v.toOriginal[canonical]; exists {
		return
	}

	v.evictIfNeededLocked()

	v.toOriginal[canonical] = original
	v.toPlaceholder[lookupKey] = canonical
	v.order = append(v.order, canonical)
}

func (v *Vault) evictIfNeededLocked() {
	if len(v.order) < v.maxEntries {
		return
	}
	evictCount := max(v.maxEntries/10, 1)
	for i := 0; i < evictCount && len(v.order) > 0; i++ {
		oldPH := v.order[0]
		v.order = v.order[1:]
		if oldOrig, ok := v.toOriginal[oldPH]; ok {
			delete(v.toOriginal, oldPH)
			if oldLabel := extractLabel(oldPH); oldLabel != "" {
				delete(v.toPlaceholder, oldLabel+"\x00"+oldOrig)
			}
		}
	}
}

// Lookup returns the original value for a canonical placeholder.
func (v *Vault) Lookup(placeholder string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	orig, ok := v.toOriginal[placeholder]
	return orig, ok
}

// Len returns the number of stored mappings.
func (v *Vault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.toOriginal)
}

// Clear removes all stored placeholder mappings from memory.
func (v *Vault) Clear() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.toOriginal)
	clear(v.toPlaceholder)
	v.order = nil
}

// RestoreText replaces all known placeholders in plain text with their original values.
func (v *Vault) RestoreText(s string) (string, int) {
	if !strings.Contains(s, "{{") || v.Len() == 0 {
		return s, 0
	}
	replaced := 0
	out := placeholderLooseRe.ReplaceAllStringFunc(s, func(match string) string {
		canonical := canonicalizePlaceholder(match)
		if canonical == "" {
			return match
		}
		if orig, ok := v.Lookup(canonical); ok {
			replaced++
			return orig
		}
		return match
	})
	return out, replaced
}

// RestoreJSONRaw restores placeholders inside a raw JSON byte slice, escaping
// restored strings so quotes, newlines, and backslashes stay valid JSON.
func (v *Vault) RestoreJSONRaw(raw []byte) ([]byte, int) {
	if !bytes.Contains(raw, []byte("{{")) || v.Len() == 0 {
		return raw, 0
	}
	var root any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if !json.Valid(raw) || dec.Decode(&root) != nil {
		return raw, 0
	}
	count := 0
	var walk func(any, string) any
	walk = func(value any, path string) any {
		switch obj := value.(type) {
		case map[string]any:
			if (path == ".content" || path == ".content_block" || path == ".delta" || path == ".candidates.content.parts" || path == ".response.candidates.content.parts") && signedThinking(obj) {
				return obj
			}
			for k, child := range obj {
				next := path + "." + k
				// Application payloads never acquire protocol semantics. Bound the
				// path even for deeply nested data and keys containing dots.
				if path == "data" || len(next) > 80 || strings.Contains(k, ".") {
					next = "data"
				}
				if k == "arguments" && ((path == "" && (obj["type"] == "response.function_call_arguments.done" || obj["type"] == "function_call")) || ((path == ".output" || path == ".response.output" || path == ".item") && obj["type"] == "function_call")) {
					next = "encoded"
				}
				obj[k] = walk(child, next)
			}
		case []any:
			for i, child := range obj {
				obj[i] = walk(child, path)
			}
		case string:
			var out string
			var n int
			switch path {
			case "encoded", ".choices.message.tool_calls.function.arguments", ".choices.delta.tool_calls.function.arguments", ".choices.message.function_call.arguments", ".choices.delta.function_call.arguments", ".delta.partial_json":
				out, n = v.restoreJSONFragment(obj)
			default:
				out, n = v.RestoreText(obj)
			}
			count += n
			return out
		}
		return value
	}
	root = walk(root, "")
	if count == 0 {
		return raw, 0
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return raw, 0
	}
	return encoded, count
}

// Signed reasoning must round-trip byte-for-byte, including its placeholders.
func signedThinking(obj map[string]any) bool {
	switch obj["type"] {
	case "thinking", "thinking_delta", "signature_delta", "redacted_thinking":
		return true
	}
	return obj["thought"] == true
}

// Tool deltas contain JSON within a JSON string. Escape the replacement for
// the inner document; marshaling the outer event adds the second layer.
func (v *Vault) restoreJSONFragment(s string) (string, int) {
	count := 0
	out := placeholderLooseRe.ReplaceAllStringFunc(s, func(match string) string {
		if original, ok := v.Lookup(canonicalizePlaceholder(match)); ok {
			count++
			return escapeForJSONString(original)
		}
		return match
	})
	return out, count
}

func (v *Vault) makePlaceholder(label, original string) string {
	mac := hmac.New(sha256.New, v.key)
	mac.Write([]byte(label))
	mac.Write([]byte{0})
	mac.Write([]byte(original))
	sum := mac.Sum(nil)
	encoded := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum))
	return "{{" + label + "_" + encoded[:8] + "}}"
}

func canonicalizePlaceholder(match string) string {
	sub := placeholderLooseRe.FindStringSubmatch(match)
	if len(sub) != 3 {
		return ""
	}
	return "{{" + strings.ToUpper(sub[1]) + "_" + strings.ToLower(sub[2]) + "}}"
}

func extractLabel(canonical string) string {
	inner := strings.TrimSuffix(strings.TrimPrefix(canonical, "{{"), "}}")
	idx := strings.LastIndex(inner, "_")
	if idx <= 0 {
		return ""
	}
	return inner[:idx]
}

func escapeForJSONString(s string) string {
	b, err := json.Marshal(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}
