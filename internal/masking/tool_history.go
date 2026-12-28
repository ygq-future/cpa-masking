package masking

import (
	"encoding/json"
	"strings"
)

// Only descend into tool payloads. Keys can be sensitive too: never include
// user-supplied keys in the paths used for logging. Keep IDs and schemas intact.
type fieldOrigin uint8

const (
	messageField fieldOrigin = iota
	localTool                // new arguments and structured outputs stay local
)

type fieldCollector func(fieldOrigin, string, string, func(string))

func collectToolValue(path string, value any, set func(string), collect fieldCollector) {
	switch v := value.(type) {
	case string:
		collect(localTool, path, v, set)
	case []any:
		for i, child := range v {
			collectToolValue(path, child, func(out string) { v[i] = out }, collect)
		}
	case map[string]any:
		for k, child := range v {
			collectToolValue(path, child, func(out string) { v[k] = out }, collect)
		}
	}
}

// Defer serialization until the request is marshaled, after all setters ran.
type toolArguments struct{ value any }

func (a *toolArguments) MarshalJSON() ([]byte, error) {
	raw, err := json.Marshal(a.value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(raw))
}

func collectToolField(path string, obj map[string]any, key string, collect fieldCollector) {
	path += "." + key
	value := obj[key]
	if raw, ok := value.(string); ok {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) > 0 && strings.ContainsAny(trimmed[:1], `[{"`) && json.Valid([]byte(raw)) {
			inner := new(toolArguments)
			dec := json.NewDecoder(strings.NewReader(raw))
			dec.UseNumber()
			if dec.Decode(&inner.value) == nil {
				collectToolValue(path, inner.value, func(out string) { inner.value = out }, func(_ fieldOrigin, p, s string, set func(string)) {
					collect(localTool, p, s, func(out string) { set(out); obj[key] = inner })
				})
				return
			}
		}
		collect(localTool, path, raw, func(out string) { obj[key] = out })
		return
	}
	collectToolValue(path, value, func(out string) { obj[key] = out }, collect)
}

// Index a snapshot by short prefixes so large tool outputs don't require a
// full scan per vault entry. Do not retain the snapshot after this request.
func (v *Vault) toolIndex() map[string][]VaultMapping {
	v.mu.RLock()
	defer v.mu.RUnlock()
	index := make(map[string][]VaultMapping, len(v.order))
	for _, ph := range v.order {
		original := v.toOriginal[ph]
		if original == "" {
			continue
		}
		prefix := original[:min(4, len(original))]
		index[prefix] = append(index[prefix], VaultMapping{Original: original, Label: extractLabel(ph)})
	}
	return index
}

// An original restored for local tool execution need not match its original
// detector in a new context. Reuse its vault label even on the second hook.
func (v *Vault) knownToolSpans(fields []requestTextField) [][]Span {
	var result [][]Span
	var index map[string][]VaultMapping
	for i, field := range fields {
		if field.origin == messageField {
			continue
		}
		if index == nil {
			index = v.toolIndex()
			if len(index) == 0 {
				return nil
			}
			result = make([][]Span, len(fields))
		}
		text := field.value
		placeholders := placeholderLooseRe.FindAllStringIndex(text, -1)
		for start := 0; start < len(text); start++ {
			if len(placeholders) > 0 && start == placeholders[0][0] {
				start = placeholders[0][1] - 1
				placeholders = placeholders[1:]
				continue
			}
			for n := min(4, len(text)-start); n > 0; n-- {
				for _, m := range index[text[start:start+n]] {
					if strings.HasPrefix(text[start:], m.Original) {
						result[i] = append(result[i], Span{Start: start, End: start + len(m.Original), Label: m.Label, Source: "vault", Priority: 10000})
					}
				}
			}
		}
	}
	return result
}
