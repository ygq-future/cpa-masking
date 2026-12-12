package masking

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	ahocorasick "github.com/BobuSumisu/aho-corasick"
	"github.com/BurntSushi/toml"
)

type gitleaksConfigTOML struct {
	Title      string                  `toml:"title"`
	Allowlist  *gitleaksAllowlistTOML  `toml:"allowlist"`
	Allowlists []gitleaksAllowlistTOML `toml:"allowlists"`
	Rules      []gitleaksRuleTOML      `toml:"rules"`
}

type gitleaksRuleTOML struct {
	ID          string                  `toml:"id"`
	Description string                  `toml:"description"`
	Regex       string                  `toml:"regex"`
	Path        string                  `toml:"path"`
	SecretGroup int                     `toml:"secretGroup"`
	Entropy     float64                 `toml:"entropy"`
	Keywords    []string                `toml:"keywords"`
	Allowlist   *gitleaksAllowlistTOML  `toml:"allowlist"`
	Allowlists  []gitleaksAllowlistTOML `toml:"allowlists"`
}

type gitleaksAllowlistTOML struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
	Regexes     []string `toml:"regexes"`
	StopWords   []string `toml:"stopwords"`
	Paths       []string `toml:"paths"`
	Commits     []string `toml:"commits"`
}

type compiledAllowlist struct {
	conditionAND    bool
	regexTarget     string
	regexes         []*regexp.Regexp
	stopwordTrie    *ahocorasick.Trie
	hasPathOrCommit bool
}

type compiledGitleaksRule struct {
	id          string
	re          *regexp.Regexp
	secretGroup int
	entropy     float64
	allowlists  []compiledAllowlist
}

// GitleaksEngine scans text using compiled Gitleaks TOML rules, keyword pre-filtering,
// Shannon entropy checks, and allowlists.
type GitleaksEngine struct {
	rules            []compiledGitleaksRule
	globalAllowlists []compiledAllowlist
	keywordTrie      *ahocorasick.Trie
	kwToRules        map[string][]int
	noKeywordRules   []int
}

var (
	defaultGitleaksOnce   sync.Once
	defaultGitleaksEngine *GitleaksEngine
	defaultGitleaksErr    error
)

// SyncedGitleaksPath returns the data-dir location for rules pulled from GitHub.
func SyncedGitleaksPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, "rules", "gitleaks.toml")
}

// LoadGitleaksEngine loads and compiles Gitleaks rules according to the resolution order:
//  1. Explicit gitleaksTOMLPath (relative paths resolved from pluginDir)
//  2. Synced <dataDir>/rules/gitleaks.toml downloaded from GitHub
//  3. Sidecar <pluginDir>/rules/gitleaks.toml if present
//  4. Embedded official rules/gitleaks.toml
func LoadGitleaksEngine(gitleaksTOMLPath, pluginDir, dataDir string) (*GitleaksEngine, string, error) {
	cfgPath := strings.TrimSpace(gitleaksTOMLPath)
	if cfgPath != "" {
		resolved := cfgPath
		if !filepath.IsAbs(resolved) && pluginDir != "" {
			resolved = filepath.Join(pluginDir, resolved)
		}
		data, err := os.ReadFile(resolved)
		if err != nil {
			return nil, "", fmt.Errorf("read gitleaks_toml %q: %w", resolved, err)
		}
		eng, err := ParseGitleaksEngine(data)
		if err != nil {
			return nil, "", fmt.Errorf("parse gitleaks_toml %q: %w", resolved, err)
		}
		return eng, "config:" + resolved, nil
	}

	if synced := SyncedGitleaksPath(dataDir); synced != "" {
		if info, err := os.Stat(synced); err == nil && !info.IsDir() {
			data, err := os.ReadFile(synced)
			if err != nil {
				return nil, "", fmt.Errorf("read synced rules %q: %w", synced, err)
			}
			eng, err := ParseGitleaksEngine(data)
			if err != nil {
				return nil, "", fmt.Errorf("parse synced rules %q: %w", synced, err)
			}
			return eng, "synced:" + synced, nil
		}
	}

	if pluginDir != "" {
		sidecar := filepath.Join(pluginDir, "rules", "gitleaks.toml")
		if info, err := os.Stat(sidecar); err == nil && !info.IsDir() {
			data, err := os.ReadFile(sidecar)
			if err != nil {
				return nil, "", fmt.Errorf("read sidecar %q: %w", sidecar, err)
			}
			eng, err := ParseGitleaksEngine(data)
			if err != nil {
				return nil, "", fmt.Errorf("parse sidecar %q: %w", sidecar, err)
			}
			return eng, "sidecar:" + sidecar, nil
		}
	}

	defaultGitleaksOnce.Do(func() {
		defaultGitleaksEngine, defaultGitleaksErr = ParseGitleaksEngine(embeddedGitleaksTOML)
	})
	if defaultGitleaksErr != nil {
		return nil, "", fmt.Errorf("parse embedded gitleaks.toml: %w", defaultGitleaksErr)
	}
	return defaultGitleaksEngine, "embedded", nil
}

// ParseGitleaksEngine parses and compiles a Gitleaks TOML configuration from raw bytes.
func ParseGitleaksEngine(data []byte) (*GitleaksEngine, error) {
	var raw gitleaksConfigTOML
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("toml unmarshal: %w", err)
	}

	eng := &GitleaksEngine{
		kwToRules: make(map[string][]int),
	}

	if raw.Allowlist != nil {
		al, err := compileAllowlist(*raw.Allowlist, "global allowlist")
		if err != nil {
			return nil, err
		}
		eng.globalAllowlists = append(eng.globalAllowlists, al)
	}
	for i, alRaw := range raw.Allowlists {
		al, err := compileAllowlist(alRaw, fmt.Sprintf("global allowlists[%d]", i))
		if err != nil {
			return nil, err
		}
		eng.globalAllowlists = append(eng.globalAllowlists, al)
	}

	var allKeywords []string
	seenKeywords := make(map[string]struct{})

	for _, rRaw := range raw.Rules {
		if strings.TrimSpace(rRaw.Regex) == "" {
			continue
		}
		re, err := regexp.Compile(rRaw.Regex)
		if err != nil {
			return nil, fmt.Errorf("rule %q invalid regex: %w", rRaw.ID, err)
		}

		var ruleAllowlists []compiledAllowlist
		if rRaw.Allowlist != nil {
			al, err := compileAllowlist(*rRaw.Allowlist, fmt.Sprintf("rule %q allowlist", rRaw.ID))
			if err != nil {
				return nil, err
			}
			ruleAllowlists = append(ruleAllowlists, al)
		}
		for i, alRaw := range rRaw.Allowlists {
			al, err := compileAllowlist(alRaw, fmt.Sprintf("rule %q allowlists[%d]", rRaw.ID, i))
			if err != nil {
				return nil, err
			}
			ruleAllowlists = append(ruleAllowlists, al)
		}

		ruleIdx := len(eng.rules)
		eng.rules = append(eng.rules, compiledGitleaksRule{
			id:          rRaw.ID,
			re:          re,
			secretGroup: rRaw.SecretGroup,
			entropy:     rRaw.Entropy,
			allowlists:  ruleAllowlists,
		})

		hasKeyword := false
		ruleSeenKW := make(map[string]struct{})
		for _, kw := range rRaw.Keywords {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw == "" {
				continue
			}
			hasKeyword = true
			if _, dup := ruleSeenKW[kw]; dup {
				continue
			}
			ruleSeenKW[kw] = struct{}{}
			eng.kwToRules[kw] = append(eng.kwToRules[kw], ruleIdx)
			if _, exists := seenKeywords[kw]; !exists {
				seenKeywords[kw] = struct{}{}
				allKeywords = append(allKeywords, kw)
			}
		}
		if !hasKeyword {
			eng.noKeywordRules = append(eng.noKeywordRules, ruleIdx)
		}
	}

	if len(allKeywords) > 0 {
		eng.keywordTrie = ahocorasick.NewTrieBuilder().AddStrings(allKeywords).Build()
	}

	return eng, nil
}

func compileAllowlist(raw gitleaksAllowlistTOML, label string) (compiledAllowlist, error) {
	al := compiledAllowlist{
		conditionAND:    strings.EqualFold(strings.TrimSpace(raw.Condition), "AND"),
		regexTarget:     strings.ToLower(strings.TrimSpace(raw.RegexTarget)),
		hasPathOrCommit: len(raw.Paths) > 0 || len(raw.Commits) > 0,
	}

	for i, pat := range raw.Regexes {
		re, err := regexp.Compile(pat)
		if err != nil {
			return al, fmt.Errorf("%s regexes[%d]: %w", label, i, err)
		}
		al.regexes = append(al.regexes, re)
	}

	if len(raw.StopWords) > 0 {
		unique := make(map[string]struct{}, len(raw.StopWords))
		words := make([]string, 0, len(raw.StopWords))
		for _, w := range raw.StopWords {
			w = strings.ToLower(w)
			if w == "" {
				continue
			}
			if _, ok := unique[w]; !ok {
				unique[w] = struct{}{}
				words = append(words, w)
			}
		}
		if len(words) > 0 {
			al.stopwordTrie = ahocorasick.NewTrieBuilder().AddStrings(words).Build()
		}
	}

	return al, nil
}

// RuleCount returns the number of compiled regex rules.
func (e *GitleaksEngine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Scan finds sensitive secret spans in text using Gitleaks rules.
func (e *GitleaksEngine) Scan(text string) []Span {
	if e == nil || len(e.rules) == 0 || text == "" {
		return nil
	}

	candidates := make([]bool, len(e.rules))
	for _, idx := range e.noKeywordRules {
		candidates[idx] = true
	}

	if e.keywordTrie != nil {
		lower := strings.ToLower(text)
		for _, m := range e.keywordTrie.MatchString(lower) {
			kw := m.MatchString()
			for _, idx := range e.kwToRules[kw] {
				candidates[idx] = true
			}
		}
	}

	var spans []Span
	for idx, active := range candidates {
		if !active {
			continue
		}
		rule := &e.rules[idx]
		matches := rule.re.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			continue
		}

		priority := 2
		if strings.Contains(strings.ToLower(rule.id), "generic") {
			priority = 1
		}
		label := gitleaksRuleLabel(rule.id)
		source := "gitleaks:" + rule.id

		for _, m := range matches {
			fullStart, fullEnd := m[0], m[1]
			if fullStart < 0 || fullEnd <= fullStart {
				continue
			}

			secStart, secEnd, ok := extractSecretRange(m, rule.secretGroup)
			if !ok || secStart >= secEnd {
				continue
			}
			secret := text[secStart:secEnd]

			if rule.entropy > 0 && shannonEntropy(secret) < rule.entropy {
				continue
			}

			fullMatch := text[fullStart:fullEnd]
			line := extractLine(text, fullStart, fullEnd)
			if isAllowedByAny(e.globalAllowlists, secret, fullMatch, line) ||
				isAllowedByAny(rule.allowlists, secret, fullMatch, line) {
				continue
			}

			spans = append(spans, Span{
				Start:    secStart,
				End:      secEnd,
				Label:    label,
				Source:   source,
				Score:    1.0,
				Priority: priority,
			})
		}
	}

	return spans
}

func extractSecretRange(m []int, secretGroup int) (int, int, bool) {
	if secretGroup > 0 {
		idx := secretGroup * 2
		if idx+1 >= len(m) || m[idx] < 0 || m[idx+1] <= m[idx] {
			return 0, 0, false
		}
		return m[idx], m[idx+1], true
	}
	if len(m) >= 4 {
		for g := 1; g*2+1 < len(m); g++ {
			if m[g*2] >= 0 && m[g*2+1] > m[g*2] {
				return m[g*2], m[g*2+1], true
			}
		}
	}
	return m[0], m[1], true
}

func extractLine(text string, start, end int) string {
	lineStart := 0
	if start > 0 {
		if nl := strings.LastIndexByte(text[:start], '\n'); nl >= 0 {
			lineStart = nl + 1
		}
	}
	searchFrom := end
	if end > start && text[end-1] == '\n' {
		searchFrom = end - 1
	}
	lineEnd := len(text)
	if nl := strings.IndexByte(text[searchFrom:], '\n'); nl >= 0 {
		lineEnd = searchFrom + nl
	}
	if lineEnd < lineStart {
		return ""
	}
	return text[lineStart:lineEnd]
}

func isAllowedByAny(allowlists []compiledAllowlist, secret, fullMatch, line string) bool {
	if len(allowlists) == 0 {
		return false
	}
	lowerSecret := ""
	for i := range allowlists {
		al := &allowlists[i]

		hasRegexes := len(al.regexes) > 0
		hasStopwords := al.stopwordTrie != nil

		if al.conditionAND {
			if al.hasPathOrCommit || (!hasRegexes && !hasStopwords) {
				continue
			}
		} else if !hasRegexes && !hasStopwords {
			continue
		}

		regexMatched := false
		if hasRegexes {
			target := secret
			switch al.regexTarget {
			case "match":
				target = fullMatch
			case "line":
				target = line
			}
			for _, re := range al.regexes {
				if re.MatchString(target) {
					regexMatched = true
					break
				}
			}
		}

		stopwordMatched := false
		if hasStopwords {
			if lowerSecret == "" {
				lowerSecret = strings.ToLower(secret)
			}
			if len(al.stopwordTrie.MatchString(lowerSecret)) > 0 {
				stopwordMatched = true
			}
		}

		if al.conditionAND {
			if (!hasRegexes || regexMatched) && (!hasStopwords || stopwordMatched) {
				return true
			}
		} else if regexMatched || stopwordMatched {
			return true
		}
	}
	return false
}

func shannonEntropy(data string) (entropy float64) {
	if data == "" {
		return 0
	}
	charCounts := make(map[rune]int)
	for _, char := range data {
		charCounts[char]++
	}
	invLength := 1.0 / float64(len(data))
	for _, count := range charCounts {
		freq := float64(count) * invLength
		entropy -= freq * math.Log2(freq)
	}
	return entropy
}

func gitleaksRuleLabel(ruleID string) string {
	id := strings.ToLower(ruleID)
	switch {
	case strings.Contains(id, "private-key"):
		return "PRIVATE_KEY"
	case id == "jwt" || id == "jwt-base64":
		return "JWT"
	case strings.Contains(id, "password"):
		return "PASSWORD"
	case strings.Contains(id, "webhook"):
		return "WEBHOOK"
	case strings.Contains(id, "api-key") || strings.Contains(id, "access-key"):
		return "API_KEY"
	case strings.Contains(id, "token") || strings.Contains(id, "pat"):
		return "TOKEN"
	default:
		return "SECRET"
	}
}
