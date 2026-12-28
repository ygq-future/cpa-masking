package masking

import (
	"context"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Span represents a detected sensitive substring in a text segment.
type Span struct {
	Start    int
	End      int
	Label    string
	Source   string
	Score    float64
	Priority int
}

// Detection summarizes a sensitive value found without exposing the raw secret.
type Detection struct {
	Label  string `json:"label"`
	Length int    `json:"length"`
	Prefix string `json:"prefix"`
	Source string `json:"source"`
}

// RedactedItem captures an original value and its assigned placeholder for local history persistence.
type RedactedItem struct {
	Original    string
	Placeholder string
	Label       string
	Source      string
}

// Redactor detects and masks sensitive spans using Gitleaks rules, built-in PII rules,
// custom words/rules, and an optional AstrLink Guard local model client.
type Redactor struct {
	cfg      Config
	vault    *Vault
	guard    *AstrLinkGuardClient
	gitleaks *GitleaksEngine

	allowSet map[string]struct{}
	wordRes  []*regexp.Regexp
}

// NewRedactor builds a Redactor from config, shared Vault, optional Guard client, and GitleaksEngine.
func NewRedactor(cfg Config, vault *Vault, guard *AstrLinkGuardClient, gitleaks *GitleaksEngine) *Redactor {
	allowSet := make(map[string]struct{}, len(cfg.Allowlist))
	for _, w := range cfg.Allowlist {
		w = strings.TrimSpace(w)
		if w != "" {
			allowSet[w] = struct{}{}
		}
	}

	var wordRes []*regexp.Regexp
	for _, w := range cfg.RedactWords {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		pat := regexp.QuoteMeta(w)
		if cfg.CaseInsensitiveWord {
			pat = "(?i)" + pat
		}
		if re, err := regexp.Compile(pat); err == nil {
			wordRes = append(wordRes, re)
		}
	}

	return &Redactor{
		cfg:      cfg,
		vault:    vault,
		guard:    guard,
		gitleaks: gitleaks,
		allowSet: allowSet,
		wordRes:  wordRes,
	}
}

var (
	reURLBasicAuthPassword = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+\-.]*://[^/\s:@]+:([^/\s]{4,})@[^/\s@:/]+`)

	reEmail = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	// reVersionDomainPrefix matches package/toolchain version coordinates such as
	// "toolchain@v0.0.1-go1.24.3" that the address pattern also accepts.
	reVersionDomainPrefix = regexp.MustCompile(`(?i)^v?\d+(?:\.\d+)+`)
	reCNPhone             = regexp.MustCompile(`(?:\+86[\s\-]?)?(1[3-9]\d{9})`)
	reCNIDCard            = regexp.MustCompile(`([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])`)
	reBankCard            = regexp.MustCompile(`\b(\d{16,19})\b`)
	reUSSSN               = regexp.MustCompile(`\b(\d{3}-\d{2}-\d{4})\b`)
	reIPv4                = regexp.MustCompile(`\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b`)
	rePhoneCtx            = regexp.MustCompile(`(?i)(?:order_id|trace|req|request_id|订单号|/users/|bytes|条|\$)\s*[:=]?\s*$`)
)

// emailFileExtensions recognizes filename tails that the address pattern can
// absorb, e.g. "user@example.com-<id>.json".
var emailFileExtensions = map[string]struct{}{
	"7z": {}, "avi": {}, "bak": {}, "bash": {}, "bat": {}, "bin": {}, "bz2": {},
	"c": {}, "cer": {}, "cfg": {}, "cmd": {}, "conf": {}, "cpp": {}, "crt": {},
	"cs": {}, "css": {}, "csv": {}, "db": {}, "dll": {}, "dmg": {}, "doc": {},
	"docx": {}, "dylib": {}, "env": {}, "exe": {}, "flac": {}, "gif": {}, "go": {},
	"gz": {}, "h": {}, "hpp": {}, "htm": {}, "html": {}, "ico": {}, "ini": {},
	"iso": {}, "java": {}, "jpeg": {}, "jpg": {}, "js": {}, "json": {}, "jsx": {},
	"key": {}, "kt": {}, "lock": {}, "log": {}, "markdown": {}, "md": {}, "mjs": {},
	"mkv": {}, "mov": {}, "mp3": {}, "mp4": {}, "p12": {}, "pdf": {}, "pem": {},
	"pfx": {}, "php": {}, "png": {}, "ppt": {}, "pptx": {}, "ps1": {}, "py": {},
	"rar": {}, "rb": {}, "rs": {}, "sh": {}, "so": {}, "sql": {}, "sqlite": {},
	"svg": {}, "tar": {}, "tgz": {}, "tmp": {}, "toml": {}, "ts": {}, "tsv": {},
	"tsx": {}, "txt": {}, "wav": {}, "webp": {}, "xls": {}, "xlsx": {}, "xml": {},
	"xz": {}, "yaml": {}, "yml": {}, "zip": {}, "zsh": {},
}

// endEmailWithin reports where an address ends inside candidate, dropping a
// filename fragment glued after its suffix ("...@gmail.com-<id>.json").
func endEmailWithin(candidate string) int {
	at := strings.LastIndexByte(candidate, '@')
	if at < 0 {
		return len(candidate)
	}
	domain := candidate[at+1:]
	dot := strings.LastIndexByte(domain, '.')
	if dot < 0 {
		return len(candidate)
	}
	if _, ok := emailFileExtensions[strings.ToLower(domain[dot+1:])]; !ok {
		return len(candidate)
	}
	if validEmailDomainTail(domain[:dot]) {
		return at + 1 + dot
	}
	for i := range len(domain) {
		if domain[i] == '-' && validEmailDomainTail(domain[:i]) {
			return at + 1 + i
		}
	}
	return len(candidate)
}

// validEmailDomainTail reports whether domain ends in a plausible top-level
// label that can terminate an address after a filename fragment is removed.
func validEmailDomainTail(domain string) bool {
	dot := strings.LastIndexByte(domain, '.')
	if dot < 0 || dot == len(domain)-1 {
		return false
	}
	label := domain[dot+1:]
	if len(label) < 2 || len(label) > 24 {
		return false
	}
	for i := range len(label) {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

var reservedEmailDomains = []string{"example.com", "example.net", "example.org"}

func isReservedEmailDomain(domain string) bool {
	domain = strings.ToLower(domain)
	for _, reserved := range reservedEmailDomains {
		if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return true
		}
	}
	return false
}

// validEmailDomain rejects package/toolchain version coordinates, reserved
// documentation domains, non-public suffixes, and malformed labels that the
// address pattern can match without being an email domain.
func validEmailDomain(domain string) bool {
	if domain == "" || reVersionDomainPrefix.MatchString(domain) || isReservedEmailDomain(domain) {
		return false
	}
	labels := strings.Split(domain, ".")
	if _, ok := publicTLDs[strings.ToLower(labels[len(labels)-1])]; !ok {
		return false
	}
	numericLabels := 0
	for i, label := range labels {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if i == len(labels)-1 || !allDigits(label) {
			continue
		}
		numericLabels++
	}
	return numericLabels < 2
}

func allDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

// RedactText scans text, applies rules and optional AstrLink Guard, and returns masked text + detections.
func (r *Redactor) RedactText(ctx context.Context, text string) (string, []Detection, error) {
	res := r.redactBatch(ctx, []string{text})[0]
	return res.Masked, res.Detections, nil
}

func (r *Redactor) redactWithMeta(ctx context.Context, text string) (string, []Detection, string, error) {
	res := r.redactBatch(ctx, []string{text})[0]
	return res.Masked, res.Detections, res.GuardError, nil
}

type redactionResult struct {
	Masked     string
	Detections []Detection
	Items      []RedactedItem
	GuardError string
}

type redactionBatchResult struct {
	Results       []redactionResult
	GuardCalled   bool
	GuardDuration time.Duration
}

// redactBatch redacts every text sharing one batched Guard call.
func (r *Redactor) redactBatch(ctx context.Context, texts []string) []redactionResult {
	return r.redactBatchWithMeta(ctx, texts, nil, nil).Results
}

// redactBatchWithMeta redacts every text sharing one batched Guard call and
// reports whether Guard ran plus its total inference duration. guardAllowed
// optionally marks which texts may enter Guard; nil means all texts are eligible.
func (r *Redactor) redactBatchWithMeta(ctx context.Context, texts []string, guardAllowed []bool, known [][]Span) redactionBatchResult {
	results := make([]redactionResult, len(texts))
	spansByText := make([][]Span, len(texts))
	done := make([]bool, len(texts))
	guardIdx := make([]int, 0, len(texts))
	guardTexts := make([]string, 0, len(texts))
	for i, text := range texts {
		if strings.TrimSpace(text) == "" {
			results[i] = redactionResult{Masked: text}
			done[i] = true
			continue
		}
		spans := r.ruleSpans(text)
		if known != nil {
			spans = append(spans, known[i]...)
		}
		spansByText[i] = spans
		eligible := guardAllowed == nil || i >= len(guardAllowed) || guardAllowed[i]
		if eligible && r.cfg.AstrLinkGuard.Enabled && r.guard != nil && !rulesFullyCoverField(text, spans) {
			guardIdx = append(guardIdx, i)
			guardTexts = append(guardTexts, text)
		}
	}

	var guardCalled bool
	var guardDuration time.Duration
	if len(guardTexts) > 0 {
		guardCalled = true
		guardStart := time.Now()
		guardSpans, err := r.guard.DetectBatch(ctx, guardTexts)
		guardDuration = time.Since(guardStart)
		guardErrMsg := ""
		if err != nil {
			guardErrMsg = err.Error()
		}
		for k, idx := range guardIdx {
			if k < len(guardSpans) && len(guardSpans[k]) > 0 {
				spansByText[idx] = append(spansByText[idx], guardSpans[k]...)
			}
			results[idx].GuardError = guardErrMsg
		}
	}

	for i, text := range texts {
		if done[i] {
			continue
		}
		results[i] = r.finalizeRedaction(text, spansByText[i], results[i].GuardError)
	}
	return redactionBatchResult{
		Results:       results,
		GuardCalled:   guardCalled,
		GuardDuration: guardDuration,
	}
}

func (r *Redactor) ruleSpans(text string) []Span {
	var spans []Span

	if r.cfg.RedactSecrets {
		if r.gitleaks != nil {
			spans = append(spans, r.gitleaks.Scan(text)...)
		}
		for _, m := range reURLBasicAuthPassword.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && m[3] > m[2] {
				spans = append(spans, Span{
					Start:    m[2],
					End:      m[3],
					Label:    "PASSWORD",
					Source:   "rule:url-basic-auth",
					Score:    1.0,
					Priority: 2,
				})
			}
		}
	}

	if r.cfg.RedactPersonal {
		for _, m := range reEmail.FindAllStringIndex(text, -1) {
			end := m[0] + endEmailWithin(text[m[0]:m[1]])
			candidate := text[m[0]:end]
			at := strings.LastIndexByte(candidate, '@')
			if at < 0 || !validEmailDomain(candidate[at+1:]) {
				continue
			}
			spans = append(spans, Span{Start: m[0], End: end, Label: "EMAIL", Source: "rule:email", Score: 1.0})
		}
		for _, m := range reCNPhone.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && hasASCIIAlnumBoundary(text, m[0], m[1]) {
				prefixStart := max(m[0]-24, 0)
				if !rePhoneCtx.MatchString(text[prefixStart:m[0]]) {
					spans = append(spans, Span{Start: m[0], End: m[1], Label: "PHONE", Source: "rule:cn-phone", Score: 1.0})
				}
			}
		}
		for _, m := range reCNIDCard.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && hasASCIIAlnumBoundary(text, m[2], m[3]) && validCNIDCard(text[m[2]:m[3]]) {
				spans = append(spans, Span{Start: m[2], End: m[3], Label: "ID_CARD", Source: "rule:cn-id-card", Score: 1.0, Priority: 1})
			}
		}
		for _, m := range reBankCard.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && validLuhn(text[m[2]:m[3]]) {
				spans = append(spans, Span{Start: m[2], End: m[3], Label: "BANK_CARD", Source: "rule:bank-card", Score: 1.0})
			}
		}
		for _, m := range reUSSSN.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 {
				spans = append(spans, Span{Start: m[2], End: m[3], Label: "SSN", Source: "rule:us-ssn", Score: 1.0})
			}
		}
	}

	if r.cfg.RedactPublicIP {
		for _, m := range reIPv4.FindAllStringSubmatchIndex(text, -1) {
			if len(m) >= 4 && m[2] >= 0 && isPublicIPv4(text[m[2]:m[3]]) {
				spans = append(spans, Span{Start: m[2], End: m[3], Label: "PUBLIC_IP", Source: "rule:public-ip", Score: 1.0})
			}
		}
	}

	for _, re := range r.wordRes {
		for _, m := range re.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{Start: m[0], End: m[1], Label: "TERM", Source: "word", Score: 1.0, Priority: 3})
		}
	}

	for _, cr := range r.cfg.CustomRules {
		if cr.compiled == nil {
			continue
		}
		src := "custom"
		if cr.Name != "" {
			src = "custom:" + cr.Name
		}
		for _, m := range cr.compiled.FindAllStringIndex(text, -1) {
			spans = append(spans, Span{Start: m[0], End: m[1], Label: cr.Type, Source: src, Score: 1.0, Priority: 3})
		}
	}
	return spans
}

// rulesFullyCoverField reports whether the field's non-space value is fully
// covered by regex rule spans. Guard cannot widen masking there, so inference
// is skipped.
func rulesFullyCoverField(text string, spans []Span) bool {
	if len(text) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	start := len(text) - len(strings.TrimLeftFunc(text, unicode.IsSpace))
	end := start + len(trimmed)
	intervals := make([][2]int, 0, len(spans))
	for _, sp := range spans {
		s, e := max(sp.Start, start), min(sp.End, end)
		if s < e {
			intervals = append(intervals, [2]int{s, e})
		}
	}
	if len(intervals) == 0 {
		return false
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i][0] != intervals[j][0] {
			return intervals[i][0] < intervals[j][0]
		}
		return intervals[i][1] > intervals[j][1]
	})
	covered := start
	for _, iv := range intervals {
		if iv[0] > covered {
			return false
		}
		if iv[1] > covered {
			covered = iv[1]
			if covered >= end {
				return true
			}
		}
	}
	return covered >= end
}

func (r *Redactor) finalizeRedaction(text string, spans []Span, guardErrMsg string) redactionResult {
	if len(spans) == 0 {
		return redactionResult{Masked: text, GuardError: guardErrMsg}
	}

	filtered := spans[:0]
	for _, sp := range spans {
		if sp.Start < 0 || sp.End > len(text) || sp.Start >= sp.End {
			continue
		}
		val := text[sp.Start:sp.End]
		if isAlreadyPlaceholder(val) {
			continue
		}
		if _, allowed := r.allowSet[val]; allowed {
			continue
		}
		filtered = append(filtered, sp)
	}
	if len(filtered) == 0 {
		return redactionResult{Masked: text, GuardError: guardErrMsg}
	}

	merged := mergeSpans(filtered)
	detections := make([]Detection, 0, len(merged))
	items := make([]RedactedItem, 0, len(merged))
	for _, sp := range merged {
		val := text[sp.Start:sp.End]
		detections = append(detections, Detection{
			Label:  sp.Label,
			Length: len(val),
			Prefix: safePrefix(val),
			Source: sp.Source,
		})
	}

	if r.cfg.Action != ActionMask {
		for _, sp := range merged {
			items = append(items, RedactedItem{
				Original: text[sp.Start:sp.End],
				Label:    sp.Label,
				Source:   sp.Source,
			})
		}
		return redactionResult{Masked: text, Detections: detections, Items: items, GuardError: guardErrMsg}
	}

	var b strings.Builder
	b.Grow(len(text))
	cursor := 0
	for _, sp := range merged {
		b.WriteString(text[cursor:sp.Start])
		orig := text[sp.Start:sp.End]
		ph := r.vault.Mask(sp.Label, orig)
		b.WriteString(ph)
		items = append(items, RedactedItem{
			Original:    orig,
			Placeholder: ph,
			Label:       sp.Label,
			Source:      sp.Source,
		})
		cursor = sp.End
	}
	b.WriteString(text[cursor:])
	return redactionResult{Masked: b.String(), Detections: detections, Items: items, GuardError: guardErrMsg}
}

func mergeSpans(spans []Span) []Span {
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].Start != spans[j].Start {
			return spans[i].Start < spans[j].Start
		}
		if spans[i].Priority != spans[j].Priority {
			return spans[i].Priority > spans[j].Priority
		}
		return (spans[i].End - spans[i].Start) > (spans[j].End - spans[j].Start)
	})

	out := make([]Span, 0, len(spans))
	for _, sp := range spans {
		if len(out) == 0 {
			out = append(out, sp)
			continue
		}
		last := &out[len(out)-1]
		if sp.Start < last.End {
			// Never expose the suffix of a previously masked value on a partial overlap.
			if sp.Source == "vault" || last.Source == "vault" {
				last.End = max(last.End, sp.End)
				last.Source = "vault"
			}
			continue
		}
		out = append(out, sp)
	}
	return out
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasASCIIAlnumBoundary(text string, start, end int) bool {
	if start > 0 && isASCIIAlnum(text[start-1]) {
		return false
	}
	if end < len(text) && isASCIIAlnum(text[end]) {
		return false
	}
	return true
}

func isAlreadyPlaceholder(s string) bool {
	return strings.HasPrefix(s, "{{") && strings.HasSuffix(s, "}}") && placeholderLooseRe.MatchString(s)
}

func safePrefix(s string) string {
	r := []rune(s)
	if len(r) <= 3 {
		return "***"
	}
	return string(r[:3]) + "…"
}

func validCNProvince(code string) bool {
	switch code {
	case "11", "12", "13", "14", "15",
		"21", "22", "23",
		"31", "32", "33", "34", "35", "36", "37",
		"41", "42", "43", "44", "45", "46",
		"50", "51", "52", "53", "54",
		"61", "62", "63", "64", "65",
		"71", "81", "82", "83", "91":
		return true
	default:
		return false
	}
}

func validCNIDCard(id string) bool {
	if len(id) != 18 {
		return false
	}
	for i := range 17 {
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	last := id[17]
	if (last < '0' || last > '9') && last != 'X' && last != 'x' {
		return false
	}
	if !validCNProvince(id[:2]) {
		return false
	}
	year := int(id[6]-'0')*1000 + int(id[7]-'0')*100 + int(id[8]-'0')*10 + int(id[9]-'0')
	month := int(id[10]-'0')*10 + int(id[11]-'0')
	day := int(id[12]-'0')*10 + int(id[13]-'0')
	if year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31 {
		return false
	}
	dt := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return dt.Year() == year && int(dt.Month()) == month && dt.Day() == day
}

func validLuhn(num string) bool {
	if len(num) < 16 || len(num) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(num) - 1; i >= 0; i-- {
		if num[i] < '0' || num[i] > '9' {
			return false
		}
		n := int(num[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func isPublicIPv4(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsLoopback() || ip4.IsPrivate() || ip4.IsLinkLocalUnicast() || ip4.IsLinkLocalMulticast() || ip4.IsUnspecified() {
		return false
	}
	if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return false
	}
	return true
}
