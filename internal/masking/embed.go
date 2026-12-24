package masking

import (
	_ "embed"
	"strings"
)

//go:embed rules/gitleaks.toml
var embeddedGitleaksTOML []byte

//go:embed rules/iana-tlds.txt
var embeddedIANATLDs []byte

var publicTLDs = func() map[string]struct{} {
	set := make(map[string]struct{}, 1500)
	for line := range strings.SplitSeq(string(embeddedIANATLDs), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		set[strings.ToLower(line)] = struct{}{}
	}
	return set
}()
