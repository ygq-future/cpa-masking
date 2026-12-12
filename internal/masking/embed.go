package masking

import _ "embed"

//go:embed rules/gitleaks.toml
var embeddedGitleaksTOML []byte
