package masking

import _ "embed"

//go:embed rules/gitleaks.toml
var embeddedGitleaksTOML []byte

//go:embed assets/astrlink_guard_worker.py
var embeddedGuardWorkerPy []byte
