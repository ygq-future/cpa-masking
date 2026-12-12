package masking

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultDataDir is the plugin data directory beneath CLIProxyAPI's working directory.
	DefaultDataDir = "data/" + PluginID
	// ConfigFileName stores core plugin configuration and internal placeholder key.
	ConfigFileName = "config.json"
	// HistoryFileName stores deduplicated masking history (originals, placeholders, counts).
	HistoryFileName = "history.json"
	// StatsFileName stores cumulative non-sensitive masking counters.
	StatsFileName = "stats.json"
	// MaxHistoryFileBytes bounds the persisted history JSON document at 1 MiB.
	MaxHistoryFileBytes = 1 << 20

	storageSchemaVersion = 1
)

// StorageFileInfo describes one persisted plugin data file on disk.
type StorageFileInfo struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Exists    bool   `json:"exists"`
	SizeBytes int64  `json:"size_bytes"`
	MaxBytes  int64  `json:"max_bytes,omitempty"`
}

// StorageSummary summarizes the plugin's persistent data directory and files.
type StorageSummary struct {
	DataDir string            `json:"data_dir"`
	Files   []StorageFileInfo `json:"files"`
}

type configDocument struct {
	SchemaVersion int    `json:"schema_version"`
	VaultKey      string `json:"vault_key,omitempty"`
	Config        Config `json:"config"`
}

type statsDocument struct {
	SchemaVersion        int              `json:"schema_version"`
	TotalRequests        int64            `json:"total_requests"`
	RedactedRequests     int64            `json:"redacted_requests"`
	WarnedRequests       int64            `json:"warned_requests"`
	BlockedRequests      int64            `json:"blocked_requests"`
	MaskedValues         int64            `json:"masked_values"`
	RestoredPlaceholders int64            `json:"restored_placeholders"`
	ByLabel              map[string]int64 `json:"by_label,omitempty"`
	BySource             map[string]int64 `json:"by_source,omitempty"`
}

// ConfigFilePath returns the config.json path within dataDir.
func ConfigFilePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, ConfigFileName)
}

// HistoryFilePath returns the history.json path within dataDir.
func HistoryFilePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, HistoryFileName)
}

// StatsFilePath returns the stats.json path within dataDir.
func StatsFilePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, StatsFileName)
}

// ModelsDirPath returns the directory for downloaded local models within dataDir.
func ModelsDirPath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, "models", "astrlink-guard")
}

// ExtractPluginConfigYAML resolves data_dir / state_path and extracts this plugin's YAML section
// from either a bare plugin config block or a full CLIProxyAPI config.yaml document.
func ExtractPluginConfigYAML(raw []byte) (dataDir string, sectionYAML []byte, hasExplicitFields bool, err error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil, false, nil
	}

	var top map[string]any
	if unmarshalErr := yaml.Unmarshal(raw, &top); unmarshalErr != nil {
		return "", nil, false, fmt.Errorf("invalid config yaml: %w", unmarshalErr)
	}
	if len(top) == 0 {
		return "", nil, false, nil
	}

	sectionMap := top
	usingFullDoc := false
	if pluginsRaw, hasPlugins := top["plugins"]; hasPlugins {
		usingFullDoc = true
		pluginsMap, ok := pluginsRaw.(map[string]any)
		if !ok {
			return "", nil, false, nil
		}
		configsMap, ok := pluginsMap["configs"].(map[string]any)
		if !ok {
			return "", nil, false, nil
		}
		pluginMap, ok := configsMap[PluginID].(map[string]any)
		if !ok {
			return "", nil, false, nil
		}
		sectionMap = pluginMap
	}

	if rawDir, ok := sectionMap["data_dir"].(string); ok && strings.TrimSpace(rawDir) != "" {
		dataDir = filepath.Clean(strings.TrimSpace(rawDir))
	} else if rawState, ok := sectionMap["state_path"].(string); ok && strings.TrimSpace(rawState) != "" {
		dataDir = filepath.Clean(filepath.Dir(strings.TrimSpace(rawState)))
	}

	for key := range sectionMap {
		switch key {
		case "data_dir", "state_path", "enabled", "priority":
		default:
			hasExplicitFields = true
		}
	}

	if usingFullDoc {
		encoded, marshalErr := yaml.Marshal(sectionMap)
		if marshalErr != nil {
			return "", nil, false, fmt.Errorf("marshal plugin yaml section: %w", marshalErr)
		}
		sectionYAML = encoded
	} else {
		sectionYAML = raw
	}

	return dataDir, sectionYAML, hasExplicitFields, nil
}

// LoadConfigFile loads config.json from disk, filling canonical defaults for absent fields.
func LoadConfigFile(path string) (Config, string, bool, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return DefaultConfig(), "", false, nil
	}
	data, err := os.ReadFile(trimmed)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultConfig(), "", false, nil
	}
	if err != nil {
		return DefaultConfig(), "", false, fmt.Errorf("read %s: %w", trimmed, err)
	}

	doc := configDocument{
		SchemaVersion: storageSchemaVersion,
		Config:        DefaultConfig(),
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return DefaultConfig(), "", true, fmt.Errorf("decode %s: %w", trimmed, err)
	}
	validated, err := ValidateConfig(doc.Config)
	if err != nil {
		return DefaultConfig(), strings.TrimSpace(doc.VaultKey), true, fmt.Errorf("validate %s: %w", trimmed, err)
	}
	return validated, strings.TrimSpace(doc.VaultKey), true, nil
}

// SaveConfigFile writes config.json atomically in compact JSON format.
func SaveConfigFile(path string, cfg Config, vaultKey string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	validated, err := ValidateConfig(cfg)
	if err != nil {
		return err
	}
	persistedKey := strings.TrimSpace(vaultKey)
	if persistedKey == "" {
		persistedKey = strings.TrimSpace(validated.PlaceholderKey)
	}
	validated.PlaceholderKey = ""

	doc := configDocument{
		SchemaVersion: storageSchemaVersion,
		VaultKey:      persistedKey,
		Config:        validated,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	return writeAtomic(trimmed, data)
}

// LoadStatsFile loads stats.json from disk.
func LoadStatsFile(path string) (StatsSnapshot, bool, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return StatsSnapshot{}, false, nil
	}
	data, err := os.ReadFile(trimmed)
	if errors.Is(err, fs.ErrNotExist) {
		return StatsSnapshot{}, false, nil
	}
	if err != nil {
		return StatsSnapshot{}, false, fmt.Errorf("read %s: %w", trimmed, err)
	}
	var doc statsDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return StatsSnapshot{}, true, fmt.Errorf("decode %s: %w", trimmed, err)
	}
	byLabel := make(map[string]int64, len(doc.ByLabel))
	maps.Copy(byLabel, doc.ByLabel)
	bySource := make(map[string]int64, len(doc.BySource))
	maps.Copy(bySource, doc.BySource)
	return StatsSnapshot{
		TotalRequests:        doc.TotalRequests,
		RedactedRequests:     doc.RedactedRequests,
		WarnedRequests:       doc.WarnedRequests,
		BlockedRequests:      doc.BlockedRequests,
		MaskedValues:         doc.MaskedValues,
		RestoredPlaceholders: doc.RestoredPlaceholders,
		ByLabel:              byLabel,
		BySource:             bySource,
		Recent:               []RecentEvent{},
	}, true, nil
}

// SaveStatsFile writes stats.json atomically in compact JSON format.
func SaveStatsFile(path string, snap StatsSnapshot) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	doc := statsDocument{
		SchemaVersion:        storageSchemaVersion,
		TotalRequests:        snap.TotalRequests,
		RedactedRequests:     snap.RedactedRequests,
		WarnedRequests:       snap.WarnedRequests,
		BlockedRequests:      snap.BlockedRequests,
		MaskedValues:         snap.MaskedValues,
		RestoredPlaceholders: snap.RestoredPlaceholders,
		ByLabel:              snap.ByLabel,
		BySource:             snap.BySource,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("encode stats: %w", err)
	}
	return writeAtomic(trimmed, data)
}

// ProbeStorage inspects the plugin data directory and reports file presence and sizes.
func ProbeStorage(dataDir string) StorageSummary {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return StorageSummary{DataDir: "", Files: []StorageFileInfo{}}
	}
	specs := []struct {
		name     string
		path     string
		maxBytes int64
	}{
		{name: ConfigFileName, path: ConfigFilePath(trimmed)},
		{name: HistoryFileName, path: HistoryFilePath(trimmed), maxBytes: MaxHistoryFileBytes},
		{name: StatsFileName, path: StatsFilePath(trimmed)},
	}
	files := make([]StorageFileInfo, 0, len(specs))
	for _, spec := range specs {
		info := StorageFileInfo{
			Name:     spec.name,
			Path:     spec.path,
			MaxBytes: spec.maxBytes,
		}
		if st, err := os.Stat(spec.path); err == nil && !st.IsDir() {
			info.Exists = true
			info.SizeBytes = st.Size()
		}
		files = append(files, info)
	}
	return StorageSummary{
		DataDir: trimmed,
		Files:   files,
	}
}

func generateVaultKey() string {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "cpa-masking-fallback-key-0001"
	}
	return hex.EncodeToString(buf)
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp %s: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	cleanup = false
	return nil
}
