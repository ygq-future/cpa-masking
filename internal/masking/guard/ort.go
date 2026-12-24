package guard

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"cpa-masking/internal/masking/guard/ortlib"
)

type ortSession struct {
	session   *ortlib.Session
	numLabels int
}

func loadORT(dir string, expectedLabels int) (*ortSession, error) {
	if strings.TrimSpace(os.Getenv("CPA_MASKING_ORT_DISABLE")) != "" {
		return nil, errors.New("onnxruntime disabled")
	}
	candidates := ortLibraryCandidates(dir)
	if len(candidates) == 0 {
		return nil, errors.New("onnxruntime library not found")
	}
	modelPath, err := filepath.Abs(filepath.Join(dir, "model_int8.onnx"))
	if err != nil {
		return nil, err
	}
	threads := ortThreadCount()
	var lastErr string
	for _, candidate := range candidates {
		sess, openErr := ortlib.Open(candidate, modelPath, threads, expectedLabels)
		if openErr == nil {
			return &ortSession{session: sess, numLabels: sess.NumLabels()}, nil
		}
		lastErr = candidate + ": " + openErr.Error()
	}
	return nil, errors.New(lastErr)
}

func (s *ortSession) Close() {
	if s != nil && s.session != nil {
		s.session.Close()
		s.session = nil
	}
}

// logitsBatch runs one padded batch and returns [batch][seq][labels] logits.
func (s *ortSession) logitsBatch(idsList [][]int, numLabels int) ([]float32, int, error) {
	batch := len(idsList)
	if batch == 0 {
		return nil, 0, nil
	}
	seq := 0
	for _, ids := range idsList {
		if len(ids) > seq {
			seq = len(ids)
		}
	}
	if seq == 0 {
		return nil, 0, nil
	}
	total := batch * seq
	ids := make([]int64, total)
	mask := make([]int64, total)
	types := make([]int64, total)
	for b, row := range idsList {
		base := b * seq
		for i, id := range row {
			ids[base+i] = int64(id)
			mask[base+i] = 1
		}
	}
	out := make([]float32, total*numLabels)
	if err := s.session.Run(ids, mask, types, batch, seq, out); err != nil {
		return nil, 0, err
	}
	return out, seq, nil
}

func ortThreadCount() int {
	if raw := strings.TrimSpace(os.Getenv("CPA_MASKING_ORT_THREADS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	if n := runtime.NumCPU(); n > 0 {
		return n
	}
	return 1
}

func ortLibraryCandidates(dir string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	if envPath := strings.TrimSpace(os.Getenv("CPA_MASKING_ORT_LIBRARY")); envPath != "" {
		add(envPath)
	}
	names, globs := ortLibraryPatterns()
	for _, root := range []string{dir, filepath.Dir(dir)} {
		if root == "" || root == "." {
			continue
		}
		for _, name := range names {
			p := filepath.Join(root, name)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				add(p)
			}
		}
		for _, pattern := range globs {
			matches, _ := filepath.Glob(filepath.Join(root, pattern))
			sort.Strings(matches)
			for _, p := range matches {
				if info, err := os.Stat(p); err == nil && !info.IsDir() {
					add(p)
				}
			}
		}
	}
	for _, name := range names {
		add(name)
	}
	return out
}

func ortLibraryPatterns() ([]string, []string) {
	switch runtime.GOOS {
	case "windows":
		return []string{"onnxruntime.dll", "libonnxruntime.dll"}, []string{"onnxruntime*.dll"}
	case "darwin":
		return []string{"libonnxruntime.dylib", "libonnxruntime.1.dylib"}, []string{"libonnxruntime*.dylib"}
	default:
		return []string{"libonnxruntime.so", "libonnxruntime.so.1"}, []string{"libonnxruntime.so*"}
	}
}
