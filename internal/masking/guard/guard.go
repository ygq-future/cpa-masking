// Package guard runs AstrLink Guard (QuantumNous/astrlink-guard,
// Apache-2.0), a token classifier for secrets and personal data in Chinese
// and English text: its int8 ONNX model (37 MB) read by onnx.go and run
// by bert.go on the CPU in Go, its tokenizer by tokenizer.go.
//
// Ported from github.com/yetone/magpie/internal/pii/guard at v0.1.1790
// (Apache-2.0); the CoreML and NPU backends are not included.
package guard

import (
	"fmt"
	"math"
	"path/filepath"
	"sync"
)

// labels are the model's BIO tags, by output index (its labels.json).
var labels = []string{"O",
	"B-email", "I-email", "B-phone", "I-phone", "B-account", "I-account",
	"B-payment_card", "I-payment_card", "B-ip_address", "I-ip_address",
	"B-url", "I-url", "B-common_secret", "I-common_secret",
	"B-private_address", "I-private_address", "B-private_date", "I-private_date",
	"B-private_person", "I-private_person"}

// Files are the model's files Load reads, in its folder.
var Files = []string{"model_int8.onnx", "model_int8.onnx_data", "tokenizer.json"}

// Model is the model, loaded. When an ONNX Runtime shared library is
// available, inference runs through ORT; otherwise it falls back to the
// in-process Go BERT implementation.
type Model struct {
	tok   *tokenizer
	net   *net
	ort   *ortSession
	dir   string
	netMu sync.Mutex
}

// Span is what the model found: text[Start:End], a Label of its (email,
// phone, account, payment_card, ip_address, url, common_secret,
// private_address, private_date, private_person), and the least of its
// tokens' probabilities.
type Span struct {
	Start, End int
	Label      string
	Score      float64
}

// MinScore is the publisher's default threshold, under which masking
// drops a span unless the user set another (internal/masking).
const MinScore = 0.8

// Floor is the probability under which Find drops a span: the lowest
// threshold a user can set.
const Floor = 0.5

// window is how many tokens the model reads at once, besides <s> and
// </s>; a longer text is read in windows overlapping by overlap, each
// token labelled by the window it is furthest inside.
const (
	window  = maxPos - 2
	overlap = 128
)

// Load reads the model in dir. It prefers ONNX Runtime when its shared
// library can be loaded and falls back to the Go BERT runtime otherwise.
func Load(dir string) (*Model, error) {
	tok, err := loadTokenizer(filepath.Join(dir, "tokenizer.json"))
	if err != nil {
		return nil, fmt.Errorf("tokenizer: %w", err)
	}
	m := &Model{tok: tok, dir: dir}
	if sess, ortErr := loadORT(dir, len(labels)); ortErr == nil {
		m.ort = sess
		return m, nil
	}
	nt, err := loadNet(filepath.Join(dir, "model_int8.onnx"))
	if err != nil {
		return nil, fmt.Errorf("model: %w", err)
	}
	if nt.labels != len(labels) {
		return nil, fmt.Errorf("model: %d labels, not %d", nt.labels, len(labels))
	}
	m.net = nt
	return m, nil
}

// Backend reports the active inference backend, "ort" or "go".
func (m *Model) Backend() string {
	if m != nil && m.ort != nil {
		return "ort"
	}
	return "go"
}

// Close releases the model's weights, runtime session, and tokenizer.
func (m *Model) Close() {
	if m == nil {
		return
	}
	m.ort.Close()
	m.ort = nil
	m.netMu.Lock()
	m.net = nil
	m.netMu.Unlock()
	m.tok = nil
}

func (m *Model) goLogits(idsList [][]int) []float32 {
	m.netMu.Lock()
	if m.net == nil && m.dir != "" {
		if nt, err := loadNet(filepath.Join(m.dir, "model_int8.onnx")); err == nil && nt.labels == len(labels) {
			m.net = nt
		}
	}
	nt := m.net
	m.netMu.Unlock()
	if nt == nil {
		return nil
	}
	segments := make([]int, len(idsList))
	for i := range idsList {
		segments[i] = len(idsList[i])
	}
	return nt.logitsBatch(idsList, segments)
}

// Find is what the model finds in text, at Floor, each span with its score.
func (m *Model) Find(text string) []Span {
	return m.FindBatch([]string{text})[0]
}

type inferenceWindow struct {
	text  int
	start int
	end   int
	ids   []int
}

// maxBatchRows bounds how many tokens one forward pass processes, limiting
// temporary memory while still batching windows from several texts.
const maxBatchRows = 2048

// maxORTBatchRows bounds padded rows per ONNX Runtime run. One full
// 512-token window per run keeps int8 activations cache-friendly; shorter
// windows still batch together up to this row limit.
const maxORTBatchRows = window + 2

// FindBatch is what the model finds in each text, at Floor, with each span's
// score. Windows from every text are inferred together in row batches, and
// each batch's matmuls and attention run on the shared CPU worker split.
func (m *Model) FindBatch(texts []string) [][]Span {
	if len(texts) == 0 {
		return nil
	}
	tokensByText := make([][]token, len(texts))
	labByText := make([][]int, len(texts))
	probByText := make([][]float64, len(texts))
	marginByText := make([][]int, len(texts))
	windows := make([]inferenceWindow, 0, len(texts))
	for ti, text := range texts {
		toks := m.tok.encode(text)
		if len(toks) == 0 {
			continue
		}
		n := len(toks)
		tokensByText[ti] = toks
		labByText[ti] = make([]int, n)
		probByText[ti] = make([]float64, n)
		marginByText[ti] = make([]int, n)
		for i := range marginByText[ti] {
			marginByText[ti][i] = -1
		}
		for start := 0; ; start = start + window - overlap {
			end := min(start+window, n)
			ids := make([]int, 0, end-start+2)
			ids = append(ids, 0)
			for _, t := range toks[start:end] {
				ids = append(ids, t.id)
			}
			ids = append(ids, 2)
			windows = append(windows, inferenceWindow{text: ti, start: start, end: end, ids: ids})
			if end == n {
				break
			}
		}
	}
	if len(windows) == 0 {
		return make([][]Span, len(texts))
	}

	k := len(labels)
	useORT := m.ort != nil
	for i := 0; i < len(windows); {
		j := i
		rows := 0
		if useORT {
			maxLen := 0
			for j < len(windows) {
				windowLen := len(windows[j].ids)
				nextMax := max(maxLen, windowLen)
				if j > i && (j-i+1)*nextMax > maxORTBatchRows {
					break
				}
				maxLen = nextMax
				j++
			}
		} else {
			for j < len(windows) {
				n := len(windows[j].ids)
				if j > i && rows+n > maxBatchRows {
					break
				}
				rows += n
				j++
			}
		}
		batch := windows[i:j]
		idsList := make([][]int, len(batch))
		for x := range batch {
			idsList[x] = batch[x].ids
		}
		var logits []float32
		if useORT {
			rect, stride, err := m.ort.logitsBatch(idsList, k)
			if err == nil && len(rect) == len(idsList)*stride*k {
				totalRows := 0
				for _, w := range batch {
					totalRows += len(w.ids)
				}
				logits = make([]float32, totalRows*k)
				rowOffset := 0
				for x, w := range batch {
					n := len(w.ids)
					copy(logits[rowOffset*k:(rowOffset+n)*k], rect[x*stride*k:(x*stride+n)*k])
					rowOffset += n
				}
			}
		}
		if logits == nil {
			logits = m.goLogits(idsList)
		}
		if logits == nil {
			return make([][]Span, len(texts))
		}
		rowOffset := 0
		for _, w := range batch {
			n := w.end - w.start
			margin := marginByText[w.text]
			lab := labByText[w.text]
			prob := probByText[w.text]
			for tok := range n {
				at := w.start + tok
				mg := min(tok, n-1-tok)
				if mg <= margin[at] {
					continue
				}
				rowStart := (rowOffset + tok + 1) * k
				row := logits[rowStart : rowStart+k]
				best, mx := 0, row[0]
				for c, v := range row {
					if v > mx {
						best, mx = c, v
					}
				}
				var sum float64
				for _, v := range row {
					sum += math.Exp(float64(v - mx))
				}
				margin[at], lab[at], prob[at] = mg, best, 1/sum
			}
			rowOffset += len(w.ids)
		}
		i = j
	}

	out := make([][]Span, len(texts))
	for ti, toks := range tokensByText {
		if len(toks) > 0 {
			out[ti] = decode(toks, labByText[ti], probByText[ti])
		}
	}
	return out
}

// decode reads the tokens' BIO tags (lab, by index into labels) into
// spans: a B tag, or an I tag of another kind than the span before it,
// starts one; an I tag of the same kind extends it; O ends it. A span's
// score is its least token's, and those under Floor are dropped.
// Tokens of no text (a lone "▁") neither start nor end a span.
func decode(toks []token, lab []int, prob []float64) []Span {
	var spans []Span
	cur := -1
	for j, t := range toks {
		if t.start == t.end {
			continue
		}
		tag := labels[lab[j]]
		if tag == "O" {
			cur = -1
			continue
		}
		kind := tag[2:]
		if tag[0] == 'B' || cur < 0 || spans[cur].Label != kind {
			spans = append(spans, Span{t.start, t.end, kind, prob[j]})
			cur = len(spans) - 1
			continue
		}
		spans[cur].End = t.end
		spans[cur].Score = min(spans[cur].Score, prob[j])
	}
	out := spans[:0]
	for _, s := range spans {
		if s.Score >= Floor {
			out = append(out, s)
		}
	}
	return out
}
