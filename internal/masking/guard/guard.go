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

// Model is the model, loaded.
type Model struct {
	tok *tokenizer
	net *net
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

// Load reads the model in dir.
func Load(dir string) (*Model, error) {
	tok, err := loadTokenizer(filepath.Join(dir, "tokenizer.json"))
	if err != nil {
		return nil, fmt.Errorf("tokenizer: %w", err)
	}
	nt, err := loadNet(filepath.Join(dir, "model_int8.onnx"))
	if err != nil {
		return nil, fmt.Errorf("model: %w", err)
	}
	if nt.labels != len(labels) {
		return nil, fmt.Errorf("model: %d labels, not %d", nt.labels, len(labels))
	}
	return &Model{tok: tok, net: nt}, nil
}

// Close releases the model's weights and tokenizer for garbage collection.
func (m *Model) Close() {
	if m == nil {
		return
	}
	m.tok = nil
	m.net = nil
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
	for i := 0; i < len(windows); {
		j := i
		rows := 0
		for j < len(windows) {
			n := len(windows[j].ids)
			if j > i && rows+n > maxBatchRows {
				break
			}
			rows += n
			j++
		}
		batch := windows[i:j]
		idsList := make([][]int, len(batch))
		segments := make([]int, len(batch))
		for x := range batch {
			idsList[x] = batch[x].ids
			segments[x] = len(batch[x].ids)
		}
		logits := m.net.logitsBatch(idsList, segments)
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
