package guard

import (
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"
)

// The network: a 12-layer BERT (Multilingual-MiniLM, 384 wide, 12
// heads) with a token classifier, as the publisher quantized it to int8
// for ONNX Runtime. Its weights are int8 (per column, with a scale and a
// zero point), and each matmul's input is quantized as it comes, to uint8
// over its own range (DynamicQuantizeLinear). This does what ONNX Runtime
// does with the same weights: the integer sums exactly, the rest in
// float32, so what it labels is what the publisher's int8 model labels.

const (
	hidden = 384
	heads  = 12
	inter  = 1536
	layers = 12
	maxPos = 512
)

// qmat is a quantized weight [k, n], kept by column (w[c*k : c*k+k]) so
// that each output is one contiguous dot product.
type qmat struct {
	k, n  int
	w     []int8
	scale []float32
	zp    []int32
	sum   []int32 // each column's sum of w
}

type layer struct {
	qkv        qmat
	qkvBias    []float32
	attnOut    qmat
	attnBias   []float32
	ln1w, ln1b []float32
	up         qmat
	upBias     []float32
	smooth     []float32
	down       qmat
	downBias   []float32
	ln2w, ln2b []float32
}

type net struct {
	// the word embeddings as the model has them, [vocabSize, hidden]
	// uint8 with a scale and zero point per column (15 MB, where
	// dequantized they would be 61), and the position and type ones
	// dequantized
	word           []uint8
	wordScale      []float32
	wordZP         []int32
	pos, typ       []float32
	posIDs         []int64
	embLNw, embLNb []float32
	layers         [layers]layer
	cls            qmat
	clsBias        []float32
	labels         int
}

func loadNet(path string) (*net, error) {
	ts, err := readONNX(path)
	if err != nil {
		return nil, err
	}
	var missing error
	get := func(name string, dtype int, dims ...int64) *tensor {
		t := ts[name]
		if missing != nil {
			return t
		}
		if t == nil {
			missing = fmt.Errorf("the model has no %s", name)
			return nil
		}
		if t.dtype != dtype || len(t.dims) != len(dims) {
			missing = fmt.Errorf("%s is %d %v", name, t.dtype, t.dims)
			return nil
		}
		for i, d := range dims {
			if d >= 0 && t.dims[i] != d {
				missing = fmt.Errorf("%s is %v", name, t.dims)
				return nil
			}
		}
		return t
	}
	fl := func(name string, n int64) []float32 {
		t := get(name, tFloat, n)
		if t == nil {
			return nil
		}
		return t.floats()
	}
	embQ := func(name string, rows int64) ([]uint8, []float32, []int32) {
		q := get(name+".weight_quantized", tUint8, rows, hidden)
		s := get(name+".weight_scale", tFloat, hidden)
		z := get(name+".weight_zero_point", tUint8, hidden)
		if missing != nil {
			return nil, nil, nil
		}
		zp := make([]int32, hidden)
		for c := range zp {
			zp[c] = int32(z.raw[c])
		}
		// a copy: raw is a slice of the whole data file, which is let go
		return slices.Clone(q.raw), s.floats(), zp
	}
	emb := func(name string, rows int64) []float32 {
		q, sc, zp := embQ(name, rows)
		if q == nil {
			return nil
		}
		out := make([]float32, len(q))
		for i, b := range q {
			c := i % hidden
			out[i] = float32(int32(b)-zp[c]) * sc[c]
		}
		return out
	}
	mat := func(prefix string, k, n int64) qmat {
		q := get(prefix+"_quantized", tInt8, k, n)
		if missing != nil {
			return qmat{}
		}
		n = q.dims[1]
		s := get(prefix+"_scale", tFloat, n)
		z := get(prefix+"_zero_point", tInt8, n)
		if missing != nil {
			return qmat{}
		}
		m := qmat{k: int(k), n: int(n), w: make([]int8, k*n), scale: s.floats(), zp: make([]int32, n), sum: make([]int32, n)}
		for c := 0; c < m.n; c++ {
			m.zp[c] = int32(int8(z.raw[c]))
			for r := 0; r < m.k; r++ {
				v := int8(q.raw[r*m.n+c])
				m.w[c*m.k+r] = v
				m.sum[c] += int32(v)
			}
		}
		return m
	}
	nt := &net{}
	nt.word, nt.wordScale, nt.wordZP = embQ("inner.bert.embeddings.word_embeddings", vocabSize)
	nt.pos = emb("inner.bert.embeddings.position_embeddings", maxPos)
	nt.typ = emb("inner.bert.embeddings.token_type_embeddings", 2)
	if t := get("onnx::Slice_206", tInt64, 1, maxPos); t != nil {
		nt.posIDs = t.int64s()
	}
	nt.embLNw = fl("inner.bert.embeddings.LayerNorm.weight", hidden)
	nt.embLNb = fl("inner.bert.embeddings.LayerNorm.bias", hidden)
	for i := range nt.layers {
		l := &nt.layers[i]
		p := fmt.Sprintf("inner.bert.encoder.layer.%d.", i)
		m := 1299 + 16*i // the exporter's names for the layer's three matmuls
		l.qkv = mat(fmt.Sprintf("Attention_%d_qkv_weight", i), hidden, 3*hidden)
		l.qkvBias = fl(fmt.Sprintf("Attention_%d_qkv_bias", i), 3*hidden)
		l.attnOut = mat(fmt.Sprintf("onnx::MatMul_%d", m), hidden, hidden)
		l.attnBias = fl(p+"attention.output.dense.bias", hidden)
		l.ln1w = fl(p+"attention.output.LayerNorm.weight", hidden)
		l.ln1b = fl(p+"attention.output.LayerNorm.bias", hidden)
		l.up = mat(fmt.Sprintf("onnx::MatMul_%d", m+1), hidden, inter)
		l.upBias = fl(p+"intermediate.dense.bias", inter)
		l.smooth = fl(fmt.Sprintf("r15_smooth_inv_s_%d", i), inter)
		l.down = mat(fmt.Sprintf("onnx::MatMul_%d", m+2), inter, hidden)
		l.downBias = fl(p+"output.dense.bias", hidden)
		l.ln2w = fl(p+"output.LayerNorm.weight", hidden)
		l.ln2b = fl(p+"output.LayerNorm.bias", hidden)
	}
	nt.cls = mat("onnx::MatMul_1478", hidden, -1)
	if missing == nil {
		nt.labels = nt.cls.n
		nt.clsBias = fl("inner.classifier.bias", int64(nt.labels))
	}
	if missing != nil {
		return nil, missing
	}
	return nt, nil
}

// quant is DynamicQuantizeLinear: x as uint8 over its range (0 always in
// it), with its scale and zero point, as ONNX Runtime computes them.
func quant(x []float32) (q []uint8, scale float32, zp int32) {
	lo, hi := float32(0), float32(0)
	for _, v := range x {
		lo, hi = min(lo, v), max(hi, v)
	}
	scale = float32(1)
	if hi != lo {
		scale = (hi - lo) / 255
	}
	z := min(float32(255), max(float32(0), 0-lo/scale))
	zp = int32(math.RoundToEven(float64(z)))
	q = make([]uint8, len(x))
	for i, v := range x {
		r := int32(math.RoundToEven(float64(v/scale))) + zp
		q[i] = uint8(min(255, max(0, r)))
	}
	return q, scale, zp
}

// matmul is x [rows, m.k] quantized per attention segment, times m:
// float32(Σ (x-xz)(w-wz)) * (xs*ws), as MatMulInteger, Cast and Mul do it,
// in out [rows, m.n]. Each segment reproduces the quantization of a single
// window inferred on its own. The kernels take int8 on both sides, so x's
// uint8 q goes as q-128, and Σ q·w = Σ (q-128)·w + 128·Σ w.
func (m *qmat) matmul(x []float32, rows int, segments []int) []float32 {
	s := make([]int8, rows*m.k)
	xsum := make([]int32, rows)
	xs := make([]float32, rows)
	xz := make([]int32, rows)
	quantize := func(r0, r1 int) {
		q, scale, zp := quant(x[r0*m.k : r1*m.k])
		for r := r0; r < r1; r++ {
			xs[r], xz[r] = scale, zp
			row := q[(r-r0)*m.k : (r-r0+1)*m.k]
			var sum int32
			for i, v := range row {
				sum += int32(v)
				s[r*m.k+i] = int8(int32(v) - 128)
			}
			xsum[r] = sum
		}
	}
	r0 := 0
	for _, n := range segments {
		r1 := min(r0+n, rows)
		if r1 > r0 {
			quantize(r0, r1)
		}
		r0 = r1
	}
	if r0 < rows {
		quantize(r0, rows)
	}
	out := make([]float32, rows*m.n)
	groups := (m.n + 3) / 4
	parallel(groups, func(g0, g1 int) {
		var acc [4]int32
		for g := g0; g < g1; g++ {
			c0 := 4 * g
			nc := min(4, m.n-c0)
			for r := range rows {
				a := s[r*m.k : r*m.k+m.k]
				if nc == 4 {
					dot4(a, m.w[c0*m.k:(c0+4)*m.k], &acc)
				} else {
					for j := range nc {
						acc[j] = dot(a, m.w[(c0+j)*m.k:(c0+j+1)*m.k])
					}
				}
				xzr, xsr := xz[r], xs[r]
				for j := range nc {
					c := c0 + j
					wz := m.zp[c]
					v := acc[j] + 128*m.sum[c] - wz*xsum[r] - xzr*m.sum[c] + int32(m.k)*xzr*wz
					out[r*m.n+c] = float32(v) * (xsr * m.scale[c])
				}
			}
		}
	})
	return out
}

// threads is how many goroutines a matmul is split over.
var threads = max(1, runtime.GOMAXPROCS(0)-1)

// parallel calls f over [0, n) in threads parts at once.
func parallel(n int, f func(a, b int)) {
	t := min(threads, n)
	if t <= 1 {
		f(0, n)
		return
	}
	var wg sync.WaitGroup
	step := (n + t - 1) / t
	for a := 0; a < n; a += step {
		wg.Add(1)
		go func(a, b int) {
			defer wg.Done()
			f(a, b)
		}(a, min(n, a+step))
	}
	wg.Wait()
}

// layerNorm sets each row of x to its layer norm (epsilon 1e-12).
func layerNorm(x []float32, rows int, w, b []float32) {
	for r := range rows {
		row := x[r*hidden : r*hidden+hidden]
		var mean float32
		for _, v := range row {
			mean += v
		}
		mean /= hidden
		var vr float32
		for _, v := range row {
			d := v - mean
			vr += d * d
		}
		vr /= hidden
		inv := float32(1 / math.Sqrt(float64(vr)+1e-12))
		for i, v := range row {
			row[i] = (v-mean)*inv*w[i] + b[i]
		}
	}
}

// logitsBatch are the classifier's scores for each sequence of ids, each a
// sequence of up to maxPos tokens with its <s> and </s>. All sequences are
// concatenated into one [rows, labels] forward pass; segments gives each
// sequence's row count.
func (nt *net) logitsBatch(idsList [][]int, segments []int) []float32 {
	rows := 0
	for _, n := range segments {
		rows += n
	}
	return nt.encodeBatch(nt.embedBatch(idsList, rows), rows, segments)
}

// embedBatch is the layer-normed embeddings of every sequence's ids,
// concatenated into [rows, hidden].
func (nt *net) embedBatch(idsList [][]int, rows int) []float32 {
	x := make([]float32, rows*hidden)
	off := 0
	for _, ids := range idsList {
		for t, id := range ids {
			row := x[(off+t)*hidden : (off+t+1)*hidden]
			w := nt.word[id*hidden : id*hidden+hidden]
			p := nt.pos[int(nt.posIDs[t])*hidden:]
			for i := range row {
				row[i] = (float32(int32(w[i])-nt.wordZP[i])*nt.wordScale[i] + nt.typ[i]) + p[i]
			}
		}
		off += len(ids)
	}
	layerNorm(x, rows, nt.embLNw, nt.embLNb)
	return x
}

// encodeBatch is the classifier's scores for embeddings x of rows tokens.
// segments gives the row count of each independent attention sequence.
func (nt *net) encodeBatch(x []float32, rows int, segments []int) []float32 {
	for i := range nt.layers {
		l := &nt.layers[i]
		qkv := l.qkv.matmul(x, rows, segments)
		for t := range rows {
			row := qkv[t*3*hidden : t*3*hidden+3*hidden]
			for i, b := range l.qkvBias {
				row[i] += b
			}
		}
		ctx := attentionBatch(qkv, segments)
		a := l.attnOut.matmul(ctx, rows, segments)
		skipNorm(a, x, rows, l.attnBias, l.ln1w, l.ln1b)
		x = a
		h := l.up.matmul(x, rows, segments)
		for t := range rows {
			row := h[t*inter : t*inter+inter]
			for i, v := range row {
				v += l.upBias[i]
				row[i] = gelu(v) * l.smooth[i]
			}
		}
		o := l.down.matmul(h, rows, segments)
		skipNorm(o, x, rows, l.downBias, l.ln2w, l.ln2b)
		x = o
	}
	out := nt.cls.matmul(x, rows, segments)
	for t := range rows {
		row := out[t*nt.labels : t*nt.labels+nt.labels]
		for i := range row {
			row[i] = nt.clsBias[i] + row[i]
		}
	}
	return out
}

// skipNorm is SkipLayerNormalization: out = norm(out + skip + bias).
func skipNorm(out, skip []float32, rows int, bias, w, b []float32) {
	for r := range rows {
		o := out[r*hidden : r*hidden+hidden]
		s := skip[r*hidden : r*hidden+hidden]
		for i := range o {
			o[i] = o[i] + s[i] + bias[i]
		}
	}
	layerNorm(out, rows, w, b)
}

type attentionSegment struct {
	n, np             int
	qkvOff, ctxOff    int
	qOff, ktOff, vOff int
	taskOff           int
}

// attentionBatch is the self-attention of each independent sequence in qkv
// (Q, K, V side by side, each head's 32 columns together), every token in a
// sequence seeing every other in it. Sequences are concatenated along rows,
// and all heads' tokens are split across the shared CPU worker split.
func attentionBatch(qkv []float32, segments []int) []float32 {
	const d = hidden / heads
	scale := float32(1 / math.Sqrt(d))
	segs := make([]attentionSegment, len(segments))
	totalCtx, totalQ, totalKT, totalV, totalTasks, maxNP := 0, 0, 0, 0, 0, 0
	for i, n := range segments {
		np := (n + 15) &^ 15
		segs[i] = attentionSegment{
			n:       n,
			np:      np,
			qkvOff:  totalCtx * 3,
			ctxOff:  totalCtx,
			qOff:    totalQ,
			ktOff:   totalKT,
			vOff:    totalV,
			taskOff: totalTasks,
		}
		totalCtx += n * hidden
		totalQ += heads * n * d
		totalKT += heads * d * np
		totalV += heads * n * d
		totalTasks += heads * n
		maxNP = max(maxNP, np)
	}
	ctx := make([]float32, totalCtx)
	if len(segs) == 0 {
		return ctx
	}
	q := make([]float32, totalQ)
	kt := make([]float32, totalKT)
	v := make([]float32, totalV)
	for _, s := range segs {
		for t := range s.n {
			row := qkv[s.qkvOff+t*3*hidden : s.qkvOff+t*3*hidden+3*hidden]
			for h := range heads {
				o := (h*s.n + t) * d
				copy(q[s.qOff+o:s.qOff+o+d], row[h*d:h*d+d])
				copy(v[s.vOff+o:s.vOff+o+d], row[2*hidden+h*d:2*hidden+h*d+d])
				for i, x := range row[hidden+h*d : hidden+h*d+d] {
					kt[s.ktOff+(h*d+i)*s.np+t] = x
				}
			}
		}
	}
	parallel(totalTasks, func(a, b int) {
		p := make([]float32, maxNP)
		var qs, c [d]float32
		si := 0
		for si+1 < len(segs) && a >= segs[si+1].taskOff {
			si++
		}
		for j := a; j < b; j++ {
			for si+1 < len(segs) && j >= segs[si+1].taskOff {
				si++
			}
			s := &segs[si]
			local := j - s.taskOff
			h, t := local/s.n, local%s.n
			qo := s.qOff + (h*s.n+t)*d
			for i, x := range q[qo : qo+d] {
				qs[i] = x * scale
			}
			scores(&qs, kt[s.ktOff+h*d*s.np:s.ktOff+(h+1)*d*s.np], p[:s.np])
			ps := p[:s.n]
			mx := float32(math.Inf(-1))
			for _, sc := range ps {
				mx = max(mx, sc)
			}
			var sum float32
			for u, sc := range ps {
				e := expf(sc - mx)
				ps[u] = e
				sum += e
			}
			inv := 1 / sum
			for u := range ps {
				ps[u] *= inv
			}
			c = [d]float32{}
			mix(&c, ps, v[s.vOff+h*s.n*d:s.vOff+(h+1)*s.n*d])
			dst := s.ctxOff + t*hidden + h*d
			copy(ctx[dst:dst+d], c[:])
		}
	})
	return ctx
}
