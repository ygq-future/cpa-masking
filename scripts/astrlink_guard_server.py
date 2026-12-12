#!/usr/bin/env python3
"""
Lightweight local HTTP inference worker for QuantumNous/astrlink-guard (ONNX).

Usage:
    pip install onnxruntime tokenizers huggingface_hub numpy
    python3 scripts/astrlink_guard_server.py --host 127.0.0.1 --port 8765 --variant int8

Endpoints:
    GET  /health -> {"status": "ok", "model": "..."}
    POST /detect -> Request:  {"text": "...", "threshold": 0.8}
                    Response: {"spans": [{"start": 0, "end": 5, "label": "private_person", "score": 0.96}], "offset_unit": "rune"}
"""

import argparse
import json
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer


def _load_id2label(variant_dir: Path) -> Dict[int, str]:
    labels_path = variant_dir / "labels.json"
    if labels_path.exists():
        with open(labels_path, "r", encoding="utf-8") as f:
            labels_data = json.load(f)
        if isinstance(labels_data, dict) and "id2label" in labels_data:
            return {int(k): str(v) for k, v in labels_data["id2label"].items()}
        if isinstance(labels_data, list):
            return {i: str(v) for i, v in enumerate(labels_data)}
        if isinstance(labels_data, dict) and labels_data:
            first_key = next(iter(labels_data.keys()))
            try:
                int(first_key)
                return {int(k): str(v) for k, v in labels_data.items()}
            except ValueError:
                return {int(v): str(k) for k, v in labels_data.items()}

    config_path = variant_dir / "config.json"
    if config_path.exists():
        with open(config_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        if isinstance(cfg, dict) and isinstance(cfg.get("id2label"), dict):
            return {int(k): str(v) for k, v in cfg["id2label"].items()}

    raise FileNotFoundError(f"No valid labels.json or config.json id2label found in {variant_dir}")


class AstrLinkGuardEngine:
    def __init__(self, model_dir: Path, variant: str = "int8", threads: int = 2):
        variant_dir = model_dir / variant
        if not variant_dir.exists():
            variant_dir = model_dir

        self.id2label = _load_id2label(variant_dir)

        self.tokenizer = Tokenizer.from_file(str(variant_dir / "tokenizer.json"))
        self.tokenizer.no_truncation()
        self.tokenizer.no_padding()

        onnx_candidates = [
            variant_dir / f"model_{variant}.onnx",
            variant_dir / "model.onnx",
            variant_dir / "model_fp16_static512.onnx",
        ]
        onnx_path = next((p for p in onnx_candidates if p.exists()), None)
        if onnx_path is None:
            raise FileNotFoundError(f"No ONNX model found in {variant_dir}")

        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = threads
        self.session = ort.InferenceSession(
            str(onnx_path), sess_options=sess_opts, providers=["CPUExecutionProvider"]
        )
        self.input_names = [inp.name for inp in self.session.get_inputs()]
        self.window_size = 510  # 512 with [CLS]/[SEP]
        self.stride = 128

    def _softmax(self, x: np.ndarray) -> np.ndarray:
        e = np.exp(x - np.max(x, axis=-1, keepdims=True))
        return e / np.sum(e, axis=-1, keepdims=True)

    def detect(self, text: str, threshold: float = 0.8) -> List[Dict[str, Any]]:
        if not text.strip():
            return []

        enc = self.tokenizer.encode(text, add_special_tokens=False)
        all_ids = enc.ids
        all_offsets = enc.offsets
        if not all_ids:
            return []

        cls_id = self.tokenizer.token_to_id("[CLS]") or 101
        sep_id = self.tokenizer.token_to_id("[SEP]") or 102

        spans: List[Dict[str, Any]] = []
        n = len(all_ids)
        step = max(1, self.window_size - self.stride)

        for start_tok in range(0, n, step):
            end_tok = min(n, start_tok + self.window_size)
            win_ids = [cls_id] + all_ids[start_tok:end_tok] + [sep_id]
            win_offsets = all_offsets[start_tok:end_tok]

            input_ids = np.array([win_ids], dtype=np.int64)
            attention_mask = np.ones_like(input_ids, dtype=np.int64)
            feed = {"input_ids": input_ids, "attention_mask": attention_mask}
            if "token_type_ids" in self.input_names:
                feed["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

            logits = self.session.run(None, feed)[0][0]  # (seq_len, num_labels)
            probs = self._softmax(logits[1:-1])  # strip [CLS] and [SEP]
            pred_ids = np.argmax(probs, axis=-1)
            pred_scores = np.max(probs, axis=-1)

            cur = None
            for idx, (pid, score) in enumerate(zip(pred_ids, pred_scores)):
                tag = self.id2label.get(int(pid), "O")
                off_start, off_end = win_offsets[idx]
                if off_start == off_end:
                    continue

                if tag.startswith("B-"):
                    if cur is not None:
                        spans.append(cur)
                    cur = {
                        "start": int(off_start),
                        "end": int(off_end),
                        "label": tag[2:],
                        "scores": [float(score)],
                    }
                elif tag.startswith("I-") and cur is not None and tag[2:] == cur["label"]:
                    cur["end"] = int(off_end)
                    cur["scores"].append(float(score))
                else:
                    if cur is not None:
                        spans.append(cur)
                        cur = None
            if cur is not None:
                spans.append(cur)

            if end_tok >= n:
                break

        # Finalize scores and filter by threshold
        results = []
        for sp in spans:
            avg_score = sum(sp["scores"]) / len(sp["scores"])
            if avg_score >= threshold:
                results.append(
                    {
                        "start": sp["start"],
                        "end": sp["end"],
                        "label": sp["label"],
                        "score": round(avg_score, 4),
                    }
                )
        return results


def main():
    parser = argparse.ArgumentParser(description="AstrLink Guard local ONNX HTTP worker")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--repo", default="QuantumNous/astrlink-guard")
    parser.add_argument("--variant", default="int8", choices=["int8", "fp32", "fp16"])
    parser.add_argument("--model-dir", default="", help="Local path to pre-downloaded model")
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()

    if args.model_dir:
        model_dir = Path(args.model_dir)
    else:
        from huggingface_hub import snapshot_download

        print(f"Downloading {args.repo} ({args.variant}) from Hugging Face...", flush=True)
        local_path = snapshot_download(
            repo_id=args.repo,
            allow_patterns=[f"{args.variant}/*"],
        )
        model_dir = Path(local_path)

    print(f"Loading AstrLink Guard from {model_dir} (variant={args.variant})...", flush=True)
    engine = AstrLinkGuardEngine(model_dir, variant=args.variant, threads=args.threads)

    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "model": args.repo, "variant": args.variant})
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/detect":
                self._send_json(404, {"error": "not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            try:
                req = json.loads(body.decode("utf-8"))
                text = req.get("text", "")
                threshold = float(req.get("threshold", 0.8))
                spans = engine.detect(text, threshold=threshold)
                self._send_json(200, {"spans": spans, "offset_unit": "rune"})
            except Exception as e:
                self._send_json(500, {"error": str(e)})

        def log_message(self, format, *a):
            pass  # Silence per-request stdout logs to avoid leaking metadata

    server = ThreadingHTTPServer((args.host, args.port), Handler)

    def _shutdown_handler(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    print(f"AstrLink Guard worker listening on http://{args.host}:{args.port}/detect", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
