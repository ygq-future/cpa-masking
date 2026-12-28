package masking

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func toolService(t *testing.T) *Service {
	t.Helper()
	cfg := DefaultConfig()
	cfg.RedactWords = []string{"Nightjar"}
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

func TestToolHistoryRemasked(t *testing.T) {
	svc := toolService(t)
	const original = "invented-opaque-value"
	ph := svc.vault.Mask("TOKEN", original)
	for name, body := range map[string]string{
		"claude":        `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"stable","input":{"items":[{"command":"run %s Nightjar"}]}}]}]}`,
		"chat":          `{"messages":[{"role":"assistant","tool_calls":[{"id":"stable","function":{"arguments":"{\"cmd\":\"%s Nightjar\"}"}}]}]}`,
		"responses":     `{"input":[{"type":"function_call","call_id":"stable","arguments":"{\"cmd\":\"%s Nightjar\"}"}]}`,
		"gemini":        `{"contents":[{"parts":[{"functionCall":{"name":"stable","args":{"nested":["%s Nightjar"]}}}]}]}`,
		"gemini-result": `{"request":{"contents":[{"parts":[{"functionResponse":{"name":"stable","response":{"text":"%s Nightjar"}}}]}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, before := range []bool{true, false} {
				req := RequestInterceptRequest{RequestID: name, Body: fmt.Appendf(nil, body, original)}
				res, err := svc.InterceptRequest(t.Context(), req, before)
				if err != nil {
					t.Fatal(err)
				}
				got := string(res.Body)
				if !json.Valid(res.Body) || strings.Contains(got, original) || strings.Contains(got, "Nightjar") || !strings.Contains(got, ph) || !strings.Contains(got, "stable") {
					t.Fatal("tool data was not safely remasked")
				}
				req.Body = res.Body
				again, err := svc.InterceptRequest(t.Context(), req, false)
				if err != nil || len(again.Body) != 0 {
					t.Fatal("second pass changed masked data")
				}
			}
		})
	}
}

func TestSignedThinkingNotRestored(t *testing.T) {
	svc := toolService(t)
	ph := svc.vault.Mask("WORD", "Nightjar")
	chunk := []byte(`data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"` + ph + `"}}` + "\n\n")
	if _, n, changed := svc.restoreSSEChunk(&streamRestoreState{}, chunk); changed || n != 0 {
		t.Fatal("thinking delta changed")
	}
	raw := []byte(`{"content":[{"type":"thinking","thinking":"` + ph + `"},{"type":"text","text":"` + ph + `"}]}`)
	out, n := svc.vault.RestoreJSONRaw(raw)
	if n != 1 || !strings.Contains(string(out), `"thinking":"`+ph+`"`) {
		t.Fatal("signed thinking changed in full response")
	}
}

func TestToolJSONRoundTrip(t *testing.T) {
	svc := toolService(t)
	original := "invented\n\"line\"\\end"
	ph := svc.vault.Mask("KEY", original)
	st := &streamRestoreState{}
	var args string
	for _, fragment := range []string{`{"key":"` + ph[:6], ph[6:] + `"}`} {
		chunk, err := json.Marshal(map[string]any{"delta": map[string]string{"type": "input_json_delta", "partial_json": fragment}})
		if err != nil {
			t.Fatal(err)
		}
		out, _, _ := svc.restoreSSEChunk(st, chunk)
		var event struct {
			Delta struct {
				Partial string `json:"partial_json"`
			}
		}
		if err := json.Unmarshal(out, &event); err != nil {
			t.Fatal(err)
		}
		args += event.Delta.Partial
	}
	var inner map[string]string
	if json.Unmarshal([]byte(args), &inner) != nil || inner["key"] != original {
		t.Fatal("invalid restored inner JSON")
	}
	quoted, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	req := RequestInterceptRequest{Body: []byte(`{"input":[{"type":"function_call","arguments":` + string(quoted) + `}]}`)}
	res, err := svc.InterceptRequest(t.Context(), req, true)
	if err != nil || !strings.Contains(string(res.Body), ph) {
		t.Fatal("escaped original was not remasked")
	}
}

func TestClaudeFlushTrailingBrace(t *testing.T) {
	svc := toolService(t)
	st := &streamRestoreState{}
	first := []byte(`data: {"index":1,"delta":{"type":"text_delta","text":"end{"}}` + "\n\n")
	svc.restoreSSEChunk(st, first)
	stop := "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n"
	out, _, changed := svc.restoreSSEChunk(st, []byte(stop))
	if !changed || !strings.HasSuffix(string(out), stop) || !strings.Contains(string(out), `"text":"{"`) || len(st.pending) != 0 {
		t.Fatal("missing final text delta before stop")
	}
}

func TestToolHistoryPolicy(t *testing.T) {
	for _, action := range []ActionPolicy{ActionWarn, ActionBlock} {
		t.Run(string(action), func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Action = action
			cfg.RedactWords = nil
			svc, err := NewService(cfg, "", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			svc.vault.Mask("TOKEN", "Nightjar")
			res, err := svc.InterceptRequest(t.Context(), RequestInterceptRequest{Body: []byte(`{"messages":[{"content":[{"type":"tool_use","input":{"cmd":"Nightjar"}}]}]}`)}, true)
			if action == ActionWarn && svc.StatsSnapshot().WarnedRequests != 1 {
				t.Fatal("vault-only match was not recorded")
			}
			if err != nil || res.Terminate != (action == ActionBlock) || len(res.Body) != 0 {
				t.Fatal("tool policy not applied")
			}
		})
	}
}

// Reproduce ygq-future/cpa-masking#1 through the public hooks: mask a user
// message, restore the model's tool call, then replay it in the next request.
func TestClaudeToolReplay(t *testing.T) {
	svc := toolService(t)
	ctx := t.Context()
	first, err := svc.InterceptRequest(ctx, RequestInterceptRequest{RequestID: "one", Body: []byte(`{"messages":[{"role":"user","content":"use Nightjar"}]}`)}, true)
	if err != nil {
		t.Fatal(err)
	}
	ph := placeholderLooseRe.FindString(string(first.Body))
	if ph == "" {
		t.Fatal("first message not masked")
	}
	chunk := []byte(`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"login ` + ph + `\"}"}}` + "\n\n")
	restored, err := svc.InterceptStreamChunk(ctx, StreamChunkInterceptRequest{RequestID: "one", Body: chunk})
	if err != nil {
		t.Fatal(err)
	}
	var event struct {
		Delta struct {
			Input string `json:"partial_json"`
		}
	}
	if json.Unmarshal([]byte(strings.TrimPrefix(string(restored.Body), "data: ")), &event) != nil || event.Delta.Input != `{"command":"login Nightjar"}` {
		t.Fatal("local tool did not receive original")
	}
	svc.HandleRequestComplete(RequestCompletion{RequestID: "one"})
	req := RequestInterceptRequest{RequestID: "two", Body: []byte(`{"messages":[{"role":"user","content":"use Nightjar"},{"role":"assistant","content":[{"type":"tool_use","input":` + event.Delta.Input + `}]}]}`)}
	for _, before := range []bool{true, false} {
		res, err := svc.InterceptRequest(ctx, req, before)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Body) > 0 {
			req.Body = res.Body
		}
		if strings.Contains(string(req.Body), "Nightjar") || strings.Count(string(req.Body), ph) != 2 {
			t.Fatal("replayed tool input disclosed the original")
		}
	}
}

func TestToolArgumentsStayLocal(t *testing.T) {
	var control, disclosed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req guardDetectRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if req.Text == "ordinary message" {
			control.Store(true)
		}
		if strings.Contains(req.Text, "opaque-value") {
			disclosed.Store(true)
		}
		_ = json.NewEncoder(w).Encode(guardDetectResponse{})
	}))
	defer srv.Close()
	cfg := DefaultConfig()
	cfg.AstrLinkGuard.Enabled = true
	cfg.AstrLinkGuard.ExternalEnabled = true
	cfg.AstrLinkGuard.Endpoint = srv.URL
	svc, err := NewService(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	ph := svc.vault.Mask("TOKEN", "opaque-value")
	body := []byte(`{"messages":[{"role":"user","content":"ordinary message"},{"role":"assistant","content":[{"type":"tool_use","input":{"cmd":"run opaque-value"}}]}]}`)
	res, err := svc.InterceptRequest(t.Context(), RequestInterceptRequest{Body: body}, true)
	if err != nil || !control.Load() || disclosed.Load() || strings.Count(string(res.Body), ph) != 1 {
		t.Fatal("external Guard must receive the control message but not the replayed tool secret")
	}
}

func TestStructuredToolRestore(t *testing.T) {
	v := NewVault("", 10)
	original := "Line\nTwo"
	ph := v.Mask("TOKEN", original)
	raw := strings.ReplaceAll(`{"content":[{"type":"tool_use","input":{"arguments":"PH","partial_json":"PH","nested":{"type":"thinking","name":"PH"},"other":{"thought":true,"name":"PH"}}}]}`, "PH", ph)
	out, n := v.RestoreJSONRaw([]byte(raw))
	if n != 4 || strings.Count(string(out), `"Line\nTwo"`) != 4 {
		t.Fatal("ordinary application keys acquired protocol semantics")
	}
	for _, encoded := range []string{`{"type":"response.function_call_arguments.done","arguments":"{\"a\":\"PH\"}"}`, `{"choices":[{"message":{"tool_calls":[{"function":{"arguments":"{\"a\":\"PH\"}"}}]}}]}`} {
		restored, n := v.RestoreJSONRaw([]byte(strings.ReplaceAll(encoded, "PH", ph)))
		if n != 1 || !strings.Contains(string(restored), `Line\\nTwo`) {
			t.Fatal("serialized arguments not escaped")
		}
	}
}

func TestInterleavedChatTools(t *testing.T) {
	svc := toolService(t)
	st := &streamRestoreState{}
	for _, step := range []struct {
		choice, tool int
		value        string
		first        bool
	}{{0, 1, "alpha", true}, {0, 0, "beta", true}, {1, 1, "gamma", true}, {0, 1, "alpha", false}, {1, 1, "gamma", false}, {0, 0, "beta", false}} {
		ph := svc.vault.Mask("KEY", step.value)
		part := ph[9:]
		if step.first {
			part = ph[:9]
		}
		chunk := fmt.Appendf(nil, `{"choices":[{"index":%d,"delta":{"tool_calls":[{"index":%d,"function":{"arguments":"%s"}}]}}]}`, step.choice, step.tool, part)
		out, n, _ := svc.restoreSSEChunk(st, chunk)
		if !step.first && (n != 1 || !strings.Contains(string(out), step.value)) {
			t.Fatal("tool stream slots crossed")
		}
	}
}

func TestBareClaudeStop(t *testing.T) {
	svc := toolService(t)
	for _, sep := range []string{"\n", "\r\n"} {
		st := &streamRestoreState{}
		first, _, _ := svc.restoreSSEChunk(st, []byte(`{"index":2,"delta":{"type":"text_delta","text":"end{"}}`+sep))
		stop := `{"index":2,"type":"content_block_stop"}`
		out, _, _ := svc.restoreSSEChunk(st, []byte(stop+sep))
		lines := strings.Split(string(first)+string(out), "\n")
		if len(lines) != 4 || !strings.HasSuffix(string(first), sep) || strings.TrimSpace(lines[2]) != stop || !strings.Contains(lines[0], `"text":"end"`) || !strings.Contains(lines[1], `"text":"{"`) || len(st.pending) != 0 {
			t.Fatal("bare stop lost trailing text or record boundary")
		}
		for _, line := range lines[:3] {
			if !json.Valid([]byte(line)) {
				t.Fatal("invalid bare record")
			}
		}
	}
}

func TestClaudeStopEventFraming(t *testing.T) {
	svc := toolService(t)
	svc.vault.Mask("TOKEN", "example")
	const first = "event: content_block_delta\ndata: " + `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"end{"}}` + "\n\n"
	const data = `data: {"type":"content_block_stop","index":1}` + "\n\n"
	const header = "event: content_block_stop\n"
	for i, parts := range [][]string{{first, header + ": comment\n" + data}, {first, header + "id: 42\n" + data}, {first, header, data}, {first + "id: 42\n" + header, ": comment\n", data}, {first + header + data}} {
		var stream strings.Builder
		for j, part := range parts {
			res, err := svc.InterceptStreamChunk(t.Context(), StreamChunkInterceptRequest{RequestID: fmt.Sprint(i), ChunkIndex: j, Body: []byte(part)})
			if err != nil {
				t.Fatal(err)
			}
			if res.DropChunk {
				continue
			}
			if len(res.Body) > 0 {
				stream.Write(res.Body)
			} else {
				stream.WriteString(part)
			}
		}
		events := strings.Split(stream.String(), "\n\n")
		if len(events) != 4 || events[3] != "" || events[2]+"\n\n" != strings.TrimPrefix(strings.Join(parts, ""), first) {
			t.Fatalf("case %d: stop framing changed", i)
		}
		for j, name := range []string{"content_block_delta", "content_block_delta", "content_block_stop"} {
			if strings.Count(events[j], "event:") != 1 || !strings.Contains(events[j], "event: "+name+"\n") {
				t.Fatalf("case %d event %d: wrong event name", i, j)
			}
		}
		if !strings.Contains(events[0], `"text":"end"`) || !strings.Contains(events[1], `"text":"{"`) {
			t.Fatal("wrong text order")
		}
	}
}
