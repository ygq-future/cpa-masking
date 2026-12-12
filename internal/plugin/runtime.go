// Package plugin implements CPA's registration, management, interception, and lifecycle RPC boundary.
package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"

	cpamasking "cpa-masking"
	"cpa-masking/internal/masking"
)

const (
	// ABIVersion tracks the native C ABI shape.
	ABIVersion = 1
	// SchemaVersion tracks the RPC JSON contract exchanged at plugin.register.
	SchemaVersion = 6
	// Name is the default plugin ID.
	Name = masking.PluginID
	// MaxRPCPayload caps single RPC frame allocations at 64 MiB.
	MaxRPCPayload = 64 << 20
)

type metadata struct {
	Name             string
	Version          string
	Author           string
	GitHubRepository string
	ConfigFields     []masking.ConfigField `json:"ConfigFields,omitempty"`
}

type registration struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      metadata     `json:"metadata"`
	Capabilities  capabilities `json:"capabilities"`
}

type capabilities struct {
	RequestInterceptor        bool `json:"request_interceptor"`
	RequestLifecyclePlugin    bool `json:"request_lifecycle_plugin"`
	ResponseInterceptor       bool `json:"response_interceptor"`
	ResponseStreamInterceptor bool `json:"response_stream_interceptor"`
	ManagementAPI             bool `json:"management_api"`
}

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	PluginDir     string `json:"plugin_dir,omitempty"`
	SchemaVersion uint32 `json:"schema_version"`
}

type managementRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type resourceRoute struct {
	Path        string `json:"path"`
	Menu        string `json:"menu"`
	Description string `json:"description"`
}

type managementRequest struct {
	Method         string
	Path           string
	Headers        map[string][]string
	Query          map[string][]string
	Body           []byte
	HostCallbackID string `json:"host_callback_id"`
}

type managementResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

type rpcError struct {
	Code       string `json:"code"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

type envelope struct {
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *rpcError `json:"error,omitempty"`
}

// Runtime owns a native plugin instance and serializes lifecycle transitions.
type Runtime struct {
	mu          sync.Mutex
	lifecycleMu sync.Mutex
	active      sync.WaitGroup
	call        func(string, []byte) ([]byte, error)
	service     *masking.Service
	ctx         context.Context
	cancel      context.CancelFunc
	registered  bool
	quiesced    bool
}

// NewWithHost creates a Runtime bound to the CPA host callback trampoline.
func NewWithHost(call func(string, []byte) ([]byte, error)) *Runtime {
	ctx, cancel := context.WithCancel(context.Background())
	return &Runtime{
		call:   call,
		ctx:    ctx,
		cancel: cancel,
	}
}

// Handle dispatches one CPA RPC method call and returns a JSON-encoded Envelope.
func (r *Runtime) Handle(method string, raw []byte) []byte {
	switch method {
	case "plugin.register", "plugin.reconfigure", "plugin.quiesce", "plugin.shutdown":
		return r.handleLifecycle(method, raw)
	}

	r.mu.Lock()
	if !r.registered {
		r.mu.Unlock()
		return Failure("not_registered", "plugin.register must succeed first", 409)
	}
	if r.quiesced {
		r.mu.Unlock()
		return Failure("plugin_quiesced", "plugin is quiesced", 503)
	}
	svc := r.service
	baseCtx := r.ctx
	r.active.Add(1)
	r.mu.Unlock()
	defer r.active.Done()

	switch method {
	case "request.intercept_before":
		return r.handleRequestIntercept(baseCtx, svc, raw, true)
	case "request.intercept_after":
		return r.handleRequestIntercept(baseCtx, svc, raw, false)
	case "response.intercept_after":
		var req masking.ResponseInterceptRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return Failure("invalid_request", err.Error(), 400)
		}
		res, err := svc.InterceptResponse(baseCtx, req)
		if err != nil {
			return Failure("response_intercept_failed", err.Error(), 500)
		}
		return success(res)
	case "response.intercept_stream_chunk":
		var req masking.StreamChunkInterceptRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return Failure("invalid_request", err.Error(), 400)
		}
		res, err := svc.InterceptStreamChunk(baseCtx, req)
		if err != nil {
			return Failure("stream_intercept_failed", err.Error(), 500)
		}
		return success(res)
	case "request.complete":
		var req masking.RequestCompletion
		if err := json.Unmarshal(raw, &req); err == nil {
			svc.HandleRequestComplete(req)
		}
		return success(struct{}{})
	case "management.register":
		var req struct {
			BasePath string
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				return Failure("invalid_request", err.Error(), 400)
			}
		}
		if req.BasePath != "" && req.BasePath != "/v0/management" {
			return Failure("invalid_request", "BasePath must be /v0/management", 400)
		}
		return success(struct {
			Routes    []managementRoute `json:"routes"`
			Resources []resourceRoute   `json:"resources"`
		}{
			Routes: []managementRoute{
				{Method: http.MethodGet, Path: masking.MgmtBase + "/status"},
				{Method: http.MethodGet, Path: masking.MgmtBase + "/dashboard"},
				{Method: http.MethodGet, Path: masking.MgmtBase + "/settings"},
				{Method: http.MethodPut, Path: masking.MgmtBase + "/settings"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/preview"},
				{Method: http.MethodGet, Path: masking.MgmtBase + "/history"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/history/clear"},
				{Method: http.MethodGet, Path: masking.MgmtBase + "/guard/status"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/guard/download"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/guard/download/cancel"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/guard/model/delete"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/guard/health"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/stats/reset"},
				{Method: http.MethodPost, Path: masking.MgmtBase + "/vault/clear"},
			},
			Resources: []resourceRoute{
				{
					Path:        masking.PanelResourcePath,
					Menu:        "隐私脱敏",
					Description: "Magpie 风格脱敏规则、实时试一试预览、AstrLink Guard 与命中统计面板",
				},
			},
		})
	case "management.handle":
		var req managementRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return Failure("invalid_request", err.Error(), 400)
		}
		values := url.Values{}
		for k, vs := range req.Query {
			for _, v := range vs {
				values.Add(k, v)
			}
		}
		res, err := svc.HandleManagement(baseCtx, req.Method, req.Path, values, req.Body, cpamasking.Version())
		if err != nil {
			var mgmtErr *masking.ManagementError
			if errors.As(err, &mgmtErr) {
				return Failure(mgmtErr.Code, mgmtErr.Message, mgmtErr.HTTPStatus)
			}
			return Failure("management_failed", err.Error(), 500)
		}
		return success(managementResponse{
			StatusCode: res.StatusCode,
			Headers:    res.Headers,
			Body:       res.Body,
		})
	default:
		return Failure("method_not_found", fmt.Sprintf("unsupported method %q", method), 404)
	}
}

func (r *Runtime) handleRequestIntercept(ctx context.Context, svc *masking.Service, raw []byte, countTotal bool) []byte {
	var req masking.RequestInterceptRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return Failure("invalid_request", err.Error(), 400)
	}
	res, err := svc.InterceptRequest(ctx, req, countTotal)
	if err != nil {
		return Failure("intercept_failed", err.Error(), 500)
	}
	return success(res)
}

func (r *Runtime) handleLifecycle(method string, raw []byte) []byte {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()

	switch method {
	case "plugin.register":
		svc, err := r.applyLifecycleConfig(raw, false)
		if err != nil {
			return Failure("invalid_config", err.Error(), 400)
		}
		r.mu.Lock()
		if r.ctx.Err() != nil {
			r.ctx, r.cancel = context.WithCancel(context.Background())
		}
		r.service = svc
		r.registered = true
		r.quiesced = false
		r.mu.Unlock()

		return success(registrationResult())

	case "plugin.reconfigure":
		svc, err := r.applyLifecycleConfig(raw, true)
		if err != nil {
			r.logFn()("error", fmt.Sprintf("cpa-masking rejected new config, keeping previous config: %v", err))
			return Failure("invalid_config", err.Error(), 400)
		}
		r.mu.Lock()
		r.service = svc
		r.mu.Unlock()
		return success(registrationResult())

	case "plugin.quiesce":
		r.mu.Lock()
		r.quiesced = true
		cancel := r.cancel
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		r.active.Wait()
		return success(struct{}{})

	case "plugin.shutdown":
		r.Shutdown()
		return success(struct{}{})

	default:
		return Failure("method_not_found", fmt.Sprintf("unsupported lifecycle method %q", method), 404)
	}
}

func (r *Runtime) applyLifecycleConfig(raw []byte, isReconfigure bool) (*masking.Service, error) {
	var lr lifecycleRequest
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &lr); err != nil {
			return nil, err
		}
	}
	dataDir, sectionYAML, hasExplicitFields, err := masking.ExtractPluginConfigYAML(lr.ConfigYAML)
	if err != nil {
		return nil, err
	}
	if dataDir == "" {
		dataDir = masking.DefaultDataDir
	}

	r.mu.Lock()
	svc := r.service
	r.mu.Unlock()

	var cfg masking.Config
	if hasExplicitFields {
		parsed, parseErr := masking.ParseConfig(sectionYAML)
		if parseErr != nil {
			return nil, parseErr
		}
		cfg = parsed
	} else if svc != nil && (dataDir == svc.DataDir() || !isReconfigure) {
		cfg = svc.Config()
	} else {
		loaded, _, exists, loadErr := masking.LoadConfigFile(masking.ConfigFilePath(dataDir))
		if loadErr != nil {
			r.logFn()("warn", fmt.Sprintf("cpa-masking failed to load %s, using defaults: %v", masking.ConfigFilePath(dataDir), loadErr))
			cfg = masking.DefaultConfig()
		} else if exists {
			cfg = loaded
		} else {
			cfg = masking.DefaultConfig()
		}
	}

	if svc == nil {
		return masking.NewServiceWithDataDir(cfg, lr.PluginDir, dataDir, r.logFn())
	}
	if err := svc.ReconfigureWithDataDir(cfg, lr.PluginDir, dataDir); err != nil {
		return nil, err
	}
	return svc, nil
}

// Shutdown cancels in-flight operations, stops managed background workers, and flushes pending stats.
func (r *Runtime) Shutdown() {
	r.mu.Lock()
	r.quiesced = true
	r.registered = false
	cancel := r.cancel
	svc := r.service
	r.service = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.active.Wait()
	if svc != nil {
		svc.Close()
	}
}

func (r *Runtime) logFn() func(level, msg string) {
	return func(level, msg string) {
		if r.call == nil {
			return
		}
		payload, err := json.Marshal(map[string]string{
			"level":   level,
			"message": msg,
		})
		if err != nil {
			return
		}
		_, _ = r.call("host.log", payload)
	}
}

func registrationResult() registration {
	return registration{
		SchemaVersion: SchemaVersion,
		Metadata: metadata{
			Name:             Name,
			Version:          cpamasking.Version(),
			Author:           "cpa-masking",
			GitHubRepository: "https://github.com/cpa-masking/cpa-masking",
			ConfigFields:     masking.ConfigFields(),
		},
		Capabilities: capabilities{
			RequestInterceptor:        true,
			RequestLifecyclePlugin:    true,
			ResponseInterceptor:       true,
			ResponseStreamInterceptor: true,
			ManagementAPI:             true,
		},
	}
}

func success(result any) []byte {
	data, err := json.Marshal(envelope{OK: true, Result: result})
	if err != nil {
		return Failure("internal_error", err.Error(), 500)
	}
	return data
}

// Failure serializes a CPA RPC error envelope.
func Failure(code, message string, httpStatus int) []byte {
	data, err := json.Marshal(envelope{
		OK: false,
		Error: &rpcError{
			Code:       code,
			Message:    message,
			HTTPStatus: httpStatus,
		},
	})
	if err != nil {
		return []byte(`{"ok":false,"error":{"code":"internal_error","message":"marshal error","http_status":500}}`)
	}
	return data
}
