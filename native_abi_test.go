//go:build cgo

package cpamasking_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeABI(t *testing.T) {
	libPath := strings.TrimSpace(os.Getenv("MASKING_TEST_LIBRARY"))
	if libPath == "" {
		ext := map[string]string{"windows": ".dll", "darwin": ".dylib"}[runtime.GOOS]
		if ext == "" {
			ext = ".so"
		}
		libPath = filepath.Join(t.TempDir(), "cpa-masking"+ext)
		buildCmd := exec.Command("go", "build", "-trimpath", "-buildmode=c-shared", "-o", libPath, "./cmd/cpa-masking")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("build c-shared failed: %v\n%s", err, string(out))
		}
	}

	probeSrc := filepath.Join(t.TempDir(), "probe.c")
	probeBin := filepath.Join(t.TempDir(), "probe")
	if runtime.GOOS == "windows" {
		probeBin += ".exe"
	}

	const probeCode = `#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
typedef HMODULE lib_handle;
static lib_handle load_lib(const char* p) { return LoadLibraryA(p); }
static void* load_sym(lib_handle h, const char* s) { return (void*)GetProcAddress(h, s); }
static void close_lib(lib_handle h) { FreeLibrary(h); }
#else
#include <dlfcn.h>
typedef void* lib_handle;
static lib_handle load_lib(const char* p) { return dlopen(p, RTLD_NOW); }
static void* load_sym(lib_handle h, const char* s) { return dlsym(h, s); }
static void close_lib(lib_handle h) { dlclose(h); }
#endif

typedef struct {
    void* ptr;
    size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);
typedef struct {
    uint32_t abi_version;
    void* host_ctx;
    cliproxy_host_call_fn call;
    cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);
typedef struct {
    uint32_t abi_version;
    cliproxy_plugin_call_fn call;
    cliproxy_plugin_free_fn free_buffer;
    cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

typedef int (*init_fn)(const cliproxy_host_api*, cliproxy_plugin_api*);

static int host_call(void* ctx, const char* method, const uint8_t* req, size_t req_len, cliproxy_buffer* resp) {
    (void)ctx; (void)method; (void)req; (void)req_len;
    const char* ok = "{\"ok\":true,\"result\":{}}";
    size_t n = strlen(ok);
    resp->ptr = malloc(n);
    memcpy(resp->ptr, ok, n);
    resp->len = n;
    return 0;
}

static void host_free(void* ptr, size_t len) {
    (void)len;
    free(ptr);
}

static int call_rpc(cliproxy_plugin_api* api, const char* method, const char* payload, const char* must_contain) {
    cliproxy_buffer buf = {NULL, 0};
    int rc = api->call(method, (const uint8_t*)payload, strlen(payload), &buf);
    if (rc != 0 || buf.ptr == NULL || buf.len == 0) {
        fprintf(stderr, "rpc %s failed rc=%d\n", method, rc);
        if (buf.ptr) api->free_buffer(buf.ptr, buf.len);
        return 1;
    }
    char* str = malloc(buf.len + 1);
    memcpy(str, buf.ptr, buf.len);
    str[buf.len] = '\0';
    api->free_buffer(buf.ptr, buf.len);
    int missing = strstr(str, must_contain) == NULL;
    if (missing) {
        fprintf(stderr, "rpc %s response missing %s:\n%s\n", method, must_contain, str);
    }
    free(str);
    return missing ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc < 2) return 2;
    lib_handle h = load_lib(argv[1]);
    if (!h) { fprintf(stderr, "failed to load library\n"); return 3; }
    init_fn init = (init_fn)load_sym(h, "cliproxy_plugin_init");
    if (!init) { fprintf(stderr, "missing cliproxy_plugin_init\n"); return 4; }

    cliproxy_host_api host = {1, NULL, host_call, host_free};
    cliproxy_plugin_api api = {0, NULL, NULL, NULL};
    int rc = init(&host, &api);
    if (rc != 0 || api.abi_version != 1 || !api.call || !api.free_buffer || !api.shutdown) {
        fprintf(stderr, "init failed rc=%d\n", rc);
        return 5;
    }

    if (call_rpc(&api, "plugin.register", "{\"config_yaml\":\"\"}", "\"management_api\":true")) return 6;
    if (call_rpc(&api, "management.register", "{\"BasePath\":\"/v0/management\"}", "\"/panel\"")) return 7;
    if (call_rpc(&api, "management.handle", "{\"Method\":\"GET\",\"Path\":\"/v0/resource/plugins/cpa-masking/panel\"}", "\"StatusCode\":200")) return 8;
    if (call_rpc(&api, "management.handle", "{\"Method\":\"GET\",\"Path\":\"/v0/resource/plugins/cpa-masking/panel\"}", "\"text/html; charset=utf-8\"")) return 9;
    if (call_rpc(&api, "management.handle", "{\"Method\":\"GET\",\"Path\":\"/v0/resource/plugins/cpa-masking/panel\"}", "PCFkb2N0eXBlIGh0bWw+")) return 10;
    if (call_rpc(&api, "plugin.shutdown", "{}", "\"ok\":true")) return 11;

    api.shutdown();
    close_lib(h);
    return 0;
}
`
	if err := os.WriteFile(probeSrc, []byte(probeCode), 0o600); err != nil {
		t.Fatal(err)
	}

	cc := strings.TrimSpace(os.Getenv("CC"))
	if cc == "" {
		cc = "gcc"
	}
	args := []string{"-Wall", "-Wextra", "-Werror", probeSrc, "-o", probeBin}
	if runtime.GOOS == "linux" {
		args = append(args, "-ldl")
	}
	compileCmd := exec.Command(cc, args...)
	if out, err := compileCmd.CombinedOutput(); err != nil {
		t.Fatalf("compile C ABI probe failed (%s %s): %v\n%s", cc, strings.Join(args, " "), err, string(out))
	}

	runCmd := exec.Command(probeBin, libPath)
	runCmd.Dir = t.TempDir()
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("C ABI probe failed for %s: %v\n%s", libPath, err, string(out))
	}
	_ = fmt.Sprintf("verified %s", libPath)
}
