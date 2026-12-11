#include "native.h"
#include "_cgo_export.h"

static int masking_call(const char *method, const uint8_t *request,
                        size_t request_len, cliproxy_buffer *response) {
    return maskingPluginCall((char *)method, (uint8_t *)request, request_len, response);
}

void masking_set_api(cliproxy_plugin_api *api) {
    api->call = masking_call;
    api->free_buffer = maskingPluginFree;
    api->shutdown = maskingPluginShutdown;
}

int masking_host_call(const cliproxy_host_api *host, const char *method,
                      const uint8_t *request, size_t request_len, cliproxy_buffer *response) {
    return host->call(host->host_ctx, method, request, request_len, response);
}

void masking_host_free(const cliproxy_host_api *host, void *ptr, size_t len) {
    host->free_buffer(ptr, len);
}
