#include "ort_shim.h"
#ifdef _WIN32
#ifndef _Frees_ptr_opt_
#define _Frees_ptr_opt_
#endif
#ifndef _Frees_ptr_
#define _Frees_ptr_
#endif
#endif
#include "onnxruntime_c_api.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

struct ort_session {
  const OrtApi* api;
  OrtEnv* env;
  OrtSessionOptions* opts;
  OrtSession* session;
  OrtMemoryInfo* mem;
  OrtAllocator* alloc;

  void* lib;

  char* input_ids_name;
  char* attention_mask_name;
  char* token_type_ids_name;
  ONNXTensorElementDataType input_ids_type;
  ONNXTensorElementDataType attention_mask_type;
  ONNXTensorElementDataType token_type_ids_type;
  int has_attention_mask;
  int has_token_type_ids;

  char* output_name;
  int64_t num_labels;
};

static void set_err(char* err, int err_len, const char* fmt, ...) {
  if (!err || err_len <= 0) {
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, (size_t)err_len, fmt, ap);
  va_end(ap);
  err[err_len - 1] = '\0';
}

static char* dup_str(const char* s) {
  if (!s) {
    return NULL;
  }
  size_t n = strlen(s) + 1;
  char* p = (char*)malloc(n);
  if (p) {
    memcpy(p, s, n);
  }
  return p;
}

static void* load_library(const char* path) {
#ifdef _WIN32
  return (void*)LoadLibraryA(path);
#else
  return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

static void* load_symbol(void* lib, const char* name) {
#ifdef _WIN32
  return (void*)GetProcAddress((HMODULE)lib, name);
#else
  return dlsym(lib, name);
#endif
}

static int check_status(ort_session* s, OrtStatus* status, char* err, int err_len, const char* what) {
	if (!status) {
		return 0;
	}
	const char* msg = s->api->GetErrorMessage(status);
	set_err(err, err_len, "%s: %s", what, msg ? msg : "unknown error");
	s->api->ReleaseStatus(status);
	return -1;
}

static void ignore_status(ort_session* s, OrtStatus* status) {
	if (status) {
		s->api->ReleaseStatus(status);
	}
}

static int inspect_input(ort_session* s, size_t index, char** out_name,
                         ONNXTensorElementDataType* out_type, char* err, int err_len) {
  char* name = NULL;
  OrtStatus* st = s->api->SessionGetInputName(s->session, index, s->alloc, &name);
  if (check_status(s, st, err, err_len, "input name") != 0) {
    return -1;
  }
  OrtTypeInfo* type_info = NULL;
  st = s->api->SessionGetInputTypeInfo(s->session, index, &type_info);
  if (check_status(s, st, err, err_len, "input type") != 0) {
    if (name) {
      ignore_status(s, s->api->AllocatorFree(s->alloc, name));
    }
    return -1;
  }
  const OrtTensorTypeAndShapeInfo* tensor_info = NULL;
  st = s->api->CastTypeInfoToTensorInfo(type_info, &tensor_info);
  if (check_status(s, st, err, err_len, "input tensor info") != 0) {
    s->api->ReleaseTypeInfo(type_info);
    if (name) {
      ignore_status(s, s->api->AllocatorFree(s->alloc, name));
    }
    return -1;
  }
  ONNXTensorElementDataType elem_type = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
  if (tensor_info) {
    st = s->api->GetTensorElementType(tensor_info, &elem_type);
    if (check_status(s, st, err, err_len, "input element type") != 0) {
      s->api->ReleaseTypeInfo(type_info);
      ignore_status(s, s->api->AllocatorFree(s->alloc, name));
      return -1;
    }
  }
  *out_name = dup_str(name ? name : "");
  *out_type = elem_type;
  if (name) {
    ignore_status(s, s->api->AllocatorFree(s->alloc, name));
  }
  s->api->ReleaseTypeInfo(type_info);
  if (!*out_name) {
    set_err(err, err_len, "out of memory");
    return -1;
  }
  return 0;
}

static void cleanup_session(ort_session* s) {
  if (!s) {
    return;
  }
  if (s->api) {
    if (s->session) {
      s->api->ReleaseSession(s->session);
    }
    if (s->mem) {
      s->api->ReleaseMemoryInfo(s->mem);
    }
    if (s->opts) {
      s->api->ReleaseSessionOptions(s->opts);
    }
    if (s->env) {
      s->api->ReleaseEnv(s->env);
    }
  }
  free(s->input_ids_name);
  free(s->attention_mask_name);
  free(s->token_type_ids_name);
  free(s->output_name);
  free(s);
}

static int use_input(ort_session* s, const char* want, char* name, ONNXTensorElementDataType type,
                     char** slot_name, ONNXTensorElementDataType* slot_type, char* err, int err_len) {
  if (strcmp(name, want) != 0) {
    return 0;
  }
  if (*slot_name) {
    set_err(err, err_len, "duplicate model input: %s", name);
    return -1;
  }
  if (type != ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64 && type != ONNX_TENSOR_ELEMENT_DATA_TYPE_INT32) {
    set_err(err, err_len, "unsupported model input type for %s", name);
    return -1;
  }
  *slot_name = dup_str(name);
  if (!*slot_name) {
    set_err(err, err_len, "out of memory");
    return -1;
  }
  *slot_type = type;
  return 1;
}

ort_session* cpa_ort_open(const char* lib_path, const char* model_path, int threads,
                          int expected_labels, char* err, int err_len) {
  set_err(err, err_len, "");
  if (!lib_path || !*lib_path || !model_path || !*model_path) {
    set_err(err, err_len, "missing library or model path");
    return NULL;
  }
  ort_session* s = (ort_session*)calloc(1, sizeof(ort_session));
  if (!s) {
    set_err(err, err_len, "out of memory");
    return NULL;
  }
  s->lib = load_library(lib_path);
  if (!s->lib) {
    set_err(err, err_len, "load onnxruntime library failed: %s", lib_path);
    free(s);
    return NULL;
  }

  typedef const OrtApiBase*(ORT_API_CALL* GetApiBaseFn)(void);
  GetApiBaseFn get_api_base = (GetApiBaseFn)load_symbol(s->lib, "OrtGetApiBase");
  if (!get_api_base) {
    set_err(err, err_len, "OrtGetApiBase not found in %s", lib_path);
    free(s);
    return NULL;
  }
  const OrtApiBase* base = get_api_base();
  if (!base || !base->GetApi) {
    set_err(err, err_len, "invalid OrtApiBase");
    free(s);
    return NULL;
  }
  const OrtApi* api = NULL;
  for (uint32_t version = ORT_API_VERSION; version >= 12; --version) {
    api = base->GetApi(version);
    if (api) {
      break;
    }
  }
  if (!api) {
    set_err(err, err_len, "unsupported onnxruntime API version");
    free(s);
    return NULL;
  }
  s->api = api;

  if (check_status(s, api->CreateEnv(ORT_LOGGING_LEVEL_ERROR, "cpa-masking-guard", &s->env),
                   err, err_len, "create env") != 0) {
    cleanup_session(s);
    return NULL;
  }
  if (check_status(s, api->CreateSessionOptions(&s->opts), err, err_len, "create options") != 0) {
    cleanup_session(s);
    return NULL;
  }
  if (check_status(s, api->SetIntraOpNumThreads(s->opts, threads > 0 ? threads : 1),
                   err, err_len, "set threads") != 0) {
    cleanup_session(s);
    return NULL;
  }
  if (check_status(s, api->SetInterOpNumThreads(s->opts, 1), err, err_len, "set inter threads") != 0 ||
      check_status(s, api->SetSessionGraphOptimizationLevel(s->opts, ORT_ENABLE_ALL), err, err_len, "set graph optimization") != 0 ||
      check_status(s, api->SetSessionExecutionMode(s->opts, ORT_SEQUENTIAL), err, err_len, "set execution mode") != 0) {
    cleanup_session(s);
    return NULL;
  }

#ifdef _WIN32
  int wide_len = MultiByteToWideChar(CP_UTF8, 0, model_path, -1, NULL, 0);
  if (wide_len <= 0) {
    set_err(err, err_len, "invalid model path");
    cleanup_session(s);
    return NULL;
  }
  wchar_t* wide_path = (wchar_t*)malloc((size_t)wide_len * sizeof(wchar_t));
  if (!wide_path) {
    set_err(err, err_len, "out of memory");
    cleanup_session(s);
    return NULL;
  }
  MultiByteToWideChar(CP_UTF8, 0, model_path, -1, wide_path, wide_len);
  OrtStatus* session_status = api->CreateSession(s->env, wide_path, s->opts, &s->session);
  free(wide_path);
  if (check_status(s, session_status, err, err_len, "create session") != 0) {
    cleanup_session(s);
    return NULL;
  }
#else
  if (check_status(s, api->CreateSession(s->env, model_path, s->opts, &s->session),
                   err, err_len, "create session") != 0) {
    cleanup_session(s);
    return NULL;
  }
#endif

  if (check_status(s, api->GetAllocatorWithDefaultOptions(&s->alloc), err, err_len, "get allocator") != 0) {
    cleanup_session(s);
    return NULL;
  }
  if (check_status(s, api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &s->mem),
                   err, err_len, "create cpu memory info") != 0) {
    cleanup_session(s);
    return NULL;
  }

  size_t input_count = 0;
  if (check_status(s, api->SessionGetInputCount(s->session, &input_count), err, err_len, "input count") != 0) {
    cleanup_session(s);
    return NULL;
  }
  for (size_t i = 0; i < input_count; i++) {
    char* name = NULL;
    ONNXTensorElementDataType type = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
    if (inspect_input(s, i, &name, &type, err, err_len) != 0) {
      cleanup_session(s);
      return NULL;
    }
    int matched = use_input(s, "input_ids", name, type, &s->input_ids_name, &s->input_ids_type, err, err_len);
    if (matched == 0) {
      matched = use_input(s, "attention_mask", name, type, &s->attention_mask_name, &s->attention_mask_type, err, err_len);
    }
    if (matched == 0) {
      matched = use_input(s, "attention_mask_int32", name, type, &s->attention_mask_name, &s->attention_mask_type, err, err_len);
    }
    if (matched == 0) {
      matched = use_input(s, "token_type_ids", name, type, &s->token_type_ids_name, &s->token_type_ids_type, err, err_len);
    }
    if (matched < 0) {
      free(name);
      cleanup_session(s);
      return NULL;
    }
    if (matched == 0) {
      set_err(err, err_len, "unsupported model input: %s", name);
      free(name);
      cleanup_session(s);
      return NULL;
    }
    free(name);
  }
  if (!s->input_ids_name || !s->attention_mask_name) {
    set_err(err, err_len, "model missing input_ids or attention_mask");
    cleanup_session(s);
    return NULL;
  }
  s->has_attention_mask = 1;
  s->has_token_type_ids = s->token_type_ids_name != NULL;

  size_t output_count = 0;
  if (check_status(s, api->SessionGetOutputCount(s->session, &output_count), err, err_len, "output count") != 0 ||
      output_count == 0) {
    if (output_count == 0) {
      set_err(err, err_len, "model has no outputs");
    }
    cleanup_session(s);
    return NULL;
  }
  char* output_name = NULL;
  if (check_status(s, api->SessionGetOutputName(s->session, 0, s->alloc, &output_name),
                   err, err_len, "output name") != 0) {
    cleanup_session(s);
    return NULL;
  }
  s->output_name = dup_str(output_name);
  if (output_name) {
    ignore_status(s, api->AllocatorFree(s->alloc, output_name));
  }
  if (!s->output_name) {
    set_err(err, err_len, "out of memory");
    cleanup_session(s);
    return NULL;
  }
  OrtTypeInfo* output_type_info = NULL;
  if (check_status(s, api->SessionGetOutputTypeInfo(s->session, 0, &output_type_info),
                   err, err_len, "output type") != 0) {
    cleanup_session(s);
    return NULL;
  }
  const OrtTensorTypeAndShapeInfo* output_tensor = NULL;
  if (check_status(s, api->CastTypeInfoToTensorInfo(output_type_info, &output_tensor),
                   err, err_len, "output tensor info") != 0) {
    api->ReleaseTypeInfo(output_type_info);
    cleanup_session(s);
    return NULL;
  }
  ONNXTensorElementDataType output_elem = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
  if (output_tensor) {
    if (check_status(s, api->GetTensorElementType(output_tensor, &output_elem),
                     err, err_len, "output element type") != 0) {
      api->ReleaseTypeInfo(output_type_info);
      cleanup_session(s);
      return NULL;
    }
  }
  if (output_elem != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
    api->ReleaseTypeInfo(output_type_info);
    set_err(err, err_len, "model output is not float32");
    cleanup_session(s);
    return NULL;
  }
  size_t dims_count = 0;
  if (output_tensor) {
    if (check_status(s, api->GetDimensionsCount(output_tensor, &dims_count),
                     err, err_len, "output dimensions count") != 0) {
      api->ReleaseTypeInfo(output_type_info);
      cleanup_session(s);
      return NULL;
    }
  }
  int64_t labels = 0;
  if (dims_count >= 3) {
    int64_t dims[4] = {0, 0, 0, 0};
    if (dims_count > 4) {
      dims_count = 4;
    }
    if (check_status(s, api->GetDimensions(output_tensor, dims, dims_count),
                     err, err_len, "output dimensions") != 0) {
      api->ReleaseTypeInfo(output_type_info);
      cleanup_session(s);
      return NULL;
    }
    labels = dims[2] > 0 ? dims[2] : 0;
  }
  api->ReleaseTypeInfo(output_type_info);
  if (labels <= 0) {
    labels = expected_labels;
  }
  if (labels != expected_labels) {
    set_err(err, err_len, "model has %lld labels, expected %d", (long long)labels, expected_labels);
    cleanup_session(s);
    return NULL;
  }
  s->num_labels = labels;
  return s;
}

void cpa_ort_close(ort_session* s) {
  cleanup_session(s);
}

int cpa_ort_num_labels(const ort_session* s) {
  return s ? (int)s->num_labels : 0;
}

static int make_int_tensor(ort_session* s, ONNXTensorElementDataType type, const int64_t* src,
                           size_t elements, int64_t seq, int batch, OrtValue** out, int32_t** tmp,
                           char* err, int err_len) {
  int64_t shape[2] = {(int64_t)batch, seq};
  void* data = NULL;
  size_t bytes = 0;
  if (type == ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64) {
    data = (void*)src;
    bytes = elements * sizeof(int64_t);
  } else if (type == ONNX_TENSOR_ELEMENT_DATA_TYPE_INT32) {
    *tmp = (int32_t*)malloc(elements * sizeof(int32_t));
    if (!*tmp) {
      set_err(err, err_len, "out of memory");
      return -1;
    }
    for (size_t i = 0; i < elements; i++) {
      (*tmp)[i] = (int32_t)src[i];
    }
    data = (void*)*tmp;
    bytes = elements * sizeof(int32_t);
  } else {
    set_err(err, err_len, "unsupported input type");
    return -1;
  }
  if (check_status(s, s->api->CreateTensorWithDataAsOrtValue(s->mem, data, bytes, shape, 2, type, out),
                   err, err_len, "create tensor") != 0) {
    return -1;
  }
  return 0;
}

int cpa_ort_run(ort_session* s, const int64_t* input_ids, const int64_t* attention_mask,
                const int64_t* token_type_ids, int batch, int seq, float* out_logits, int out_cap,
                char* err, int err_len) {
  set_err(err, err_len, "");
  if (!s || batch <= 0 || seq <= 0) {
    set_err(err, err_len, "invalid session or shape");
    return -1;
  }
  size_t elements = (size_t)batch * (size_t)seq;
  size_t want = elements * (size_t)s->num_labels;
  if (want > (size_t)out_cap) {
    set_err(err, err_len, "output buffer too small");
    return -1;
  }

  const char* names[3];
  const OrtValue* values[3];
  OrtValue* owned[3] = {NULL, NULL, NULL};
  int32_t* tmp_ids = NULL;
  int32_t* tmp_mask = NULL;
  int32_t* tmp_types = NULL;
  size_t count = 0;
  int rc = -1;

  names[count] = s->input_ids_name;
  if (make_int_tensor(s, s->input_ids_type, input_ids, elements, seq, batch, &owned[count], &tmp_ids,
                      err, err_len) != 0) {
    goto cleanup;
  }
  values[count] = owned[count];
  count++;

  names[count] = s->attention_mask_name;
  if (make_int_tensor(s, s->attention_mask_type, attention_mask, elements, seq, batch, &owned[count], &tmp_mask,
                      err, err_len) != 0) {
    goto cleanup;
  }
  values[count] = owned[count];
  count++;

  if (s->has_token_type_ids) {
    names[count] = s->token_type_ids_name;
    if (make_int_tensor(s, s->token_type_ids_type, token_type_ids, elements, seq, batch, &owned[count], &tmp_types,
                        err, err_len) != 0) {
      goto cleanup;
    }
    values[count] = owned[count];
    count++;
  }

  OrtValue* output = NULL;
  const char* output_names[1] = {s->output_name};
  if (check_status(s, s->api->Run(s->session, NULL, names, values, count, output_names, 1, &output),
                   err, err_len, "run") != 0) {
    goto cleanup;
  }

  OrtTensorTypeAndShapeInfo* info = NULL;
  if (check_status(s, s->api->GetTensorTypeAndShape(output, &info), err, err_len, "output shape") != 0) {
    s->api->ReleaseValue(output);
    goto cleanup;
  }
  ONNXTensorElementDataType elem_type = ONNX_TENSOR_ELEMENT_DATA_TYPE_UNDEFINED;
  if (check_status(s, s->api->GetTensorElementType(info, &elem_type), err, err_len, "output elem") != 0) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    goto cleanup;
  }
  if (elem_type != ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    set_err(err, err_len, "model output is not float32");
    goto cleanup;
  }
  size_t dims_count = 0;
  if (check_status(s, s->api->GetDimensionsCount(info, &dims_count), err, err_len, "output dims") != 0) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    goto cleanup;
  }
  int64_t dims[4] = {0, 0, 0, 0};
  if (dims_count > 4) {
    dims_count = 4;
  }
  if (check_status(s, s->api->GetDimensions(info, dims, dims_count), err, err_len, "output dims values") != 0) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    goto cleanup;
  }
  if (dims_count != 3 || dims[0] != batch || dims[1] != seq || dims[2] != s->num_labels) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    set_err(err, err_len, "unexpected output shape");
    goto cleanup;
  }
  void* data = NULL;
  if (check_status(s, s->api->GetTensorMutableData(output, &data), err, err_len, "output data") != 0) {
    s->api->ReleaseTensorTypeAndShapeInfo(info);
    s->api->ReleaseValue(output);
    goto cleanup;
  }
  memcpy(out_logits, data, want * sizeof(float));
  s->api->ReleaseTensorTypeAndShapeInfo(info);
  s->api->ReleaseValue(output);
  rc = 0;

cleanup:
  for (size_t i = 0; i < 3; i++) {
    if (owned[i]) {
      s->api->ReleaseValue(owned[i]);
    }
  }
  free(tmp_ids);
  free(tmp_mask);
  free(tmp_types);
  return rc;
}
