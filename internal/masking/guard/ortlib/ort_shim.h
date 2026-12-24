#ifndef CPA_MASKING_ORT_SHIM_H
#define CPA_MASKING_ORT_SHIM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ort_session ort_session;

ort_session* cpa_ort_open(const char* lib_path, const char* model_path, int threads,
                          int expected_labels, char* err, int err_len);
void cpa_ort_close(ort_session* s);
int cpa_ort_num_labels(const ort_session* s);
int cpa_ort_run(ort_session* s, const int64_t* input_ids, const int64_t* attention_mask,
                const int64_t* token_type_ids, int batch, int seq, float* out_logits, int out_cap,
                char* err, int err_len);

#ifdef __cplusplus
}
#endif

#endif
