#ifndef SRUNFUSION_CORE_H
#define SRUNFUSION_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SrunFusionHandle SrunFusionHandle;

/* Create/destroy background engine runtime. Passing NULL uses standard ~/Library/Application Support/SrunFusion. */
SrunFusionHandle *sf_runtime_new(const char *data_dir_utf8);
void sf_runtime_free(SrunFusionHandle *handle);

/* Free any heap-allocated UTF-8 JSON/text string returned by sf_* APIs. */
void sf_free_string(char *ptr);

/* Return immutable static version string (do not free). */
const char *sf_version(void);

/* Return full UI snapshot as heap-allocated UTF-8 JSON (caller must free via sf_free_string). */
char *sf_get_snapshot_json(SrunFusionHandle *handle);

/* Dispatch a JSON command to the runtime and receive JSON { "ok": bool, "message": string } (caller must free). */
char *sf_dispatch_json(SrunFusionHandle *handle, const char *command_json_utf8);

/* Pure S4 username encoder utility returning JSON { "ok": bool, "encoded"?: string, "error"?: string } (caller must free). */
char *sf_encode_s4(const char *user_utf8, uint32_t seconds_of_day);

#ifdef __cplusplus
}
#endif

#endif /* SRUNFUSION_CORE_H */
