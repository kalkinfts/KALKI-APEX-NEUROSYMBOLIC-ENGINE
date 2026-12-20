#ifndef AETHER_FORGE_AETHER_H
#define AETHER_FORGE_AETHER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct aether_golden_state {
    uint8_t state_hash[32];
    uint64_t fuel_consumed;
    int32_t exit_code;
    uint64_t memory_bytes;
} aether_golden_state;

/* Execute a module exporting memory and converge: () -> i32.
 * No WASI or host imports are linked. Return 0 for runtime success;
 * guest exit_code is a separate application result.
 * Caller must provide valid readable input and aligned writable output.
 */
int32_t aether_execute_and_converge(
    const uint8_t *wasm_bytes,
    size_t wasm_len,
    uint64_t fuel_limit,
    size_t memory_limit_bytes,
    aether_golden_state *out_state
);
#ifdef __cplusplus
}
#endif
#endif
