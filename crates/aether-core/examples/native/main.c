#include "aether.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: aether_native guest.wasm\n");
        return 2;
    }
    FILE *file = fopen(argv[1], "rb");
    if (!file) { perror("fopen"); return 2; }
    if (fseek(file, 0, SEEK_END) != 0) return 2;
    long length = ftell(file);
    if (length <= 0 || length > 16 * 1024 * 1024) return 2;
    rewind(file);
    uint8_t *bytes = (uint8_t *)malloc((size_t)length);
    if (!bytes) return 2;
    size_t count = fread(bytes, 1, (size_t)length, file);
    fclose(file);
    if (count != (size_t)length) { free(bytes); return 2; }

    aether_golden_state state = {0};
    int32_t status = aether_execute_and_converge(
        bytes, (size_t)length, 1000000, 64 * 1024 * 1024, &state);
    free(bytes);
    if (status != 0) {
        fprintf(stderr, "Aether runtime error: %d\n", status);
        return 1;
    }
    printf("guest_exit=%d fuel=%llu memory=%llu bytes\n", state.exit_code,
           (unsigned long long)state.fuel_consumed,
           (unsigned long long)state.memory_bytes);
    printf("blake3=");
    for (size_t i = 0; i < sizeof(state.state_hash); ++i)
        printf("%02x", state.state_hash[i]);
    printf("\n");
    return state.exit_code == 0 ? 0 : 1;
}
